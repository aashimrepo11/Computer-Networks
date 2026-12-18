// Package server exposes the REST API, the WebSocket live feed and the
// embedded dashboard.
package server

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aashimrepo11/computer-networks/internal/dnsclient"
	"github.com/aashimrepo11/computer-networks/internal/monitor"
	"github.com/aashimrepo11/computer-networks/internal/netguard"
	"github.com/aashimrepo11/computer-networks/internal/probe"
	"github.com/aashimrepo11/computer-networks/internal/ratelimit"
	"github.com/aashimrepo11/computer-networks/internal/websocket"
)

// Config holds server dependencies.
type Config struct {
	Monitor      *monitor.Monitor
	Prober       *probe.Prober
	Hub          *websocket.Hub
	Static       fs.FS
	AdminToken   string
	AllowPrivate bool
	TrustProxy   bool
	Version      string
	Log          *slog.Logger
}

// Server is the HTTP front end.
type Server struct {
	cfg     Config
	limiter *ratelimit.Limiter
	started time.Time
	mux     *http.ServeMux
}

// New wires routes.
func New(cfg Config) *Server {
	s := &Server{cfg: cfg, limiter: ratelimit.New(0.5, 10), started: time.Now(), mux: http.NewServeMux()}
	m := s.mux
	m.HandleFunc("GET /healthz", s.health)
	m.HandleFunc("GET /api/info", s.info)
	m.HandleFunc("GET /api/targets", s.listTargets)
	m.HandleFunc("POST /api/targets", s.admin(s.addTarget))
	m.HandleFunc("GET /api/targets/{id}", s.getTarget)
	m.HandleFunc("DELETE /api/targets/{id}", s.admin(s.deleteTarget))
	m.HandleFunc("GET /api/targets/{id}/samples", s.samples)
	m.HandleFunc("GET /api/incidents", s.incidents)
	m.HandleFunc("GET /api/dns", s.limited(s.dnsCompare))
	m.HandleFunc("POST /api/check", s.limited(s.check))
	m.HandleFunc("GET /ws", s.ws)
	m.Handle("GET /", http.FileServerFS(cfg.Static))
	return s
}

// Handler returns the root handler with middleware applied.
func (s *Server) Handler() http.Handler { return s.logging(securityHeaders(s.mux)) }

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; connect-src 'self' ws: wss:; img-src 'self' data:; style-src 'self'; script-src 'self'")
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(c int) { w.code = c; w.ResponseWriter.WriteHeader(c) }

// Hijack lets the WebSocket upgrade pass through the logging wrapper.
func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijack not supported")
	}
	w.code = http.StatusSwitchingProtocols
	return hj.Hijack()
}

func (s *Server) logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, code: 200}
		next.ServeHTTP(sw, r)
		if r.URL.Path == "/healthz" {
			return
		}
		s.cfg.Log.Info("http", "method", r.Method, "path", r.URL.Path, "status", sw.code,
			"dur_ms", time.Since(start).Milliseconds(), "ip", s.clientIP(r))
	})
}

// clientIP prefers the edge-provided client address when behind a proxy.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		for _, h := range []string{"CF-Connecting-IP", "True-Client-IP"} {
			if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
				return v
			}
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			return strings.TrimSpace(strings.Split(xff, ",")[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.AdminToken != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.AdminToken)) != 1 {
				writeErr(w, http.StatusUnauthorized, "admin token required")
				return
			}
		}
		h(w, r)
	}
}

func (s *Server) limited(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.Allow(s.clientIP(r)) {
			w.Header().Set("Retry-After", "2")
			writeErr(w, http.StatusTooManyRequests, "rate limit exceeded, slow down")
			return
		}
		h(w, r)
	}
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) info(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{
		"version":       s.cfg.Version,
		"adminRequired": s.cfg.AdminToken != "",
		"allowPrivate":  s.cfg.AllowPrivate,
		"clients":       s.cfg.Hub.Count(),
		"uptimeSec":     int(time.Since(s.started).Seconds()),
	})
}

func (s *Server) listTargets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.cfg.Monitor.Targets())
}

func (s *Server) getTarget(w http.ResponseWriter, r *http.Request) {
	v, ok := s.cfg.Monitor.Get(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "target not found")
		return
	}
	writeJSON(w, 200, v)
}

func (s *Server) addTarget(w http.ResponseWriter, r *http.Request) {
	var t monitor.Target
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	t.ID, t.Created = "", time.Time{} // server-assigned
	created, err := s.cfg.Monitor.Add(t)
	if err != nil {
		code := 400
		if errors.Is(err, monitor.ErrLimit) {
			code = http.StatusConflict
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) deleteTarget(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.Monitor.Remove(r.PathValue("id")) {
		writeErr(w, 404, "target not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) samples(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	items, ok := s.cfg.Monitor.Samples(r.PathValue("id"), limit)
	if !ok {
		writeErr(w, 404, "target not found")
		return
	}
	writeJSON(w, 200, items)
}

func (s *Server) incidents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, 200, s.cfg.Monitor.Incidents(limit))
}

// dnsCompare queries several resolvers concurrently for the same name so
// their latency and answers can be compared side by side.
func (s *Server) dnsCompare(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name := strings.TrimSpace(q.Get("name"))
	if name == "" || len(name) > 253 || strings.ContainsAny(name, " /:") {
		writeErr(w, 400, "name must be a domain name")
		return
	}
	qtype, err := dnsclient.ParseType(q.Get("type"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	resolvers := []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222"}
	if v := q.Get("resolvers"); v != "" {
		resolvers = strings.Split(v, ",")
		if len(resolvers) > 6 {
			writeErr(w, 400, "at most 6 resolvers")
			return
		}
	}
	type row struct {
		*dnsclient.Result
		Error string `json:"error,omitempty"`
	}
	out := make([]row, len(resolvers))
	var wg sync.WaitGroup
	client := dnsclient.Client{Dial: s.cfg.Prober.Guard.DialContext, Retries: 1}
	for i, res := range resolvers {
		wg.Add(1)
		go func(i int, res string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			defer cancel()
			result, err := client.Query(ctx, strings.TrimSpace(res), name, qtype)
			if result == nil {
				result = &dnsclient.Result{Server: res, Name: name, Type: dnsclient.TypeName(qtype)}
			}
			out[i] = row{Result: result}
			if err != nil {
				out[i].Error = err.Error()
				if errors.Is(err, netguard.ErrBlocked) {
					out[i].Error = "blocked: private/reserved address"
				}
			}
		}(i, res)
	}
	wg.Wait()
	writeJSON(w, 200, out)
}

// check runs a single ad-hoc probe without scheduling it.
func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	var t monitor.Target
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&t); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if err := monitor.Normalize(&t); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	res := s.cfg.Prober.Run(r.Context(), t.Spec())
	writeJSON(w, 200, map[string]any{"target": t, "result": res})
}

func (s *Server) ws(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Upgrade(w, r, sameOrigin)
	if err != nil {
		return
	}
	hello, _ := json.Marshal(s.cfg.Monitor.Snapshot())
	s.cfg.Hub.Serve(conn, hello)
}

// sameOrigin blocks cross-site WebSocket hijacking: browsers always send
// Origin, so it must match the Host we were reached on.
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true // non-browser client
	}
	o := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	return strings.EqualFold(o, r.Host)
}
