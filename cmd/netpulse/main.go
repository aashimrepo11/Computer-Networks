// Command netpulse is a real-time network monitor: it actively probes
// endpoints over TCP, HTTP(S), DNS and TLS, streams results to a live
// dashboard over WebSockets and sends alerts when a target goes down.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/aashimrepo11/computer-networks/internal/alert"
	"github.com/aashimrepo11/computer-networks/internal/monitor"
	"github.com/aashimrepo11/computer-networks/internal/netguard"
	"github.com/aashimrepo11/computer-networks/internal/probe"
	"github.com/aashimrepo11/computer-networks/internal/server"
	"github.com/aashimrepo11/computer-networks/internal/websocket"
	"github.com/aashimrepo11/computer-networks/web"
)

var version = "dev"

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envBool(key string) bool {
	b, _ := strconv.ParseBool(os.Getenv(key))
	return b
}

func envInt(key string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(key)); err == nil {
		return n
	}
	return def
}

// defaultTargets seeds a fresh instance so the dashboard has live data.
var defaultTargets = []monitor.Target{
	{Name: "Cloudflare DNS (TCP/53)", Type: probe.KindTCP, Address: "1.1.1.1:53", IntervalSec: 15},
	{Name: "Google DNS (TCP/53)", Type: probe.KindTCP, Address: "8.8.8.8:53", IntervalSec: 15},
	{Name: "github.com via 1.1.1.1", Type: probe.KindDNS, Address: "github.com", Resolver: "1.1.1.1", RecordType: "A", IntervalSec: 20},
	{Name: "github.com via 8.8.8.8", Type: probe.KindDNS, Address: "github.com", Resolver: "8.8.8.8", RecordType: "A", IntervalSec: 20},
	{Name: "GitHub API", Type: probe.KindHTTP, Address: "https://api.github.com", IntervalSec: 30, SlowMs: 1500},
	{Name: "Wikipedia", Type: probe.KindHTTP, Address: "https://www.wikipedia.org", IntervalSec: 30, SlowMs: 1500},
	{Name: "example.com TLS cert", Type: probe.KindTLS, Address: "example.com:443", IntervalSec: 60},
	{Name: "Closed port (demo outage)", Type: probe.KindTCP, Address: "example.com:81", IntervalSec: 15, TimeoutMs: 2000},
}

func main() {
	addr := flag.String("addr", ":"+env("PORT", "8080"), "listen address")
	dataDir := flag.String("data", env("DATA_DIR", "./data"), "directory for persisted targets")
	seed := flag.String("targets", env("TARGETS_FILE", ""), "JSON file of targets to seed on first start")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log, *addr, *dataDir, *seed); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, addr, dataDir, seed string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	allowPrivate := envBool("ALLOW_PRIVATE")
	guard := netguard.Guard{AllowPrivate: allowPrivate}
	prober := &probe.Prober{Guard: guard, UserAgent: "NetPulse/" + version + " (+network monitor)"}
	hub := websocket.NewHub(log)

	var notifier monitor.Notifier
	if u := os.Getenv("ALERT_WEBHOOK_URL"); u != "" {
		notifier = &alert.Webhook{URL: u}
		log.Info("webhook alerts enabled")
	}

	statePath := filepath.Join(dataDir, "targets.json")
	mon := monitor.New(monitor.Config{
		Prober:      prober,
		Thresholds:  monitor.Thresholds{Fail: envInt("FAIL_THRESHOLD", 3), Recover: envInt("RECOVER_THRESHOLD", 2)},
		Window:      envInt("WINDOW", 300),
		MaxTargets:  envInt("MAX_TARGETS", 50),
		Concurrency: envInt("CONCURRENCY", 16),
		StatePath:   statePath,
		Notifier:    notifier,
		Log:         log,
		OnEvent: func(e monitor.Event) {
			if b, err := json.Marshal(e); err == nil {
				hub.Broadcast(b)
			}
		},
	})

	// Load persisted targets, else the seed file, else the built-in demo set.
	switch n, err := mon.Load(statePath); {
	case err == nil:
		log.Info("loaded targets", "count", n, "from", statePath)
	case errors.Is(err, fs.ErrNotExist) && seed != "":
		n, err := mon.Load(seed)
		if err != nil {
			return fmt.Errorf("seed targets: %w", err)
		}
		log.Info("seeded targets", "count", n, "from", seed)
	case errors.Is(err, fs.ErrNotExist):
		for _, t := range defaultTargets {
			if _, err := mon.Add(t); err != nil {
				log.Warn("default target rejected", "name", t.Name, "err", err)
			}
		}
		log.Info("seeded default demo targets", "count", len(defaultTargets))
	default:
		return err
	}
	mon.Start(ctx)

	srv := server.New(server.Config{
		Monitor:      mon,
		Prober:       prober,
		Hub:          hub,
		Static:       web.Static(),
		AdminToken:   os.Getenv("ADMIN_TOKEN"),
		AllowPrivate: allowPrivate,
		TrustProxy:   envBool("TRUST_PROXY"),
		Version:      version,
		Log:          log,
	})
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", addr, "version", version, "allowPrivate", allowPrivate,
			"adminToken", os.Getenv("ADMIN_TOKEN") != "")
		errCh <- httpSrv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutCtx)
}
