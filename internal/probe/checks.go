package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aashimrepo11/computer-networks/internal/dnsclient"
)

// tcp measures the time to complete a TCP three-way handshake.
func (p *Prober) tcp(ctx context.Context, s Spec) Result {
	start := time.Now()
	conn, err := p.Guard.Dialer(0).DialContext(ctx, "tcp", s.Address)
	if err != nil {
		return Result{LatencyMs: ms(time.Since(start)), Error: classify(err)}
	}
	defer conn.Close()
	rtt := time.Since(start)
	return Result{
		OK:        true,
		LatencyMs: ms(rtt),
		Phases:    []Phase{{"connect", ms(rtt)}},
		Detail:    map[string]string{"remote": conn.RemoteAddr().String()},
	}
}

// http performs a GET and breaks the latency into DNS, TCP connect, TLS
// handshake and time-to-first-byte using net/http/httptrace.
func (p *Prober) http(ctx context.Context, s Spec) Result {
	var (
		dnsStart, dnsDone, connStart, connDone, tlsStart, tlsDone, gotFirst time.Time
		remote                                                              string
	)
	trace := &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone:           func(httptrace.DNSDoneInfo) { dnsDone = time.Now() },
		ConnectStart:      func(_, _ string) { connStart = time.Now() },
		ConnectDone:       func(_, addr string, _ error) { connDone = time.Now(); remote = addr },
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { tlsDone = time.Now() },
		GotFirstResponseByte: func() {
			gotFirst = time.Now()
		},
	}
	// A fresh transport per probe: no connection reuse, so every run measures
	// a cold path (DNS + TCP + TLS) the way a new visitor experiences it.
	tr := &http.Transport{
		DialContext:         p.Guard.Dialer(0).DialContext,
		TLSHandshakeTimeout: s.Timeout,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   true,
		Proxy:               nil,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, s.Address, nil)
	if err != nil {
		return Result{Error: err.Error()}
	}
	req.Header.Set("User-Agent", p.UserAgent)

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return Result{LatencyMs: ms(time.Since(start)), Error: classify(unwrapURL(err))}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 256<<10))
	resp.Body.Close()
	total := time.Since(start)

	var phases []Phase
	add := func(name string, a, b time.Time) {
		if !a.IsZero() && !b.IsZero() && b.After(a) {
			phases = append(phases, Phase{name, ms(b.Sub(a))})
		}
	}
	add("dns", dnsStart, dnsDone)
	add("connect", connStart, connDone)
	add("tls", tlsStart, tlsDone)
	// TTFB = from request fully sent (≈ end of TLS/connect) to first byte.
	ready := connDone
	if !tlsDone.IsZero() {
		ready = tlsDone
	}
	add("ttfb", ready, gotFirst)

	r := Result{
		LatencyMs: ms(total),
		Phases:    phases,
		Detail: map[string]string{
			"status":   strconv.Itoa(resp.StatusCode),
			"protocol": resp.Proto,
			"remote":   remote,
		},
	}
	if resp.TLS != nil {
		r.Detail["tls"] = tls.VersionName(resp.TLS.Version)
	}
	switch {
	case s.ExpectStatus != 0 && resp.StatusCode != s.ExpectStatus:
		r.Error = fmt.Sprintf("status %d, expected %d", resp.StatusCode, s.ExpectStatus)
	case s.ExpectStatus == 0 && resp.StatusCode >= 400:
		r.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	default:
		r.OK = true
	}
	return r
}

// unwrapURL strips the *url.Error wrapper ("Get \"https://...\": ...") so
// classify sees the underlying network error.
func unwrapURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// dns resolves a name with the hand-written client against a chosen resolver.
func (p *Prober) dns(ctx context.Context, s Spec) Result {
	qtype, err := dnsclient.ParseType(s.RecordType)
	if err != nil {
		return Result{Error: err.Error()}
	}
	c := dnsclient.Client{Dial: p.Guard.DialContext, Retries: 1}
	res, err := c.Query(ctx, s.Resolver, s.Address, qtype)
	if err != nil {
		return Result{Error: classify(err)}
	}
	r := Result{
		LatencyMs: res.RTTMs,
		Phases:    []Phase{{"query", res.RTTMs}},
		Detail: map[string]string{
			"resolver":  res.Server,
			"rcode":     res.Rcode,
			"transport": res.Transport,
			"answers":   strconv.Itoa(len(res.Answers)),
		},
	}
	if len(res.Answers) > 0 {
		vals := make([]string, 0, len(res.Answers))
		for _, a := range res.Answers {
			vals = append(vals, a.Value)
		}
		r.Detail["records"] = strings.Join(vals, ", ")
	}
	switch {
	case res.Rcode != "NOERROR":
		r.Error = res.Rcode
	case len(res.Answers) == 0:
		r.Error = "no answers"
	default:
		r.OK = true
	}
	return r
}

// tls completes a handshake and inspects the leaf certificate's expiry.
func (p *Prober) tls(ctx context.Context, s Spec) Result {
	host, _, _ := net.SplitHostPort(s.Address)
	warn := s.CertWarnDays
	if warn <= 0 {
		warn = 14
	}
	start := time.Now()
	raw, err := p.Guard.Dialer(0).DialContext(ctx, "tcp", s.Address)
	if err != nil {
		return Result{LatencyMs: ms(time.Since(start)), Error: classify(err)}
	}
	defer raw.Close()
	connected := time.Since(start)

	conn := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := conn.HandshakeContext(ctx); err != nil {
		return Result{LatencyMs: ms(time.Since(start)), Error: "tls: " + classify(err)}
	}
	total := time.Since(start)
	st := conn.ConnectionState()
	leaf := st.PeerCertificates[0]
	days := int(time.Until(leaf.NotAfter).Hours() / 24)

	r := Result{
		OK:        true,
		LatencyMs: ms(total),
		Phases:    []Phase{{"connect", ms(connected)}, {"tls", ms(total - connected)}},
		Detail: map[string]string{
			"version":  tls.VersionName(st.Version),
			"cipher":   tls.CipherSuiteName(st.CipherSuite),
			"issuer":   leaf.Issuer.CommonName,
			"subject":  leaf.Subject.CommonName,
			"expires":  leaf.NotAfter.UTC().Format(time.DateOnly),
			"daysLeft": strconv.Itoa(days),
		},
	}
	if days < warn {
		r.Degraded = true
		r.Detail["warning"] = fmt.Sprintf("certificate expires in %d days", days)
	}
	return r
}
