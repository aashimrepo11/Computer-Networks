// Package probe implements the active network checks: TCP connect, HTTP(S)
// with per-phase timing, DNS resolution and TLS certificate inspection.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aashimrepo11/computer-networks/internal/netguard"
)

// Kind is the probe protocol.
type Kind string

const (
	KindTCP  Kind = "tcp"
	KindHTTP Kind = "http"
	KindDNS  Kind = "dns"
	KindTLS  Kind = "tls"
)

// Spec describes what to probe.
type Spec struct {
	Kind    Kind
	Address string        // tcp/tls: host:port, http: URL, dns: name to resolve
	Timeout time.Duration // per-attempt timeout

	// HTTP
	ExpectStatus int // 0 = any 2xx/3xx

	// DNS
	Resolver   string // host[:port], default 1.1.1.1
	RecordType string // A, AAAA, MX, ...

	// TLS
	CertWarnDays int // mark degraded when the cert expires sooner (default 14)
}

// Phase is one timed segment of a probe (e.g. TLS handshake).
type Phase struct {
	Name string  `json:"name"`
	Ms   float64 `json:"ms"`
}

// Result is the outcome of one probe run.
type Result struct {
	OK        bool              `json:"ok"`
	Degraded  bool              `json:"degraded,omitempty"`
	LatencyMs float64           `json:"latencyMs"`
	Phases    []Phase           `json:"phases,omitempty"`
	Error     string            `json:"error,omitempty"`
	Detail    map[string]string `json:"detail,omitempty"`
}

// Prober runs probes through a guarded dialer.
type Prober struct {
	Guard     netguard.Guard
	UserAgent string
}

// Run executes spec and always returns a Result (failures are encoded in it).
func (p *Prober) Run(ctx context.Context, spec Spec) Result {
	if spec.Timeout <= 0 {
		spec.Timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	var r Result
	switch spec.Kind {
	case KindTCP:
		r = p.tcp(ctx, spec)
	case KindHTTP:
		r = p.http(ctx, spec)
	case KindDNS:
		r = p.dns(ctx, spec)
	case KindTLS:
		r = p.tls(ctx, spec)
	default:
		r = Result{Error: fmt.Sprintf("unknown probe kind %q", spec.Kind)}
	}
	if r.Error != "" {
		r.OK = false
	}
	return r
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// classify turns low-level errors into short, readable reasons.
func classify(err error) string {
	if err == nil {
		return ""
	}
	var dnsErr *net.DNSError
	var opErr *net.OpError
	switch {
	case errors.Is(err, netguard.ErrBlocked):
		return "blocked: private/reserved address"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &dnsErr):
		if dnsErr.IsNotFound {
			return "dns: no such host"
		}
		if dnsErr.IsTimeout {
			return "dns: timeout"
		}
		return "dns: " + dnsErr.Err
	case errors.As(err, &opErr):
		if opErr.Timeout() {
			return "timeout"
		}
		msg := opErr.Err.Error()
		switch {
		case strings.Contains(msg, "connection refused"):
			return "connection refused"
		case strings.Contains(msg, "no route to host"), strings.Contains(msg, "network is unreachable"):
			return "unreachable"
		case strings.Contains(msg, "connection reset"):
			return "connection reset"
		}
		return opErr.Op + ": " + msg
	}
	return err.Error()
}

// ValidateSpec normalises and sanity-checks a spec before it is scheduled.
func ValidateSpec(s *Spec) error {
	s.Address = strings.TrimSpace(s.Address)
	if s.Address == "" {
		return errors.New("address is required")
	}
	switch s.Kind {
	case KindTCP, KindTLS:
		if s.Kind == KindTLS && !strings.Contains(s.Address, ":") {
			s.Address += ":443"
		}
		host, port, err := net.SplitHostPort(s.Address)
		if err != nil {
			return fmt.Errorf("address must be host:port: %v", err)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid port %q", port)
		}
		if host == "" {
			return errors.New("host is required")
		}
	case KindHTTP:
		if !strings.Contains(s.Address, "://") {
			s.Address = "https://" + s.Address
		}
		u, err := url.Parse(s.Address)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("address must be an http(s) URL")
		}
	case KindDNS:
		if strings.ContainsAny(s.Address, " /:") {
			return errors.New("address must be a domain name")
		}
		if s.Resolver == "" {
			s.Resolver = "1.1.1.1"
		}
		if s.RecordType == "" {
			s.RecordType = "A"
		}
	default:
		return fmt.Errorf("type must be one of tcp, http, dns, tls")
	}
	return nil
}
