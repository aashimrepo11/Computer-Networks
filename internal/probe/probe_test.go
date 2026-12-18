package probe

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aashimrepo11/computer-networks/internal/netguard"
)

var local = &Prober{Guard: netguard.Guard{AllowPrivate: true}, UserAgent: "test"}

func TestHTTPPhases(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
		if r.URL.Path == "/fail" {
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()

	r := local.Run(context.Background(), Spec{Kind: KindHTTP, Address: srv.URL, Timeout: 2 * time.Second})
	if !r.OK || r.Detail["status"] != "200" {
		t.Fatalf("result = %+v", r)
	}
	var ttfb float64
	for _, p := range r.Phases {
		if p.Name == "ttfb" {
			ttfb = p.Ms
		}
	}
	if ttfb < 15 {
		t.Errorf("ttfb %.1fms should reflect the 20ms server delay (phases %+v)", ttfb, r.Phases)
	}
	if r := local.Run(context.Background(), Spec{Kind: KindHTTP, Address: srv.URL + "/fail"}); r.OK || r.Error != "HTTP 503" {
		t.Errorf("5xx should fail: %+v", r)
	}
	if r := local.Run(context.Background(), Spec{Kind: KindHTTP, Address: srv.URL, ExpectStatus: 204}); r.OK {
		t.Errorf("expect-status mismatch should fail: %+v", r)
	}
}

func TestTLSCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")
	r := local.Run(context.Background(), Spec{Kind: KindTLS, Address: addr})
	// httptest's cert is self-signed, so verification must fail.
	if r.OK || !strings.HasPrefix(r.Error, "tls:") {
		t.Fatalf("self-signed cert should fail verification: %+v", r)
	}
}

func TestTCPRefusedAndBlocked(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	if r := local.Run(context.Background(), Spec{Kind: KindTCP, Address: addr}); !r.OK {
		t.Fatalf("open port: %+v", r)
	}
	ln.Close()
	if r := local.Run(context.Background(), Spec{Kind: KindTCP, Address: addr}); r.OK || r.Error != "connection refused" {
		t.Fatalf("closed port: %+v", r)
	}
	guarded := &Prober{}
	if r := guarded.Run(context.Background(), Spec{Kind: KindTCP, Address: addr}); r.Error != "blocked: private/reserved address" {
		t.Fatalf("guard: %+v", r)
	}
}
