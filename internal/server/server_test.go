package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/aashimrepo11/computer-networks/internal/monitor"
	"github.com/aashimrepo11/computer-networks/internal/probe"
	"github.com/aashimrepo11/computer-networks/internal/websocket"
)

func newTestServer(t *testing.T, token string) *httptest.Server {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	pr := &probe.Prober{}
	mon := monitor.New(monitor.Config{Prober: pr, Log: log})
	s := New(Config{
		Monitor: mon, Prober: pr, Hub: websocket.NewHub(log), AdminToken: token, Log: log,
		Static: fstest.MapFS{"index.html": {Data: []byte("<!DOCTYPE html>ok")}},
	})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func do(t *testing.T, method, url, token string, body any) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, url, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestTargetCRUDWithAuth(t *testing.T) {
	ts := newTestServer(t, "s3cret")
	tgt := map[string]any{"name": "ex", "type": "tcp", "address": "example.com:443"}

	if r := do(t, "POST", ts.URL+"/api/targets", "", tgt); r.StatusCode != 401 {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r := do(t, "POST", ts.URL+"/api/targets", "wrong", tgt); r.StatusCode != 401 {
		t.Fatalf("bad token: %d", r.StatusCode)
	}
	r := do(t, "POST", ts.URL+"/api/targets", "s3cret", tgt)
	if r.StatusCode != 201 {
		t.Fatalf("create: %d", r.StatusCode)
	}
	var created monitor.Target
	json.NewDecoder(r.Body).Decode(&created)

	r = do(t, "GET", ts.URL+"/api/targets", "", nil)
	var list []monitor.TargetView
	json.NewDecoder(r.Body).Decode(&list)
	if len(list) != 1 || list[0].ID != created.ID || list[0].Status != monitor.StatusPending {
		t.Fatalf("list = %+v", list)
	}
	if r := do(t, "POST", ts.URL+"/api/targets", "s3cret", map[string]any{"type": "tcp", "address": "bad"}); r.StatusCode != 400 {
		t.Fatalf("invalid target: %d", r.StatusCode)
	}
	if r := do(t, "POST", ts.URL+"/api/targets", "s3cret", map[string]any{"type": "tcp", "address": "a.com:1", "evil": 1}); r.StatusCode != 400 {
		t.Fatalf("unknown field: %d", r.StatusCode)
	}
	if r := do(t, "DELETE", ts.URL+"/api/targets/"+created.ID, "s3cret", nil); r.StatusCode != 204 {
		t.Fatalf("delete: %d", r.StatusCode)
	}
	if r := do(t, "GET", ts.URL+"/api/targets/"+created.ID, "", nil); r.StatusCode != 404 {
		t.Fatalf("get deleted: %d", r.StatusCode)
	}
}

func TestCheckBlocksPrivate(t *testing.T) {
	ts := newTestServer(t, "")
	r := do(t, "POST", ts.URL+"/api/check", "", map[string]any{"type": "http", "address": "http://169.254.169.254/latest/meta-data"})
	var out struct{ Result probe.Result }
	json.NewDecoder(r.Body).Decode(&out)
	if out.Result.OK || out.Result.Error != "blocked: private/reserved address" {
		t.Fatalf("metadata endpoint not blocked: %+v", out.Result)
	}
}

func TestRateLimit(t *testing.T) {
	ts := newTestServer(t, "")
	limited := false
	for i := 0; i < 15; i++ {
		r := do(t, "GET", ts.URL+"/api/dns?name=example.com&resolvers=127.0.0.1", "", nil)
		if r.StatusCode == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("expected 429 after burst")
	}
}

func TestWebSocketOriginCheck(t *testing.T) {
	ts := newTestServer(t, "")
	req, _ := http.NewRequest("GET", ts.URL+"/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Origin", "https://evil.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin upgrade: %d", resp.StatusCode)
	}
}
