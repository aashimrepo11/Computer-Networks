package alert

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aashimrepo11/computer-networks/internal/monitor"
)

func TestWebhookRetriesThenDelivers(t *testing.T) {
	var calls atomic.Int32
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(502) // transient failure → retry
			return
		}
		json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(204)
	}))
	defer srv.Close()
	wh := &Webhook{URL: srv.URL}
	tr := monitor.Transition{
		Target: monitor.Target{Name: "API", Type: "http", Address: "https://x"},
		From:   monitor.StatusUp, To: monitor.StatusDown, Reason: "timeout", At: time.Now(),
	}
	if err := wh.Notify(context.Background(), tr); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d", calls.Load())
	}
	text, _ := body["text"].(string)
	if !strings.Contains(text, "API") || !strings.Contains(text, "DOWN") || body["content"] != text {
		t.Fatalf("payload = %v", body)
	}
}

func TestWebhookNoRetryOn4xx(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(404)
	}))
	defer srv.Close()
	if err := (&Webhook{URL: srv.URL}).Notify(context.Background(), monitor.Transition{}); err == nil || calls.Load() != 1 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
}
