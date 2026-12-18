package monitor

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/aashimrepo11/computer-networks/internal/probe"
)

func TestPercentiles(t *testing.T) {
	xs := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	if got := percentile(xs, 50); got != 5.5 {
		t.Errorf("p50 = %v", got)
	}
	if got := percentile(xs, 100); got != 10 {
		t.Errorf("p100 = %v", got)
	}
	if got := percentile(xs, 0); got != 1 {
		t.Errorf("p0 = %v", got)
	}
}

func TestComputeStats(t *testing.T) {
	var s []Sample
	for i, ms := range []float64{10, 20, 10, 20} {
		s = append(s, Sample{Time: int64(i), Result: probe.Result{OK: true, LatencyMs: ms}})
	}
	s = append(s, Sample{Result: probe.Result{OK: false, Error: "timeout"}})
	st := computeStats(s)
	if st.Samples != 5 || st.Availability != 80 || st.LossPct != 20 {
		t.Errorf("availability: %+v", st)
	}
	if st.AvgMs != 15 || st.MinMs != 10 || st.MaxMs != 20 {
		t.Errorf("latency: %+v", st)
	}
	// RFC 3550 jitter after three |D|=10 steps: 10/16 → +… ≈ 1.76
	if st.JitterMs < 1.7 || st.JitterMs > 1.8 {
		t.Errorf("jitter = %v", st.JitterMs)
	}
}

func TestRingWraps(t *testing.T) {
	r := newRing(3)
	for i := 1; i <= 5; i++ {
		r.push(Sample{Time: int64(i)})
	}
	got := r.items()
	if len(got) != 3 || got[0].Time != 3 || got[2].Time != 5 {
		t.Fatalf("ring items = %+v", got)
	}
}

func TestHealthHysteresis(t *testing.T) {
	th := Thresholds{Fail: 3, Recover: 2}
	h := health{status: StatusPending}
	step := func(ok, slow bool) Status { h.observe(ok, slow, "x", 0, th); return h.status }

	if s := step(true, false); s != StatusUp {
		t.Fatalf("first ok → %s", s)
	}
	// Two failures are tolerated (flap suppression)…
	step(false, false)
	if s := step(false, false); s != StatusUp {
		t.Fatalf("2 failures → %s, want up", s)
	}
	// …the third flips to down.
	if s := step(false, false); s != StatusDown {
		t.Fatalf("3 failures → %s, want down", s)
	}
	// One success isn't enough to recover.
	if s := step(true, false); s != StatusDown {
		t.Fatalf("1 success → %s, want down", s)
	}
	if s := step(true, false); s != StatusUp {
		t.Fatalf("2 successes → %s, want up", s)
	}
	// Sustained slowness → degraded, then recovery.
	step(true, true)
	step(true, true)
	if s := step(true, true); s != StatusDegraded {
		t.Fatalf("3 slow → %s", s)
	}
	step(true, false)
	if s := step(true, false); s != StatusUp {
		t.Fatalf("recovered → %s", s)
	}
}

func TestRecordOpensAndClosesIncidents(t *testing.T) {
	var events []Event
	m := New(Config{
		Prober:     &probe.Prober{},
		Thresholds: Thresholds{Fail: 2, Recover: 1},
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnEvent:    func(e Event) { events = append(events, e) },
	})
	tg, err := m.Add(Target{Type: probe.KindTCP, Address: "example.com:80"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ok := probe.Result{OK: true, LatencyMs: 5}
	bad := probe.Result{Error: "connection refused"}
	m.record(tg.ID, ok, now)
	m.record(tg.ID, bad, now)
	m.record(tg.ID, bad, now)
	inc := m.Incidents(0)
	if len(inc) != 1 || inc[0].Status != StatusDown || inc[0].End != 0 || inc[0].Reason != "connection refused" {
		t.Fatalf("incidents after outage = %+v", inc)
	}
	m.record(tg.ID, ok, now.Add(time.Second))
	inc = m.Incidents(0)
	if inc[0].End == 0 {
		t.Fatalf("incident not closed: %+v", inc)
	}
	v, _ := m.Get(tg.ID)
	if v.Status != StatusUp || v.Stats.Samples != 4 {
		t.Fatalf("view = %+v", v)
	}
	var statusEvents int
	for _, e := range events {
		if e.Type == "status" {
			statusEvents++
		}
	}
	if statusEvents != 3 { // pending→up, up→down, down→up
		t.Errorf("status events = %d", statusEvents)
	}
}

func TestNormalize(t *testing.T) {
	bad := []Target{
		{Type: "ftp", Address: "x"},
		{Type: probe.KindTCP, Address: "nohostport"},
		{Type: probe.KindTCP, Address: "a.com:99999"},
		{Type: probe.KindHTTP, Address: "ftp://a.com"},
		{Type: probe.KindHTTP, Address: "a.com", IntervalSec: 1},
		{Type: probe.KindDNS, Address: "a.com/x"},
	}
	for _, tg := range bad {
		if err := Normalize(&tg); err == nil {
			t.Errorf("expected error for %+v", tg)
		}
	}
	tg := Target{Type: "HTTP", Address: "example.com"}
	if err := Normalize(&tg); err != nil {
		t.Fatal(err)
	}
	if tg.Address != "https://example.com" || tg.IntervalSec != 30 || tg.Name != "https://example.com" {
		t.Errorf("defaults not applied: %+v", tg)
	}
	tl := Target{Type: probe.KindTLS, Address: "example.com"}
	if err := Normalize(&tl); err != nil || tl.Address != "example.com:443" {
		t.Errorf("tls default port: %+v %v", tl, err)
	}
}
