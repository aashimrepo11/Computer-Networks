package monitor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aashimrepo11/computer-networks/internal/probe"
)

// Transition describes a status change, handed to the notifier.
type Transition struct {
	Target Target
	From   Status
	To     Status
	Reason string
	At     time.Time
	Stats  Stats
}

// Notifier delivers alerts (e.g. a webhook). Implementations must be safe
// for concurrent use.
type Notifier interface {
	Notify(ctx context.Context, t Transition) error
}

// Config configures a Monitor.
type Config struct {
	Prober      *probe.Prober
	Thresholds  Thresholds
	Window      int    // samples kept per target
	MaxTargets  int    // hard cap on monitored targets
	Concurrency int    // max probes in flight
	StatePath   string // JSON file the target list is persisted to ("" = none)
	Notifier    Notifier
	OnEvent     func(Event)
	Log         *slog.Logger
}

type entry struct {
	target Target
	ring   *ring
	health health
	cancel context.CancelFunc
}

// Monitor owns all targets and their state.
type Monitor struct {
	cfg       Config
	mu        sync.RWMutex
	entries   map[string]*entry
	incidents []Incident // newest last
	nextIncID int64
	sem       chan struct{}
	ctx       context.Context
	started   bool
}

// New creates a monitor; call Start to begin probing.
func New(cfg Config) *Monitor {
	if cfg.Window <= 0 {
		cfg.Window = 300
	}
	if cfg.MaxTargets <= 0 {
		cfg.MaxTargets = 50
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 16
	}
	if cfg.Thresholds.Fail <= 0 {
		cfg.Thresholds.Fail = 3
	}
	if cfg.Thresholds.Recover <= 0 {
		cfg.Thresholds.Recover = 2
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.OnEvent == nil {
		cfg.OnEvent = func(Event) {}
	}
	return &Monitor{
		cfg:     cfg,
		entries: make(map[string]*entry),
		sem:     make(chan struct{}, cfg.Concurrency),
		ctx:     context.Background(),
	}
}

// ErrLimit is returned when MaxTargets is reached.
var ErrLimit = errors.New("target limit reached")

// Start begins probing every registered target until ctx is cancelled.
func (m *Monitor) Start(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ctx = ctx
	m.started = true
	for _, e := range m.entries {
		m.schedule(e)
	}
}

func newID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Normalize validates and fills defaults on t.
func Normalize(t *Target) error {
	t.Type = probe.Kind(strings.ToLower(string(t.Type)))
	spec := t.Spec()
	if err := probe.ValidateSpec(&spec); err != nil {
		return err
	}
	t.Address, t.Resolver, t.RecordType = spec.Address, spec.Resolver, strings.ToUpper(spec.RecordType)
	if t.IntervalSec == 0 {
		t.IntervalSec = 30
	}
	if t.IntervalSec < 10 || t.IntervalSec > 3600 {
		return errors.New("intervalSec must be between 10 and 3600")
	}
	if t.TimeoutMs == 0 {
		t.TimeoutMs = 5000
	}
	if t.TimeoutMs < 100 || t.TimeoutMs > 30000 {
		return errors.New("timeoutMs must be between 100 and 30000")
	}
	if t.SlowMs < 0 {
		return errors.New("slowMs must be >= 0")
	}
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		t.Name = t.Address
	}
	if len(t.Name) > 64 {
		t.Name = t.Name[:64]
	}
	return nil
}

// Add registers and starts monitoring a target.
func (m *Monitor) Add(t Target) (Target, error) {
	if err := Normalize(&t); err != nil {
		return Target{}, err
	}
	m.mu.Lock()
	if len(m.entries) >= m.cfg.MaxTargets {
		m.mu.Unlock()
		return Target{}, ErrLimit
	}
	if t.ID == "" {
		t.ID = newID()
	}
	if _, dup := m.entries[t.ID]; dup {
		m.mu.Unlock()
		return Target{}, fmt.Errorf("duplicate id %q", t.ID)
	}
	if t.Created.IsZero() {
		t.Created = time.Now().UTC()
	}
	e := &entry{target: t, ring: newRing(m.cfg.Window), health: health{status: StatusPending, since: time.Now().UnixMilli()}}
	m.entries[t.ID] = e
	m.schedule(e)
	m.mu.Unlock()

	m.persist()
	m.broadcastTargets()
	return t, nil
}

// Remove stops and deletes a target.
func (m *Monitor) Remove(id string) bool {
	m.mu.Lock()
	e, ok := m.entries[id]
	if ok {
		if e.cancel != nil {
			e.cancel()
		}
		delete(m.entries, id)
	}
	m.mu.Unlock()
	if ok {
		m.persist()
		m.broadcastTargets()
	}
	return ok
}

// schedule starts the probe loop for e. Caller holds m.mu.
func (m *Monitor) schedule(e *entry) {
	if !m.started {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	e.cancel = cancel
	t := e.target
	go func() {
		interval := time.Duration(t.IntervalSec) * time.Second
		// Spread first runs across the interval so probes don't arrive in bursts.
		first := time.Duration(mrand.Int64N(int64(min(interval, 3*time.Second))))
		timer := time.NewTimer(first)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			m.runOnce(ctx, t)
			timer.Reset(interval)
		}
	}()
}

func (m *Monitor) runOnce(ctx context.Context, t Target) {
	select {
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		return
	}
	res := m.cfg.Prober.Run(ctx, t.Spec())
	<-m.sem
	if ctx.Err() != nil {
		return // target removed or shutting down mid-probe
	}
	m.record(t.ID, res, time.Now())
}

// record stores a result, updates health, and emits events/alerts.
func (m *Monitor) record(id string, res probe.Result, now time.Time) {
	m.mu.Lock()
	e, ok := m.entries[id]
	if !ok {
		m.mu.Unlock()
		return
	}
	s := Sample{TargetID: id, Time: now.UnixMilli(), Result: res}
	e.ring.push(s)

	slow := res.OK && (res.Degraded || (e.target.SlowMs > 0 && res.LatencyMs > float64(e.target.SlowMs)))
	reason := res.Error
	if slow {
		if w := res.Detail["warning"]; w != "" {
			reason = w
		} else {
			reason = fmt.Sprintf("slow: %.0f ms > %d ms", res.LatencyMs, e.target.SlowMs)
		}
	}
	prev := e.health.status
	changed := e.health.observe(res.OK, slow, reason, s.Time, m.cfg.Thresholds)
	var inc *Incident
	if changed {
		inc = m.trackIncident(e, prev, s.Time)
	}
	view := m.view(e)
	target, why := e.target, e.health.lastReason
	m.mu.Unlock()

	m.cfg.OnEvent(Event{Type: "sample", Sample: &s, Target: &view})
	if changed {
		m.cfg.Log.Info("status change", "target", target.Name, "from", prev, "to", view.Status, "reason", why)
		m.cfg.OnEvent(Event{Type: "status", Target: &view, Incident: inc})
		// Don't alert on the initial pending → up/degraded settle.
		if m.cfg.Notifier != nil && !(prev == StatusPending && view.Status != StatusDown) {
			tr := Transition{Target: target, From: prev, To: view.Status, Reason: why, At: now, Stats: view.Stats}
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if err := m.cfg.Notifier.Notify(ctx, tr); err != nil {
					m.cfg.Log.Warn("alert delivery failed", "err", err)
				}
			}()
		}
	}
}

// trackIncident opens/closes incidents on transitions. Caller holds m.mu.
func (m *Monitor) trackIncident(e *entry, prev Status, now int64) *Incident {
	to := e.health.status
	// Close any open incident for this target.
	var closed *Incident
	for i := len(m.incidents) - 1; i >= 0; i-- {
		if m.incidents[i].TargetID == e.target.ID && m.incidents[i].End == 0 {
			m.incidents[i].End = now
			c := m.incidents[i]
			closed = &c
			break
		}
	}
	if to == StatusDown || to == StatusDegraded {
		m.nextIncID++
		inc := Incident{ID: m.nextIncID, TargetID: e.target.ID, Target: e.target.Name, Status: to, Reason: e.health.lastReason, Start: now}
		m.incidents = append(m.incidents, inc)
		if len(m.incidents) > 200 {
			m.incidents = m.incidents[len(m.incidents)-200:]
		}
		return &inc
	}
	return closed
}

func (m *Monitor) view(e *entry) TargetView {
	items := e.ring.items()
	v := TargetView{Target: e.target, Status: e.health.status, Since: e.health.since, Stats: computeStats(items)}
	if n := len(items); n > 0 {
		last := items[n-1]
		v.LastSample = &last
	}
	from := max(0, len(items)-60)
	v.Spark = make([]Spark, 0, len(items)-from)
	for _, s := range items[from:] {
		v.Spark = append(v.Spark, Spark{T: s.Time, Ms: s.LatencyMs, OK: s.OK})
	}
	return v
}

// Targets returns all targets with live state, sorted by name.
func (m *Monitor) Targets() []TargetView {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]TargetView, 0, len(m.entries))
	for _, e := range m.entries {
		out = append(out, m.view(e))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Get returns one target's view.
func (m *Monitor) Get(id string) (TargetView, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.entries[id]
	if !ok {
		return TargetView{}, false
	}
	return m.view(e), true
}

// Samples returns up to limit newest samples for id, oldest first.
func (m *Monitor) Samples(id string, limit int) ([]Sample, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.entries[id]
	if !ok {
		return nil, false
	}
	items := e.ring.items()
	if limit > 0 && len(items) > limit {
		items = items[len(items)-limit:]
	}
	return items, true
}

// Incidents returns up to limit incidents, newest first.
func (m *Monitor) Incidents(limit int) []Incident {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := len(m.incidents)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]Incident, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, m.incidents[i])
	}
	return out
}

// Snapshot is the initial state sent to a new WebSocket client.
func (m *Monitor) Snapshot() Event {
	return Event{Type: "snapshot", Targets: m.Targets(), Incidents: m.Incidents(50)}
}

func (m *Monitor) broadcastTargets() {
	m.cfg.OnEvent(Event{Type: "targets", Targets: m.Targets()})
}

// persist writes the target list atomically (write temp file, then rename).
func (m *Monitor) persist() {
	if m.cfg.StatePath == "" {
		return
	}
	m.mu.RLock()
	list := make([]Target, 0, len(m.entries))
	for _, e := range m.entries {
		list = append(list, e.target)
	}
	m.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool { return list[i].Created.Before(list[j].Created) })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(m.cfg.StatePath), 0o755); err != nil {
		m.cfg.Log.Warn("persist failed", "err", err)
		return
	}
	tmp := m.cfg.StatePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err == nil {
		err = os.Rename(tmp, m.cfg.StatePath)
		if err != nil {
			m.cfg.Log.Warn("persist failed", "err", err)
		}
	}
}

// Load reads targets from path (if it exists) and registers them.
func (m *Monitor) Load(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var list []Target
	if err := json.Unmarshal(data, &list); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	n := 0
	for _, t := range list {
		if _, err := m.Add(t); err != nil {
			m.cfg.Log.Warn("skipping target", "name", t.Name, "err", err)
			continue
		}
		n++
	}
	return n, nil
}
