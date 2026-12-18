// Package monitor schedules probes, keeps a rolling window of results per
// target, computes latency/availability statistics and tracks health state
// transitions (incidents) with hysteresis.
package monitor

import (
	"time"

	"github.com/aashimrepo11/computer-networks/internal/probe"
)

// Status is a target's health.
type Status string

const (
	StatusPending  Status = "pending"
	StatusUp       Status = "up"
	StatusDegraded Status = "degraded"
	StatusDown     Status = "down"
)

// Target is a monitored endpoint. JSON field names form the public API.
type Target struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Type         probe.Kind `json:"type"`
	Address      string     `json:"address"`
	IntervalSec  int        `json:"intervalSec"`
	TimeoutMs    int        `json:"timeoutMs"`
	ExpectStatus int        `json:"expectStatus,omitempty"`
	Resolver     string     `json:"resolver,omitempty"`
	RecordType   string     `json:"recordType,omitempty"`
	// Latency above this marks the target degraded (0 = disabled).
	SlowMs  int       `json:"slowMs,omitempty"`
	Created time.Time `json:"created"`
}

// Spec converts the target into a probe specification.
func (t Target) Spec() probe.Spec {
	return probe.Spec{
		Kind:         t.Type,
		Address:      t.Address,
		Timeout:      time.Duration(t.TimeoutMs) * time.Millisecond,
		ExpectStatus: t.ExpectStatus,
		Resolver:     t.Resolver,
		RecordType:   t.RecordType,
	}
}

// Sample is one stored probe result.
type Sample struct {
	TargetID string `json:"targetId"`
	Time     int64  `json:"t"` // unix ms
	probe.Result
}

// Stats summarises the rolling window for a target.
type Stats struct {
	Samples      int     `json:"samples"`
	Availability float64 `json:"availability"` // % of successful probes
	LossPct      float64 `json:"lossPct"`
	AvgMs        float64 `json:"avgMs"`
	MinMs        float64 `json:"minMs"`
	MaxMs        float64 `json:"maxMs"`
	P50Ms        float64 `json:"p50Ms"`
	P95Ms        float64 `json:"p95Ms"`
	P99Ms        float64 `json:"p99Ms"`
	JitterMs     float64 `json:"jitterMs"`
}

// Incident is a period during which a target was not healthy.
type Incident struct {
	ID       int64  `json:"id"`
	TargetID string `json:"targetId"`
	Target   string `json:"target"`
	Status   Status `json:"status"` // down or degraded
	Reason   string `json:"reason"`
	Start    int64  `json:"start"`         // unix ms
	End      int64  `json:"end,omitempty"` // 0 while ongoing
}

// TargetView is a target together with its live state, as served by the API.
type TargetView struct {
	Target
	Status     Status  `json:"status"`
	Since      int64   `json:"since"`
	LastSample *Sample `json:"last,omitempty"`
	Stats      Stats   `json:"stats"`
	Spark      []Spark `json:"spark"`
}

// Spark is a compact point for sparklines.
type Spark struct {
	T  int64   `json:"t"`
	Ms float64 `json:"ms"`
	OK bool    `json:"ok"`
}

// Event is pushed to WebSocket clients.
type Event struct {
	Type      string       `json:"type"` // sample | status | targets | snapshot
	Sample    *Sample      `json:"sample,omitempty"`
	Target    *TargetView  `json:"target,omitempty"`
	Incident  *Incident    `json:"incident,omitempty"`
	Targets   []TargetView `json:"targets,omitempty"`
	Incidents []Incident   `json:"incidents,omitempty"`
}
