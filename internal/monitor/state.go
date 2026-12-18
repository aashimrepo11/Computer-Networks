package monitor

// Thresholds controls hysteresis: how many consecutive bad/good probes it
// takes to change state. This suppresses alert flapping from a single lost
// packet or one slow response.
type Thresholds struct {
	Fail    int // consecutive failures before DOWN (and slow probes before DEGRADED)
	Recover int // consecutive healthy probes before returning to UP
}

// health is the per-target state machine:
//
//	pending ──ok──▶ up ◀──recover──┐
//	   │            │ ▲            │
//	   │        slow│ │recover     │
//	   │            ▼ │            │
//	   └──fail──▶ degraded ──fail──▶ down
type health struct {
	status     Status
	since      int64
	failStreak int
	slowStreak int
	goodStreak int
	lastReason string
}

// observe feeds one probe outcome in and reports a transition, if any.
func (h *health) observe(ok, slow bool, reason string, now int64, th Thresholds) (changed bool) {
	switch {
	case !ok:
		h.failStreak++
		h.slowStreak, h.goodStreak = 0, 0
	case slow:
		h.slowStreak++
		h.failStreak, h.goodStreak = 0, 0
	default:
		h.goodStreak++
		h.failStreak, h.slowStreak = 0, 0
	}

	next := h.status
	switch {
	case h.failStreak >= th.Fail:
		next = StatusDown
	case h.status == StatusPending && ok:
		// First successful sample decides the initial state immediately.
		next = StatusUp
		if slow {
			next = StatusDegraded
		}
	case h.status == StatusUp && h.slowStreak >= th.Fail:
		next = StatusDegraded
	case h.status == StatusDown && ok && (h.goodStreak+h.slowStreak) >= th.Recover:
		next = StatusUp
		if slow {
			next = StatusDegraded
		}
	case h.status == StatusDegraded && h.goodStreak >= th.Recover:
		next = StatusUp
	}
	if next != StatusUp && reason != "" {
		h.lastReason = reason
	}
	if next == h.status {
		return false
	}
	h.status = next
	h.since = now
	return true
}
