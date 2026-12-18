package monitor

import (
	"math"
	"sort"
)

// ring is a fixed-capacity circular buffer of samples.
type ring struct {
	buf  []Sample
	next int
	full bool
}

func newRing(n int) *ring { return &ring{buf: make([]Sample, n)} }

func (r *ring) push(s Sample) {
	r.buf[r.next] = s
	r.next = (r.next + 1) % len(r.buf)
	if r.next == 0 {
		r.full = true
	}
}

// items returns samples oldest→newest.
func (r *ring) items() []Sample {
	if !r.full {
		return append([]Sample(nil), r.buf[:r.next]...)
	}
	out := make([]Sample, 0, len(r.buf))
	out = append(out, r.buf[r.next:]...)
	return append(out, r.buf[:r.next]...)
}

// percentile uses linear interpolation between closest ranks on sorted xs.
func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	rank := p / 100 * float64(len(sorted)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	frac := rank - float64(lo)
	return sorted[lo] + (sorted[hi]-sorted[lo])*frac
}

func round2(x float64) float64 { return math.Round(x*100) / 100 }

// computeStats summarises samples. Latency stats only use successful probes.
// Jitter follows RFC 3550 §6.4.1: a running estimate J += (|D| - J)/16 over
// the differences between consecutive successful latencies.
func computeStats(samples []Sample) Stats {
	st := Stats{Samples: len(samples)}
	if len(samples) == 0 {
		return st
	}
	var (
		lat    []float64
		sum    float64
		jitter float64
		prev   = -1.0
	)
	for _, s := range samples {
		if !s.OK {
			continue
		}
		lat = append(lat, s.LatencyMs)
		sum += s.LatencyMs
		if prev >= 0 {
			jitter += (math.Abs(s.LatencyMs-prev) - jitter) / 16
		}
		prev = s.LatencyMs
	}
	okCount := len(lat)
	st.Availability = round2(100 * float64(okCount) / float64(len(samples)))
	st.LossPct = round2(100 - st.Availability)
	if okCount == 0 {
		return st
	}
	sort.Float64s(lat)
	st.AvgMs = round2(sum / float64(okCount))
	st.MinMs = round2(lat[0])
	st.MaxMs = round2(lat[okCount-1])
	st.P50Ms = round2(percentile(lat, 50))
	st.P95Ms = round2(percentile(lat, 95))
	st.P99Ms = round2(percentile(lat, 99))
	st.JitterMs = round2(jitter)
	return st
}
