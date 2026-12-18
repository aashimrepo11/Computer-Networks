// Package ratelimit is a per-key token-bucket limiter used to protect the
// on-demand diagnostic endpoints from abuse.
package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter allows Burst requests at once, refilled at Rate tokens/second.
type Limiter struct {
	Rate  float64
	Burst float64

	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
	sweep   time.Time
}

// New creates a limiter.
func New(rate, burst float64) *Limiter {
	return &Limiter{Rate: rate, Burst: burst, buckets: make(map[string]*bucket), now: time.Now}
}

// Allow consumes one token for key and reports whether the request may proceed.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.Burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = min(l.Burst, b.tokens+now.Sub(b.last).Seconds()*l.Rate)
	b.last = now

	// Periodically forget idle (fully refilled) buckets to bound memory.
	if now.Sub(l.sweep) > time.Minute {
		l.sweep = now
		for k, v := range l.buckets {
			if now.Sub(v.last).Seconds()*l.Rate >= l.Burst {
				delete(l.buckets, k)
			}
		}
		l.buckets[key] = b
	}

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
