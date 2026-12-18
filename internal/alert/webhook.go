// Package alert delivers status-change notifications to a webhook.
// The payload carries both "content" (Discord) and "text" (Slack), so one
// URL from either service works without configuration.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/aashimrepo11/computer-networks/internal/monitor"
)

// Webhook posts JSON alerts with retry and exponential backoff.
type Webhook struct {
	URL     string
	Client  *http.Client
	Retries int
}

var emoji = map[monitor.Status]string{
	monitor.StatusUp:       "✅",
	monitor.StatusDegraded: "⚠️",
	monitor.StatusDown:     "🔴",
}

// Format renders a one-line human message for a transition.
func Format(t monitor.Transition) string {
	msg := fmt.Sprintf("%s **%s** (%s %s) is %s",
		emoji[t.To], t.Target.Name, t.Target.Type, t.Target.Address, upper(t.To))
	if t.To != monitor.StatusUp && t.Reason != "" {
		msg += " — " + t.Reason
	}
	if t.To == monitor.StatusUp {
		msg += fmt.Sprintf(" (was %s)", t.From)
	}
	msg += fmt.Sprintf(" · availability %.1f%%, p95 %.0f ms", t.Stats.Availability, t.Stats.P95Ms)
	return msg
}

func upper(s monitor.Status) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}

// Notify implements monitor.Notifier.
func (w *Webhook) Notify(ctx context.Context, t monitor.Transition) error {
	text := Format(t)
	body, _ := json.Marshal(map[string]any{
		"content": text,
		"text":    text,
		"event": map[string]any{
			"target": t.Target.Name, "address": t.Target.Address, "type": t.Target.Type,
			"from": t.From, "to": t.To, "reason": t.Reason, "at": t.At.UTC().Format(time.RFC3339),
		},
	})
	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	retries := w.Retries
	if retries <= 0 {
		retries = 3
	}
	backoff := 500 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return ctx.Err()
			}
			backoff *= 2
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		resp.Body.Close()
		if resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("webhook returned %s", resp.Status)
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return lastErr // client error: retrying won't help
		}
	}
	return lastErr
}
