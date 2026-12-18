package dnsclient

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// DialFunc matches net.Dialer.DialContext so callers can inject a guarded dialer.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Client sends queries to a single upstream resolver.
type Client struct {
	Dial    DialFunc
	Retries int // extra UDP attempts after the first (default 1)
}

// Result is the outcome of one lookup.
type Result struct {
	Server    string        `json:"server"`
	Name      string        `json:"name"`
	Type      string        `json:"type"`
	Rcode     string        `json:"rcode"`
	Transport string        `json:"transport"` // "udp" or "tcp"
	RTT       time.Duration `json:"-"`
	RTTMs     float64       `json:"rttMs"`
	Answers   []Record      `json:"answers"`
	Truncated bool          `json:"truncated"`
	Attempts  int           `json:"attempts"`
}

// ErrIDMismatch is returned when the resolver's reply doesn't match our query ID.
var ErrIDMismatch = errors.New("dns: response ID mismatch")

// Query resolves name/qtype against server ("host:port"; port defaults to 53).
func (c *Client) Query(ctx context.Context, server, name string, qtype uint16) (*Result, error) {
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	dial := c.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	retries := c.Retries
	if retries <= 0 {
		retries = 1
	}

	res := &Result{Server: server, Name: name, Type: TypeName(qtype), Transport: "udp"}
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		res.Attempts++
		msg, rtt, err := c.exchangeUDP(ctx, dial, server, name, qtype)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		res.RTT = rtt
		if msg.Header.TC {
			// RFC 7766: a truncated UDP answer must be retried over TCP.
			res.Truncated = true
			res.Transport = "tcp"
			tmsg, trtt, err := c.exchangeTCP(ctx, dial, server, name, qtype)
			if err != nil {
				return res, fmt.Errorf("tcp fallback: %w", err)
			}
			msg, res.RTT = tmsg, rtt+trtt
		}
		return finish(res, msg), nil
	}
	return res, lastErr
}

func finish(res *Result, msg *Message) *Result {
	res.Rcode = RcodeName(msg.Header.Rcode)
	res.Answers = msg.Answers
	if res.Answers == nil {
		res.Answers = []Record{}
	}
	res.RTTMs = float64(res.RTT.Microseconds()) / 1000
	return res
}

func newID() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:]) // random IDs make off-path spoofing harder
	return binary.BigEndian.Uint16(b[:])
}

func (c *Client) exchangeUDP(ctx context.Context, dial DialFunc, server, name string, qtype uint16) (*Message, time.Duration, error) {
	id := newID()
	q, err := BuildQuery(id, name, qtype)
	if err != nil {
		return nil, 0, err
	}
	conn, err := dial(ctx, "udp", server)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(3 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	start := time.Now()
	if _, err := conn.Write(q); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, 0, err
		}
		rtt := time.Since(start)
		msg, err := Parse(buf[:n])
		if err != nil {
			return nil, 0, err
		}
		// Ignore stray datagrams that don't match our transaction.
		if msg.Header.ID != id || !msg.Header.QR {
			continue
		}
		return msg, rtt, nil
	}
}

func (c *Client) exchangeTCP(ctx context.Context, dial DialFunc, server, name string, qtype uint16) (*Message, time.Duration, error) {
	id := newID()
	q, err := BuildQuery(id, name, qtype)
	if err != nil {
		return nil, 0, err
	}
	start := time.Now()
	conn, err := dial(ctx, "tcp", server)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	// DNS over TCP prefixes each message with a 2-byte length (RFC 1035 §4.2.2).
	frame := binary.BigEndian.AppendUint16(make([]byte, 0, len(q)+2), uint16(len(q)))
	frame = append(frame, q...)
	if _, err := conn.Write(frame); err != nil {
		return nil, 0, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, 0, err
	}
	body := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, 0, err
	}
	msg, err := Parse(body)
	if err != nil {
		return nil, 0, err
	}
	if msg.Header.ID != id {
		return nil, 0, ErrIDMismatch
	}
	return msg, time.Since(start), nil
}
