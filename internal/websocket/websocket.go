// Package websocket is a minimal server-side WebSocket implementation (RFC 6455)
// written on top of net/http connection hijacking: opening handshake, frame
// encoding/decoding, client masking, fragmentation, ping/pong and close.
package websocket

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Opcodes (RFC 6455 §5.2).
const (
	OpContinuation byte = 0x0
	OpText         byte = 0x1
	OpBinary       byte = 0x2
	OpClose        byte = 0x8
	OpPing         byte = 0x9
	OpPong         byte = 0xA
)

// The magic GUID appended to the client key (RFC 6455 §1.3).
const acceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// MaxMessageSize bounds a reassembled incoming message.
const MaxMessageSize = 64 << 10

var (
	ErrNotWebSocket = errors.New("websocket: not a websocket handshake")
	ErrUnmasked     = errors.New("websocket: client frame not masked")
	ErrTooLarge     = errors.New("websocket: message too large")
	ErrClosed       = errors.New("websocket: connection closed")
)

// Conn is an upgraded WebSocket connection.
type Conn struct {
	conn   net.Conn
	br     *bufio.Reader
	wmu    sync.Mutex // serialises frame writes
	closed bool
}

// AcceptKey computes Sec-WebSocket-Accept for a client's Sec-WebSocket-Key.
func AcceptKey(key string) string {
	h := sha1.Sum([]byte(key + acceptGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}

// Upgrade performs the opening handshake and hijacks the HTTP connection.
// checkOrigin may be nil to accept any origin.
func Upgrade(w http.ResponseWriter, r *http.Request, checkOrigin func(*http.Request) bool) (*Conn, error) {
	if r.Method != http.MethodGet ||
		!headerHasToken(r.Header, "Connection", "upgrade") ||
		!headerHasToken(r.Header, "Upgrade", "websocket") {
		http.Error(w, "expected websocket upgrade", http.StatusBadRequest)
		return nil, ErrNotWebSocket
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "unsupported websocket version", http.StatusUpgradeRequired)
		return nil, ErrNotWebSocket
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if raw, err := base64.StdEncoding.DecodeString(key); err != nil || len(raw) != 16 {
		http.Error(w, "bad Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, ErrNotWebSocket
	}
	if checkOrigin != nil && !checkOrigin(r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return nil, ErrNotWebSocket
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return nil, ErrNotWebSocket
	}
	nc, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + AcceptKey(key) + "\r\n\r\n"
	_ = nc.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := nc.Write([]byte(resp)); err != nil {
		nc.Close()
		return nil, err
	}
	_ = nc.SetDeadline(time.Time{})
	return &Conn{conn: nc, br: rw.Reader}, nil
}

// appendFrame encodes a single unmasked (server→client) frame.
func appendFrame(dst []byte, fin bool, opcode byte, payload []byte) []byte {
	b0 := opcode & 0x0F
	if fin {
		b0 |= 0x80
	}
	dst = append(dst, b0)
	switch n := len(payload); {
	case n <= 125:
		dst = append(dst, byte(n))
	case n <= 0xFFFF:
		dst = append(dst, 126)
		dst = binary.BigEndian.AppendUint16(dst, uint16(n))
	default:
		dst = append(dst, 127)
		dst = binary.BigEndian.AppendUint64(dst, uint64(n))
	}
	return append(dst, payload...)
}

// WriteMessage sends a complete message in one frame.
func (c *Conn) WriteMessage(opcode byte, payload []byte) error {
	return c.writeFrame(opcode, payload, 10*time.Second)
}

func (c *Conn) writeFrame(opcode byte, payload []byte, timeout time.Duration) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed {
		return ErrClosed
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := c.conn.Write(appendFrame(nil, true, opcode, payload))
	return err
}

// Ping sends a ping control frame (used as an application-level keepalive so
// idle-timeout proxies don't drop the connection).
func (c *Conn) Ping() error { return c.writeFrame(OpPing, nil, 5*time.Second) }

type frame struct {
	fin     bool
	opcode  byte
	payload []byte
}

func (c *Conn) readFrame() (frame, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return frame{}, err
	}
	f := frame{fin: hdr[0]&0x80 != 0, opcode: hdr[0] & 0x0F}
	if hdr[0]&0x70 != 0 {
		return frame{}, errors.New("websocket: reserved bits set without extension")
	}
	masked := hdr[1]&0x80 != 0
	if !masked {
		return frame{}, ErrUnmasked // RFC 6455 §5.1: clients MUST mask
	}
	length := uint64(hdr[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return frame{}, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return frame{}, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	isControl := f.opcode&0x8 != 0
	if isControl && (length > 125 || !f.fin) {
		return frame{}, errors.New("websocket: invalid control frame")
	}
	if length > MaxMessageSize {
		return frame{}, ErrTooLarge
	}
	var mask [4]byte
	if _, err := io.ReadFull(c.br, mask[:]); err != nil {
		return frame{}, err
	}
	f.payload = make([]byte, length)
	if _, err := io.ReadFull(c.br, f.payload); err != nil {
		return frame{}, err
	}
	for i := range f.payload {
		f.payload[i] ^= mask[i%4]
	}
	return f, nil
}

// ReadMessage returns the next data message, reassembling fragments and
// transparently answering pings and close frames.
func (c *Conn) ReadMessage() (byte, []byte, error) {
	var (
		msgOp byte
		buf   []byte
		inMsg bool
	)
	for {
		f, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}
		switch f.opcode {
		case OpPing:
			if err := c.writeFrame(OpPong, f.payload, 5*time.Second); err != nil {
				return 0, nil, err
			}
			continue
		case OpPong:
			continue
		case OpClose:
			code := uint16(1005)
			if len(f.payload) >= 2 {
				code = binary.BigEndian.Uint16(f.payload)
			}
			c.closeWith(code, "")
			return 0, nil, fmt.Errorf("%w (code %d)", ErrClosed, code)
		case OpContinuation:
			if !inMsg {
				return 0, nil, errors.New("websocket: unexpected continuation frame")
			}
		case OpText, OpBinary:
			if inMsg {
				return 0, nil, errors.New("websocket: new message before previous finished")
			}
			msgOp, inMsg = f.opcode, true
		default:
			return 0, nil, fmt.Errorf("websocket: unknown opcode 0x%x", f.opcode)
		}
		if len(buf)+len(f.payload) > MaxMessageSize {
			return 0, nil, ErrTooLarge
		}
		buf = append(buf, f.payload...)
		if f.fin {
			return msgOp, buf, nil
		}
	}
}

func (c *Conn) closeWith(code uint16, reason string) {
	payload := binary.BigEndian.AppendUint16(nil, code)
	payload = append(payload, reason...)
	_ = c.writeFrame(OpClose, payload, 2*time.Second)
	c.wmu.Lock()
	c.closed = true
	c.wmu.Unlock()
	c.conn.Close()
}

// Close sends a normal-closure frame and closes the TCP connection.
func (c *Conn) Close() error {
	c.closeWith(1000, "bye")
	return nil
}

// RemoteAddr returns the peer address.
func (c *Conn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }
