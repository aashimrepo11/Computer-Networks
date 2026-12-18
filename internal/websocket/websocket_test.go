package websocket

import (
	"bufio"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAcceptKeyRFCExample(t *testing.T) {
	// RFC 6455 §1.3 worked example.
	if got := AcceptKey("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("AcceptKey = %q", got)
	}
}

func TestFrameLengthEncoding(t *testing.T) {
	cases := map[int]int{0: 2, 125: 2, 126: 4, 65535: 4, 65536: 10}
	for n, hdr := range cases {
		f := appendFrame(nil, true, OpBinary, make([]byte, n))
		if len(f)-n != hdr {
			t.Errorf("payload %d: header %d bytes, want %d", n, len(f)-n, hdr)
		}
		if f[0] != 0x82 {
			t.Errorf("payload %d: first byte %#x", n, f[0])
		}
	}
}

// maskedFrame builds a client→server frame.
func maskedFrame(fin bool, op byte, payload []byte) []byte {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	out := []byte{b0}
	switch n := len(payload); {
	case n <= 125:
		out = append(out, 0x80|byte(n))
	default:
		out = append(out, 0x80|126)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
	}
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	out = append(out, mask[:]...)
	for i, c := range payload {
		out = append(out, c^mask[i%4])
	}
	return out
}

func dial(t *testing.T, url string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	req := "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("bad handshake: %d %v", resp.StatusCode, resp.Header)
	}
	return c, br
}

func readServerFrame(t *testing.T, br *bufio.Reader) (byte, []byte) {
	t.Helper()
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		t.Fatal(err)
	}
	if h[1]&0x80 != 0 {
		t.Fatal("server frames must not be masked")
	}
	n := int(h[1] & 0x7F)
	if n == 126 {
		var e [2]byte
		io.ReadFull(br, e[:])
		n = int(binary.BigEndian.Uint16(e[:]))
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(br, p); err != nil {
		t.Fatal(err)
	}
	return h[0] & 0x0F, p
}

func TestEchoFragmentedAndPing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r, nil)
		if err != nil {
			return
		}
		for {
			op, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			_ = c.WriteMessage(op, msg)
		}
	}))
	defer srv.Close()
	c, br := dial(t, srv.URL)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))

	// Fragmented text message with a ping interleaved between fragments.
	c.Write(maskedFrame(false, OpText, []byte("hello, ")))
	c.Write(maskedFrame(true, OpPing, []byte("hb")))
	c.Write(maskedFrame(true, OpContinuation, []byte(strings.Repeat("w", 200))))

	op, p := readServerFrame(t, br)
	if op != OpPong || string(p) != "hb" {
		t.Fatalf("expected pong 'hb', got op=%d %q", op, p)
	}
	op, p = readServerFrame(t, br)
	if op != OpText || string(p) != "hello, "+strings.Repeat("w", 200) {
		t.Fatalf("echo mismatch: op=%d len=%d", op, len(p))
	}

	// Close handshake: server must answer with a close frame.
	c.Write(maskedFrame(true, OpClose, []byte{0x03, 0xE8}))
	op, p = readServerFrame(t, br)
	if op != OpClose || binary.BigEndian.Uint16(p) != 1000 {
		t.Fatalf("expected close 1000, got op=%d %v", op, p)
	}
}

func TestRejectsUnmaskedClientFrame(t *testing.T) {
	errs := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r, nil)
		if err != nil {
			return
		}
		_, _, err = c.ReadMessage()
		errs <- err
	}))
	defer srv.Close()
	c, _ := dial(t, srv.URL)
	defer c.Close()
	c.Write(appendFrame(nil, true, OpText, []byte("x")))
	select {
	case err := <-errs:
		if err != ErrUnmasked {
			t.Fatalf("err = %v, want ErrUnmasked", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout")
	}
}

func TestHubBroadcast(t *testing.T) {
	hub := NewHub(slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r, nil)
		if err != nil {
			return
		}
		hub.Serve(c, []byte(`{"type":"hello"}`))
	}))
	defer srv.Close()
	c, br := dial(t, srv.URL)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, p := readServerFrame(t, br); string(p) != `{"type":"hello"}` {
		t.Fatalf("hello = %q", p)
	}
	for hub.Count() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	hub.Broadcast([]byte("tick"))
	if _, p := readServerFrame(t, br); string(p) != "tick" {
		t.Fatalf("broadcast = %q", p)
	}
}

func TestBadHandshake(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Upgrade(w, r, nil)
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 400 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
}
