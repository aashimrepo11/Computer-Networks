package dnsclient

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

// buildResponse crafts a reply to query q containing an A record and a
// CNAME whose names use compression pointers back to the question (offset 12).
func buildResponse(q []byte, tc bool) []byte {
	resp := append([]byte(nil), q...)
	flags := uint16(1<<15 | 1<<8 | 1<<7) // QR, RD, RA
	if tc {
		flags |= 1 << 9
	}
	binary.BigEndian.PutUint16(resp[2:], flags)
	binary.BigEndian.PutUint16(resp[6:], 2) // ANCOUNT
	// CNAME: name=ptr(12), type, class, ttl, rdlen, rdata = "www" + ptr(12)
	resp = append(resp, 0xC0, 12)
	resp = binary.BigEndian.AppendUint16(resp, TypeCNAME)
	resp = binary.BigEndian.AppendUint16(resp, ClassIN)
	resp = binary.BigEndian.AppendUint32(resp, 300)
	resp = binary.BigEndian.AppendUint16(resp, 6)
	resp = append(resp, 3, 'w', 'w', 'w', 0xC0, 12)
	// A: name=ptr(12), 93.184.216.34
	resp = append(resp, 0xC0, 12)
	resp = binary.BigEndian.AppendUint16(resp, TypeA)
	resp = binary.BigEndian.AppendUint16(resp, ClassIN)
	resp = binary.BigEndian.AppendUint32(resp, 60)
	resp = binary.BigEndian.AppendUint16(resp, 4)
	resp = append(resp, 93, 184, 216, 34)
	return resp
}

func TestBuildAndParse(t *testing.T) {
	q, err := BuildQuery(0xBEEF, "example.com.", TypeA)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	if got := q[12 : 12+len(want)]; string(got) != string(want) {
		t.Fatalf("qname encoding = %v, want %v", got, want)
	}
	m, err := Parse(buildResponse(q, false))
	if err != nil {
		t.Fatal(err)
	}
	if m.Header.ID != 0xBEEF || !m.Header.QR || !m.Header.RA {
		t.Fatalf("bad header: %+v", m.Header)
	}
	if len(m.Questions) != 1 || m.Questions[0].Name != "example.com" {
		t.Fatalf("questions = %+v", m.Questions)
	}
	if len(m.Answers) != 2 {
		t.Fatalf("answers = %+v", m.Answers)
	}
	if a := m.Answers[0]; a.Type != "CNAME" || a.Value != "www.example.com" || a.TTL != 300 {
		t.Errorf("cname = %+v", a)
	}
	if a := m.Answers[1]; a.Type != "A" || a.Value != "93.184.216.34" {
		t.Errorf("a = %+v", a)
	}
}

func TestRejectsBadNames(t *testing.T) {
	long := make([]byte, 64)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := BuildQuery(1, string(long)+".com", TypeA); err == nil {
		t.Error("expected error for 64-octet label")
	}
	if _, err := BuildQuery(1, "a..com", TypeA); err == nil {
		t.Error("expected error for empty label")
	}
}

func TestPointerLoopDetected(t *testing.T) {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[4:], 1)
	msg = append(msg, 0xC0, 12) // pointer to itself
	if _, err := Parse(msg); err == nil {
		t.Fatal("expected pointer loop error")
	}
}

func TestTruncatedParse(t *testing.T) {
	for i := 0; i < 12; i++ {
		if _, err := Parse(make([]byte, i)); err == nil {
			t.Fatalf("len %d: expected error", i)
		}
	}
}

// TestQueryTCPFallback runs a fake resolver whose UDP answer has TC set and
// checks the client retries over TCP with length-prefixed framing.
func TestQueryTCPFallback(t *testing.T) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	port := udp.LocalAddr().(*net.UDPAddr).Port
	tcp, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Skip("tcp port busy:", err)
	}
	defer tcp.Close()

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			// A stray datagram with the wrong ID must be ignored by the client.
			bogus := buildResponse(buf[:n], false)
			bogus[0] ^= 0xFF
			_, _ = udp.WriteTo(bogus, addr)
			_, _ = udp.WriteTo(buildResponse(buf[:n], true), addr)
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			var l [2]byte
			if _, err := io.ReadFull(c, l[:]); err == nil {
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err == nil {
					r := buildResponse(q, false)
					_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
				}
			}
			c.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, err := (&Client{}).Query(ctx, udp.LocalAddr().String(), "example.com", TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || res.Transport != "tcp" {
		t.Errorf("expected TCP fallback, got %+v", res)
	}
	if res.Rcode != "NOERROR" || len(res.Answers) != 2 {
		t.Errorf("unexpected result %+v", res)
	}
}
