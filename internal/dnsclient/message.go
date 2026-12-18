// Package dnsclient is a from-scratch DNS stub resolver (RFC 1035).
//
// It builds and parses DNS wire-format messages by hand — header, question,
// resource records and name compression pointers — and talks to a resolver
// over UDP, falling back to TCP when the response is truncated (TC bit).
package dnsclient

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Record types supported by the client.
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	ClassIN   uint16 = 1
)

var typeNames = map[uint16]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeMX: "MX", TypeTXT: "TXT", TypeAAAA: "AAAA",
}

// TypeName returns the mnemonic for a record type (e.g. "AAAA").
func TypeName(t uint16) string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}

// ParseType converts a mnemonic such as "mx" into its numeric type.
func ParseType(s string) (uint16, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return TypeA, nil
	}
	for t, n := range typeNames {
		if n == s {
			return t, nil
		}
	}
	return 0, fmt.Errorf("unsupported record type %q", s)
}

// Response codes (RCODE) from the header.
var rcodeNames = map[uint8]string{
	0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED",
}

// RcodeName returns the mnemonic for a response code.
func RcodeName(r uint8) string {
	if n, ok := rcodeNames[r]; ok {
		return n
	}
	return fmt.Sprintf("RCODE%d", r)
}

// Header is the fixed 12-byte DNS header.
type Header struct {
	ID      uint16
	QR      bool  // response flag
	Opcode  uint8 // 4 bits
	AA      bool  // authoritative answer
	TC      bool  // truncated
	RD      bool  // recursion desired
	RA      bool  // recursion available
	Rcode   uint8 // 4 bits
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

// Question is one entry of the question section.
type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

// Record is a decoded resource record.
type Record struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

// Message is a full DNS message.
type Message struct {
	Header     Header
	Questions  []Question
	Answers    []Record
	Authority  []Record
	Additional []Record
}

var (
	errShort       = errors.New("dns: message too short")
	errLabelTooBig = errors.New("dns: label longer than 63 octets")
	errNameTooBig  = errors.New("dns: name longer than 255 octets")
	errPtrLoop     = errors.New("dns: compression pointer loop")
)

// BuildQuery encodes a standard recursive query for name/qtype.
func BuildQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	buf := make([]byte, 12, 512)
	binary.BigEndian.PutUint16(buf[0:], id)
	// Flags: QR=0, OPCODE=0 (QUERY), RD=1.
	binary.BigEndian.PutUint16(buf[2:], 1<<8)
	binary.BigEndian.PutUint16(buf[4:], 1) // QDCOUNT
	var err error
	if buf, err = appendName(buf, name); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	buf = binary.BigEndian.AppendUint16(buf, ClassIN)
	return buf, nil
}

func appendName(buf []byte, name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return append(buf, 0), nil
	}
	if len(name) > 253 {
		return nil, errNameTooBig
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 {
			return nil, fmt.Errorf("dns: empty label in %q", name)
		}
		if len(label) > 63 {
			return nil, errLabelTooBig
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	return append(buf, 0), nil
}

// Parse decodes a wire-format DNS message.
func Parse(msg []byte) (*Message, error) {
	if len(msg) < 12 {
		return nil, errShort
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	m := &Message{Header: Header{
		ID:      binary.BigEndian.Uint16(msg[0:]),
		QR:      flags&(1<<15) != 0,
		Opcode:  uint8(flags>>11) & 0xF,
		AA:      flags&(1<<10) != 0,
		TC:      flags&(1<<9) != 0,
		RD:      flags&(1<<8) != 0,
		RA:      flags&(1<<7) != 0,
		Rcode:   uint8(flags & 0xF),
		QDCount: binary.BigEndian.Uint16(msg[4:]),
		ANCount: binary.BigEndian.Uint16(msg[6:]),
		NSCount: binary.BigEndian.Uint16(msg[8:]),
		ARCount: binary.BigEndian.Uint16(msg[10:]),
	}}
	off := 12
	for i := 0; i < int(m.Header.QDCount); i++ {
		name, n, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		off = n
		if off+4 > len(msg) {
			return nil, errShort
		}
		m.Questions = append(m.Questions, Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(msg[off:]),
			Class: binary.BigEndian.Uint16(msg[off+2:]),
		})
		off += 4
	}
	sections := []struct {
		count uint16
		dst   *[]Record
	}{
		{m.Header.ANCount, &m.Answers},
		{m.Header.NSCount, &m.Authority},
		{m.Header.ARCount, &m.Additional},
	}
	for _, s := range sections {
		for i := 0; i < int(s.count); i++ {
			rr, n, err := readRecord(msg, off)
			if err != nil {
				// A truncated message may legitimately end mid-section.
				if m.Header.TC {
					return m, nil
				}
				return nil, err
			}
			off = n
			*s.dst = append(*s.dst, rr)
		}
	}
	return m, nil
}

func readRecord(msg []byte, off int) (Record, int, error) {
	name, off, err := readName(msg, off)
	if err != nil {
		return Record{}, 0, err
	}
	if off+10 > len(msg) {
		return Record{}, 0, errShort
	}
	rtype := binary.BigEndian.Uint16(msg[off:])
	ttl := binary.BigEndian.Uint32(msg[off+4:])
	rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
	off += 10
	if off+rdlen > len(msg) {
		return Record{}, 0, errShort
	}
	rdata := msg[off : off+rdlen]
	value, err := decodeRdata(msg, off, rtype, rdata)
	if err != nil {
		return Record{}, 0, err
	}
	return Record{Name: name, Type: TypeName(rtype), TTL: ttl, Value: value}, off + rdlen, nil
}

func decodeRdata(msg []byte, off int, rtype uint16, rdata []byte) (string, error) {
	switch rtype {
	case TypeA:
		if len(rdata) != 4 {
			return "", fmt.Errorf("dns: bad A rdata length %d", len(rdata))
		}
		return netip.AddrFrom4([4]byte(rdata)).String(), nil
	case TypeAAAA:
		if len(rdata) != 16 {
			return "", fmt.Errorf("dns: bad AAAA rdata length %d", len(rdata))
		}
		return netip.AddrFrom16([16]byte(rdata)).String(), nil
	case TypeCNAME, TypeNS:
		name, _, err := readName(msg, off)
		return name, err
	case TypeMX:
		if len(rdata) < 3 {
			return "", errShort
		}
		pref := binary.BigEndian.Uint16(rdata)
		name, _, err := readName(msg, off+2)
		return fmt.Sprintf("%d %s", pref, name), err
	case TypeTXT:
		var parts []string
		for i := 0; i < len(rdata); {
			l := int(rdata[i])
			if i+1+l > len(rdata) {
				return "", errShort
			}
			parts = append(parts, string(rdata[i+1:i+1+l]))
			i += 1 + l
		}
		return strings.Join(parts, ""), nil
	default:
		return fmt.Sprintf("\\# %d %x", len(rdata), rdata), nil
	}
}

// readName decodes a (possibly compressed) domain name starting at off and
// returns the name plus the offset just past it in the original stream.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	end := -1 // offset after the name in the original position
	hops := 0
	total := 0
	for {
		if off >= len(msg) {
			return "", 0, errShort
		}
		l := int(msg[off])
		switch l & 0xC0 {
		case 0x00:
			if l == 0 {
				if end < 0 {
					end = off + 1
				}
				name := strings.Join(labels, ".")
				if name == "" {
					name = "."
				}
				return name, end, nil
			}
			if off+1+l > len(msg) {
				return "", 0, errShort
			}
			total += l + 1
			if total > 255 {
				return "", 0, errNameTooBig
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			off += 1 + l
		case 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errShort
			}
			if end < 0 {
				end = off + 2
			}
			hops++
			if hops > 32 {
				return "", 0, errPtrLoop
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
		default:
			return "", 0, fmt.Errorf("dns: unsupported label type 0x%x", l&0xC0)
		}
	}
}
