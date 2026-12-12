package forwarder

import (
	"encoding/binary"
	"fmt"
	"strings"
)

var qtypeName = map[uint16]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
	16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY",
}

func normalize(name string) string {
	return strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(name), ".")))
}

func encodeName(name string) []byte {
	name = normalize(name)
	if name == "" {
		return []byte{0}
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		b := []byte(label)
		if len(b) > 63 {
			b = b[:63]
		}
		out = append(out, byte(len(b)))
		out = append(out, b...)
	}
	return append(out, 0)
}

func decodeName(data []byte, off int) (string, int, error) {
	return readName(data, off, nil)
}

func readName(data []byte, off int, wire *[]byte) (string, int, error) {
	var labels []string
	size := 1
	jumped := false
	nextOff := off
	seen := map[int]bool{}
	for {
		if off >= len(data) {
			return "", 0, fmt.Errorf("name out of bounds")
		}
		ln := int(data[off])
		if ln == 0 {
			if wire != nil {
				*wire = append(*wire, 0)
			}
			if !jumped {
				nextOff = off + 1
			}
			break
		}
		if ln&0xC0 == 0xC0 {
			if off+1 >= len(data) {
				return "", 0, fmt.Errorf("pointer truncated")
			}
			ptr := ((ln & 0x3F) << 8) | int(data[off+1])
			if seen[ptr] || ptr >= len(data) {
				return "", 0, fmt.Errorf("pointer loop")
			}
			seen[ptr] = true
			if !jumped {
				nextOff = off + 2
			}
			jumped = true
			off = ptr
			continue
		}
		if ln&0xC0 != 0 {
			return "", 0, fmt.Errorf("invalid label")
		}
		off++
		if off+ln > len(data) {
			return "", 0, fmt.Errorf("label truncated")
		}
		size += ln + 1
		if size > 255 {
			return "", 0, fmt.Errorf("name too long")
		}
		if wire != nil {
			*wire = append(*wire, data[off-1:off+ln]...)
		} else {
			labels = append(labels, string(data[off:off+ln]))
		}
		off += ln
	}
	return strings.Join(labels, "."), nextOff, nil
}

type RR struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RData []byte
}

type Query struct {
	ID       uint16
	QName    string
	QType    uint16
	QClass   uint16
	QDOff    int
	extRCode byte
}

func parseQuery(data []byte) (*Query, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("packet too short")
	}
	qd := binary.BigEndian.Uint16(data[4:6])
	if qd != 1 {
		return nil, fmt.Errorf("qdcount != 1")
	}
	qname, off, err := decodeName(data, 12)
	if err != nil {
		return nil, err
	}
	if off+4 > len(data) {
		return nil, fmt.Errorf("question truncated")
	}
	return &Query{
		ID:     binary.BigEndian.Uint16(data[0:2]),
		QName:  normalize(qname),
		QType:  binary.BigEndian.Uint16(data[off:]),
		QClass: binary.BigEndian.Uint16(data[off+2:]),
		QDOff:  off + 4,
	}, nil
}

func parseRR(data []byte, off int) (*RR, int, error) {
	name, off, err := decodeName(data, off)
	if err != nil {
		return nil, 0, err
	}
	if off+10 > len(data) {
		return nil, 0, fmt.Errorf("rr truncated")
	}
	rr := &RR{
		Name:  normalize(name),
		Type:  binary.BigEndian.Uint16(data[off:]),
		Class: binary.BigEndian.Uint16(data[off+2:]),
		TTL:   binary.BigEndian.Uint32(data[off+4:]),
	}
	rdlen := int(binary.BigEndian.Uint16(data[off+8:]))
	off += 10
	if off+rdlen > len(data) {
		return nil, 0, fmt.Errorf("rdata truncated")
	}
	rr.RData, err = expandRData(data, off, rdlen, rr.Type)
	if err != nil {
		return nil, 0, err
	}
	return rr, off + rdlen, nil
}

// Expand names while their compression pointers still refer to the original packet.
func expandRData(data []byte, off, length int, typ uint16) ([]byte, error) {
	end := off + length
	pos := off
	var out []byte
	copyBytes := func(n int) error {
		if n < 0 || pos+n > end {
			return fmt.Errorf("rdata truncated")
		}
		out = append(out, data[pos:pos+n]...)
		pos += n
		return nil
	}
	copyName := func() error {
		_, next, err := readName(data, pos, &out)
		if err != nil {
			return err
		}
		if next > end {
			return fmt.Errorf("rdata name truncated")
		}
		pos = next
		return nil
	}

	var prefix, names, suffix int
	switch typ {
	case 2, 3, 4, 5, 7, 8, 9, 12, 39: // single domain name
		names = 1
	case 6: // SOA: two names followed by five uint32 values
		names, suffix = 2, 20
	case 14, 17: // MINFO, RP
		names = 2
	case 15, 18, 21, 36: // MX, AFSDB, RT, KX
		prefix, names = 2, 1
	case 26: // PX
		prefix, names = 2, 2
	case 33: // SRV
		prefix, names = 6, 1
	case 35: // NAPTR: order, preference, three character strings, replacement
		if err := copyBytes(4); err != nil {
			return nil, err
		}
		for i := 0; i < 3; i++ {
			if pos >= end {
				return nil, fmt.Errorf("rdata truncated")
			}
			if err := copyBytes(1 + int(data[pos])); err != nil {
				return nil, err
			}
		}
		names = 1
	default:
		return append([]byte(nil), data[off:end]...), nil
	}
	if err := copyBytes(prefix); err != nil {
		return nil, err
	}
	for i := 0; i < names; i++ {
		if err := copyName(); err != nil {
			return nil, err
		}
	}
	if err := copyBytes(suffix); err != nil {
		return nil, err
	}
	if pos != end {
		return nil, fmt.Errorf("unexpected rdata length")
	}
	return out, nil
}

func parseResponse(data []byte) (*Query, []*RR, []*RR, error) {
	q, err := parseQuery(data)
	if err != nil {
		return nil, nil, nil, err
	}
	an := int(binary.BigEndian.Uint16(data[6:8]))
	ns := int(binary.BigEndian.Uint16(data[8:10]))
	off := q.QDOff
	var answers, authority []*RR
	for i := 0; i < an; i++ {
		rr, n, err := parseRR(data, off)
		if err != nil {
			return nil, nil, nil, err
		}
		answers, off = append(answers, rr), n
	}
	for i := 0; i < ns; i++ {
		rr, n, err := parseRR(data, off)
		if err != nil {
			return nil, nil, nil, err
		}
		authority, off = append(authority, rr), n
	}
	for i := 0; i < int(binary.BigEndian.Uint16(data[10:12])); i++ {
		rr, n, err := parseRR(data, off)
		if err != nil {
			return nil, nil, nil, err
		}
		if rr.Type == 41 {
			q.extRCode = byte(rr.TTL >> 24)
		}
		off = n
	}
	if off != len(data) {
		return nil, nil, nil, fmt.Errorf("unexpected trailing response data")
	}
	return q, answers, authority, nil
}

func rcodeOf(data []byte) int {
	if len(data) < 4 {
		return 2
	}
	return int(binary.BigEndian.Uint16(data[2:4]) & 0xF)
}

func buildResponse(qid uint16, qname string, qtype, qclass uint16, answers, authority []*RR, rcode int, aa bool) []byte {
	flags := uint16(0x8000) // QR
	if aa {
		flags |= 0x0400
	}
	flags |= 0x0100 // RD
	flags |= 0x0080 // RA
	flags |= uint16(rcode & 0xF)
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:], qid)
	binary.BigEndian.PutUint16(out[2:], flags)
	binary.BigEndian.PutUint16(out[4:], 1)
	binary.BigEndian.PutUint16(out[6:], uint16(len(answers)))
	binary.BigEndian.PutUint16(out[8:], uint16(len(authority)))
	out = append(out, encodeName(qname)...)
	var tmp [4]byte
	binary.BigEndian.PutUint16(tmp[0:], qtype)
	binary.BigEndian.PutUint16(tmp[2:], qclass)
	out = append(out, tmp[:]...)
	out = appendRRs(out, answers)
	out = appendRRs(out, authority)
	return out
}

func appendRRs(out []byte, rrs []*RR) []byte {
	for _, rr := range rrs {
		out = append(out, encodeName(rr.Name)...)
		var h [10]byte
		binary.BigEndian.PutUint16(h[0:], rr.Type)
		class := rr.Class
		if class == 0 {
			class = 1
		}
		binary.BigEndian.PutUint16(h[2:], class)
		binary.BigEndian.PutUint32(h[4:], rr.TTL)
		binary.BigEndian.PutUint16(h[8:], uint16(len(rr.RData)))
		out = append(out, h[:]...)
		out = append(out, rr.RData...)
	}
	return out
}

func typeName(t uint16) string {
	if n, ok := qtypeName[t]; ok {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}
