package forwarder

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestCachedCompressedRData(t *testing.T) {
	// Both names in RDATA point into the question in the upstream packet.
	for _, tc := range []struct {
		name  string
		typ   uint16
		rdata []byte
		want  []byte
	}{
		{"literal dot", 5, []byte{3, 'A', '.', 'b', 0xc0, 0x0c}, append([]byte{3, 'A', '.', 'b'}, encodeName("example.com")...)},
		{"CNAME", 5, []byte{3, 'w', 'w', 'w', 0xc0, 0x0c}, encodeName("www.example.com")},
		{"MX", 15, []byte{0, 10, 0xc0, 0x0c}, append([]byte{0, 10}, encodeName("example.com")...)},
		{"SOA", 6, append([]byte{0xc0, 0x0c, 0xc0, 0x0c}, make([]byte, 20)...), append(append(encodeName("example.com"), encodeName("example.com")...), make([]byte, 20)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := buildResponse(1, "example.com", tc.typ, 1, nil, nil, 0, false)
			binary.BigEndian.PutUint16(packet[6:8], 1)
			packet = append(packet, 0xc0, 0x0c)
			header := make([]byte, 10)
			binary.BigEndian.PutUint16(header, tc.typ)
			binary.BigEndian.PutUint16(header[2:], 1)
			binary.BigEndian.PutUint32(header[4:], 300)
			binary.BigEndian.PutUint16(header[8:], uint16(len(tc.rdata)))
			packet = append(append(packet, header...), tc.rdata...)

			_, answers, authority, err := parseResponse(packet)
			if err != nil {
				t.Fatal(err)
			}
			cache := newCache(CacheConfig{Enabled: true, MaxSize: 10})
			key := cacheKey{Name: "example.com", Type: tc.typ}
			cache.Put(key, 0, answers, authority)
			hit := cache.Get(key)
			if hit == nil {
				t.Fatal("cache miss")
			}
			// A different question changes pointer offsets in the rebuilt packet.
			rebuilt := buildResponse(2, "longer.example.com", tc.typ, 1, hit.Answers, hit.Authority, 0, false)
			_, got, _, err := parseResponse(rebuilt)
			if err != nil || len(got) != 1 {
				t.Fatalf("parse rebuilt response: answers=%d err=%v", len(got), err)
			}
			if !bytes.Equal(got[0].RData, tc.want) {
				t.Fatalf("RDATA = %x, want %x", got[0].RData, tc.want)
			}
		})
	}
}

func TestRejectTruncatedCompressedRData(t *testing.T) {
	packet := buildResponse(1, "example.com", 5, 1, nil, nil, 0, false)
	binary.BigEndian.PutUint16(packet[6:8], 1)
	packet = append(packet, 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 1, 0, 1, 0xc0)
	if _, _, _, err := parseResponse(packet); err == nil {
		t.Fatal("truncated compression pointer accepted")
	}
}
