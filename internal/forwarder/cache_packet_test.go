package forwarder

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestPacketCachePreservesSectionsAndAgesTTL(t *testing.T) {
	c := newCache(CacheConfig{Enabled: true, MaxSize: 10})
	key := cacheKey{Name: "example.com", Type: 1}
	answer := &RR{Name: "example.com", Type: 1, Class: 1, TTL: 200, RData: []byte{1, 2, 3, 4}}
	packet := buildResponse(1, key.Name, key.Type, 1, []*RR{answer}, nil, 0, false)
	packet[3] |= 0x20 // AD flag
	binary.BigEndian.PutUint16(packet[10:12], 1)
	packet = append(packet, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0) // OPT with DO flag
	c.PutPacket(key, packet)
	c.mu.Lock()
	ent := c.items[key].Value.(*cacheEntry)
	ent.storedAt = ent.storedAt.Add(-5 * time.Second)
	ent.expires = ent.expires.Add(-5 * time.Second)
	c.mu.Unlock()
	hit := c.Get(key)
	if hit == nil || hit.Packet[3]&0x20 == 0 || binary.BigEndian.Uint16(hit.Packet[10:12]) != 1 || hit.Packet[len(hit.Packet)-4] != 128 {
		t.Fatalf("flags or OPT lost: %+v", hit)
	}
	_, answers, _, err := parseResponse(hit.Packet)
	if err != nil || len(answers) != 1 || answers[0].TTL > 195 || answers[0].TTL < 194 {
		t.Fatalf("aged answer: %+v, %v", answers, err)
	}
}

func TestPacketCacheNegativeAndErrors(t *testing.T) {
	c := newCache(CacheConfig{Enabled: true, NegativeTTL: 50})
	key := cacheKey{Name: "example.com", Type: 1}
	soaData := append(append(encodeName("ns.example.com"), encodeName("host.example.com")...), make([]byte, 20)...)
	binary.BigEndian.PutUint32(soaData[len(soaData)-4:], 20)
	soa := &RR{Name: "example.com", Type: 6, Class: 1, TTL: 30, RData: soaData}
	for _, rcode := range []int{2, 5} {
		c.PutPacket(key, buildResponse(1, key.Name, 1, 1, nil, []*RR{soa}, rcode, false))
		if c.Get(key) != nil {
			t.Fatalf("cached error %d", rcode)
		}
	}
	c.PutPacket(key, buildResponse(1, key.Name, 1, 1, nil, nil, 3, false))
	if c.Get(key) != nil {
		t.Fatal("cached negative response without SOA")
	}
	c.PutPacket(key, buildResponse(1, key.Name, 1, 1, nil, []*RR{soa}, 3, false))
	hit := c.Get(key)
	if hit == nil {
		t.Fatal("negative response not cached")
	}
	_, _, authority, err := parseResponse(hit.Packet)
	if err != nil || len(authority) != 1 || authority[0].TTL > 20 || authority[0].TTL < 19 {
		t.Fatalf("negative TTL: %+v, %v", authority, err)
	}
}

func TestPacketCacheStaleTTL(t *testing.T) {
	c := newCache(CacheConfig{Enabled: true, ServeStale: true})
	key := cacheKey{Name: "example.com", Type: 1}
	answer := &RR{Name: key.Name, Type: 1, Class: 1, TTL: 10, RData: []byte{1, 2, 3, 4}}
	c.PutPacket(key, buildResponse(1, key.Name, 1, 1, []*RR{answer}, nil, 0, false))
	c.mu.Lock()
	c.items[key].Value.(*cacheEntry).expires = time.Now().Add(-time.Second)
	c.mu.Unlock()
	hit := c.Get(key)
	if hit == nil || !hit.Stale {
		t.Fatal("stale response missing")
	}
	_, answers, _, err := parseResponse(hit.Packet)
	if err != nil || len(answers) != 1 || answers[0].TTL != 0 {
		t.Fatalf("stale TTL: %+v, %v", answers, err)
	}
}

func TestCacheQueryIsolationAndStaleFallback(t *testing.T) {
	s := testServer(t)
	s.cache = newCache(CacheConfig{Enabled: true, ServeStale: true})
	data := buildQuery(t, "example.com", 1)
	q, err := parseQuery(data)
	if err != nil {
		t.Fatal(err)
	}
	key := cacheKey{Name: q.QName, Type: q.QType, Query: "udp:true:true:" + string(data[2:])}
	answer := &RR{Name: q.QName, Type: 1, Class: 1, TTL: 10, RData: []byte{1, 2, 3, 4}}
	s.cache.PutPacket(key, buildResponse(q.ID, q.QName, q.QType, q.QClass, []*RR{answer}, nil, 0, false))
	newID := append([]byte(nil), data...)
	binary.BigEndian.PutUint16(newID, 0x5678)
	newQ, _ := parseQuery(newID)
	hit := s.forwardWithCache(newQ, newID, nil, 1, 1, AddressFamilyConfig{}, "udp")
	if binary.BigEndian.Uint16(hit) != newQ.ID || rcodeOf(hit) != 0 {
		t.Fatal("cached ID was not rewritten")
	}
	changed := append([]byte(nil), data...)
	changed[len(changed)-1] = 3
	changedQ, _ := parseQuery(changed)
	if rcodeOf(s.forwardWithCache(changedQ, changed, nil, 1, 1, AddressFamilyConfig{}, "udp")) != 2 {
		t.Fatal("class shared cache entry")
	}
	changed = append([]byte(nil), data...)
	changed[3] |= 0x10 // CD flag
	changedQ, _ = parseQuery(changed)
	if rcodeOf(s.forwardWithCache(changedQ, changed, nil, 1, 1, AddressFamilyConfig{}, "udp")) != 2 {
		t.Fatal("flags shared cache entry")
	}
	if rcodeOf(s.forwardWithCache(q, data, nil, 1, 1, AddressFamilyConfig{}, "tcp")) != 2 {
		t.Fatal("transport shared cache entry")
	}
	s.cache.mu.Lock()
	s.cache.items[key].Value.(*cacheEntry).expires = time.Now().Add(-time.Second)
	s.cache.mu.Unlock()
	stale := s.forwardWithCache(q, data, nil, 1, 1, AddressFamilyConfig{}, "udp")
	_, answers, _, err := parseResponse(stale)
	if err != nil || len(answers) != 1 || answers[0].TTL != 0 {
		t.Fatalf("stale fallback: %+v, %v", answers, err)
	}
}

func TestWholePacketLifetime(t *testing.T) {
	key := cacheKey{Name: "example.com", Type: 1}
	a := &RR{Name: key.Name, Type: 1, TTL: 300, RData: []byte{1, 2, 3, 4}}
	for _, section := range []int{8, 10} {
		c := newCache(CacheConfig{Enabled: true})
		packet := buildResponse(1, key.Name, 1, 1, []*RR{a}, nil, 0, false)
		binary.BigEndian.PutUint16(packet[section:], 1)
		packet = appendRRs(packet, []*RR{{Name: "ns.example.com", Type: 1, TTL: 30, RData: a.RData}})
		c.PutPacket(key, packet)
		if c.Get(key) == nil {
			t.Fatal("missing packet")
		}
		ent := c.items[key].Value.(*cacheEntry)
		if got := ent.expires.Sub(ent.storedAt); got != 30*time.Second {
			t.Fatalf("section %d lifetime %v", section, got)
		}
	}
}

func scriptedUDP(t *testing.T, replies ...func() []byte) []UpstreamServer {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		for _, reply := range replies {
			_, addr, err := conn.ReadFrom(make([]byte, 512))
			if err != nil {
				return
			}
			if _, err = conn.WriteTo(reply(), addr); err != nil {
				return
			}
		}
	}()
	return mustUpstreams(t, conn.LocalAddr().String())
}

func TestInvalidResponseCannotWin(t *testing.T) {
	s := testServer(t)
	data := buildQuery(t, "example.com", 1)
	q, _ := parseQuery(data)
	bad := func() []byte { return buildResponse(q.ID+1, q.QName, 1, 1, nil, nil, 0, false) }
	servers := scriptedUDP(t, bad, bad)
	if got := s.forwardQuery(data, servers, 1, 1); got != nil {
		t.Fatalf("accepted wrong ID: %x", got)
	}
	addr := startFakeUpstreamTCP(t, "5.6.7.8", 30*time.Millisecond)
	servers = append(servers, mustUpstreams(t, "tcp://"+addr)...)
	got := s.forwardQuery(data, servers, 1, 1)
	_, vals := parseAnswers(t, got)
	if len(vals) != 1 || vals[0] != "5.6.7.8" {
		t.Fatalf("answers %v", vals)
	}
}

func TestStaleRefresh(t *testing.T) {
	for _, mode := range []string{"NXDOMAIN", "zero TTL", "deadline", "concurrent refresh"} {
		t.Run(mode, func(t *testing.T) {
			s := testServer(t)
			c := newCache(CacheConfig{Enabled: true, ServeStale: true})
			s.cache = c
			data := buildQuery(t, "example.com", 1)
			q, _ := parseQuery(data)
			answer := func(ttl uint32) []byte {
				return buildResponse(q.ID, q.QName, 1, 1, []*RR{{Name: q.QName, Type: 1, TTL: ttl, RData: []byte{1, 2, 3, 4}}}, nil, 0, false)
			}
			fail := func() []byte { return buildResponse(q.ID, q.QName, 1, 1, nil, nil, 2, false) }
			var key cacheKey
			ready := make(chan struct{})
			refresh := func() []byte {
				<-ready
				switch mode {
				case "deadline":
					c.mu.Lock()
					c.items[key].Value.(*cacheEntry).expires = time.Now().Add(-31 * time.Second)
					c.mu.Unlock()
					return fail()
				case "zero TTL":
					return answer(0)
				case "concurrent refresh":
					c.PutPacket(key, answer(60))
				}
				return buildResponse(q.ID, q.QName, 1, 1, nil, nil, 3, false)
			}
			servers := scriptedUDP(t, refresh, fail)
			key = cacheKey{Name: q.QName, Type: 1, Upstream: servers[0].Raw, Query: "udp:true:true:" + string(data[2:])}
			c.PutPacket(key, answer(10))
			c.items[key].Value.(*cacheEntry).expires = time.Now().Add(-time.Second)
			close(ready)
			call := func() int { return rcodeOf(s.forwardWithCache(q, data, servers, 1, 1, AddressFamilyConfig{}, "udp")) }
			want := map[string]int{"NXDOMAIN": 3, "zero TTL": 0, "deadline": 2, "concurrent refresh": 3}
			if got := call(); got != want[mode] {
				t.Fatalf("refresh rcode %d", got)
			}
			if mode == "concurrent refresh" {
				if hit := c.Get(key); hit == nil || hit.Stale {
					t.Fatal("newer cache entry lost")
				}
			} else if got := call(); got != 2 {
				t.Fatalf("obsolete response returned: %d", got)
			}
		})
	}
}

func TestMaxTTL(t *testing.T) {
	cfg := defaultConfig()
	if cfg.Cache.MaxTTL != 0 {
		t.Fatal("expected no default TTL cap")
	}
	for _, limit := range []int{-1, 0, 1, 86400, 86401} {
		cfg.Cache.MaxTTL = limit
		if (cfg.validate("config.yaml") == nil) != (limit >= 0) {
			t.Fatalf("unexpected validation for %d", limit)
		}
	}
	for _, tc := range []struct {
		limit          int
		upstream, want uint32
	}{{0, 172800, 172800}, {172800, 259200, 172800}, {172800, 172800, 172800}, {86400, 172800, 86400}, {7200, 14400, 7200}, {86400, 300, 300}} {
		s := testServer(t)
		s.cache = newCache(CacheConfig{Enabled: true, MaxTTL: tc.limit})
		data := buildQuery(t, "example.com", 1)
		q, _ := parseQuery(data)
		reply := func() []byte {
			return buildResponse(q.ID, q.QName, 1, 1, []*RR{{Name: q.QName, Type: 1, TTL: tc.upstream, RData: []byte{1, 2, 3, 4}}}, nil, 0, false)
		}
		servers := scriptedUDP(t, reply, func() []byte { return buildResponse(q.ID, q.QName, 1, 1, nil, nil, 3, false) })
		call := func() []byte { return s.forwardWithCache(q, data, servers, 1, 1, AddressFamilyConfig{}, "udp") }
		for i := 0; i < 2; i++ {
			_, answers, _, err := parseResponse(call())
			if err != nil || len(answers) != 1 || answers[0].TTL > tc.want || answers[0].TTL < tc.want-1 {
				t.Fatalf("TTL mismatch %+v request %d: %v", tc, i, err)
			}
		}
		ent := s.cache.order.Front().Value.(*cacheEntry)
		if ent.expires.Sub(ent.storedAt) != time.Duration(tc.want)*time.Second {
			t.Fatalf("wrong lifetime %+v", tc)
		}
		ent.expires = time.Now().Add(-time.Second)
		if rcodeOf(call()) != 3 {
			t.Fatal("expired entry did not query upstream")
		}
	}
}

func TestMaxTTLMixedRecords(t *testing.T) {
	key := cacheKey{Name: "example.com", Type: 1}
	for _, short := range []uint32{0, 300} {
		c := newCache(CacheConfig{Enabled: true, MaxTTL: 172800})
		rr := func(ttl uint32) *RR { return &RR{Name: key.Name, Type: 1, TTL: ttl, RData: []byte{1, 2, 3, 4}} }
		packet := buildResponse(1, key.Name, 1, 1, []*RR{rr(short), rr(259200)}, nil, 0, false)
		ent := c.packetEntry(key, packet)
		_, ans, _, err := parseResponse(packet)
		if err != nil || len(ans) != 2 || ans[0].TTL != short || ans[1].TTL != 172800 {
			t.Fatalf("mixed TTLs: %v %v", ans, err)
		}
		if (ent == nil) != (short == 0) {
			t.Fatalf("unexpected cache admission for TTL %d", short)
		}
	}
}
