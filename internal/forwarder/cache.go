package forwarder

import (
	"container/list"
	"encoding/binary"
	"sync"
	"time"
)

type Cache struct {
	enabled     bool
	maxSize     int
	maxTTL      int
	negativeTTL int
	serveStale  bool

	mu                      sync.Mutex
	items                   map[cacheKey]*list.Element
	order                   *list.List // LRU: front = least recently used
	hits, misses, evictions int
}

type cacheKey struct {
	Name     string
	Type     uint16
	Upstream string
	Query    string
}

type cacheEntry struct {
	key       cacheKey
	rcode     int
	answers   []*RR
	authority []*RR
	storedAt  time.Time
	expires   time.Time
	packet    []byte
	ttls      []int
}

type cacheHit struct {
	RCode     int
	Answers   []*RR
	Authority []*RR
	Packet    []byte
	Stale     bool
	entry     *cacheEntry
}

func newCache(c CacheConfig) *Cache {
	return &Cache{
		enabled: c.Enabled, maxSize: c.MaxSize, maxTTL: c.MaxTTL,
		negativeTTL: c.NegativeTTL, serveStale: c.ServeStale,
		items: map[cacheKey]*list.Element{}, order: list.New(),
	}
}

func aged(rrs []*RR, age time.Duration) []*RR {
	secs := uint32(age / time.Second)
	out := make([]*RR, 0, len(rrs))
	for _, rr := range rrs {
		cp := *rr
		cp.RData = append([]byte(nil), rr.RData...)
		if cp.TTL > secs {
			cp.TTL -= secs
		} else {
			cp.TTL = 0
		}
		out = append(out, &cp)
	}
	return out
}

func (c *Cache) Get(key cacheKey) *cacheHit {
	return c.lookup(key, false)
}

func (c *Cache) lookup(key cacheKey, deferStale bool) *cacheHit {
	if !c.enabled {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	el, ok := c.items[key]
	if !ok {
		c.misses++
		return nil
	}
	ent := el.Value.(*cacheEntry)
	if now.Before(ent.expires) {
		c.hits++
		c.order.MoveToBack(el)
		age := now.Sub(ent.storedAt)
		if ent.packet != nil {
			return &cacheHit{Packet: agePacket(ent.packet, ent.ttls, age)}
		}
		return &cacheHit{RCode: ent.rcode, Answers: aged(ent.answers, age),
			Authority: aged(ent.authority, age)}
	}
	if c.serveStale && now.Before(ent.expires.Add(30*time.Second)) {
		if deferStale {
			return &cacheHit{Stale: true, entry: ent}
		}
		c.hits++
		if ent.packet != nil {
			return &cacheHit{Packet: agePacket(ent.packet, ent.ttls, time.Duration(1<<32)*time.Second), Stale: true}
		}
		return &cacheHit{RCode: ent.rcode, Answers: aged(ent.answers, now.Sub(ent.storedAt)),
			Authority: aged(ent.authority, now.Sub(ent.storedAt)), Stale: true}
	}
	c.order.Remove(el)
	delete(c.items, key)
	c.misses++
	return nil
}

func (c *Cache) Put(key cacheKey, rcode int, answers, authority []*RR) {
	if !c.enabled {
		return
	}
	if rcode != 0 && rcode != 3 {
		return
	}
	var ttl int
	if len(answers) == 0 {
		ttl = c.negativeTTL
	} else {
		ttl = int(answers[0].TTL)
		for _, rr := range answers[1:] {
			if int(rr.TTL) < ttl {
				ttl = int(rr.TTL)
			}
		}
	}
	if c.maxTTL > 0 {
		ttl = min(ttl, c.maxTTL)
	}
	if ttl <= 0 {
		return
	}

	now := time.Now()
	ent := &cacheEntry{key: key, rcode: rcode,
		answers: c.copyRRs(answers), authority: c.copyRRs(authority),
		storedAt: now, expires: now.Add(time.Duration(ttl) * time.Second)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.order.Remove(el)
	}
	el := c.order.PushBack(ent)
	c.items[key] = el
	for c.maxSize > 0 && c.order.Len() > c.maxSize {
		front := c.order.Front()
		c.order.Remove(front)
		delete(c.items, front.Value.(*cacheEntry).key)
		c.evictions++
	}
}

func agePacket(packet []byte, ttls []int, age time.Duration) []byte {
	out := append([]byte(nil), packet...)
	seconds := uint64(age / time.Second)
	for _, off := range ttls {
		ttl := binary.BigEndian.Uint32(out[off:])
		if uint64(ttl) <= seconds {
			ttl = 0
		} else {
			ttl -= uint32(seconds)
		}
		binary.BigEndian.PutUint32(out[off:], ttl)
	}
	return out
}

// PutPacket retains the original wire layout so compression, flags and all sections survive a cache hit.
func (c *Cache) PutPacket(key cacheKey, packet []byte) {
	if ent := c.packetEntry(key, append([]byte(nil), packet...)); ent != nil {
		c.replacePacket(key, nil, ent)
	}
}

func (c *Cache) limitTTL(ttl uint32) uint32 {
	if c.maxTTL > 0 && uint64(ttl) > uint64(c.maxTTL) {
		return uint32(c.maxTTL)
	}
	return ttl
}

// packetEntry caps the outgoing packet in place and stores a private copy.
func (c *Cache) packetEntry(key cacheKey, packet []byte) *cacheEntry {
	if !c.enabled || len(packet) < 12 || packet[2]&0x80 == 0 || packet[2]&0x02 != 0 {
		return nil
	}
	rcode := rcodeOf(packet)
	if rcode != 0 && rcode != 3 {
		return nil
	}
	q, err := parseQuery(packet)
	if err != nil || q.QName != key.Name || q.QType != key.Type {
		return nil
	}
	answers := int(binary.BigEndian.Uint16(packet[6:8]))
	authority := int(binary.BigEndian.Uint16(packet[8:10]))
	additional := int(binary.BigEndian.Uint16(packet[10:12]))
	off := q.QDOff
	var ttls []int
	var soaTTLs []int
	negativeTTL := -1
	hasAnswer := false
	for i := 0; i < answers+authority+additional; i++ {
		_, header, err := decodeName(packet, off)
		if err != nil || header+10 > len(packet) {
			return nil
		}
		typ := binary.BigEndian.Uint16(packet[header:])
		ttl := int(binary.BigEndian.Uint32(packet[header+4:]))
		rdata := header + 10
		end := rdata + int(binary.BigEndian.Uint16(packet[header+8:]))
		if end > len(packet) {
			return nil
		}
		if typ == 41 && i < answers+authority {
			return nil
		}
		if typ != 41 { // OPT TTL contains EDNS flags, not a lifetime.
			ttls = append(ttls, header+4)
			if c.maxTTL > 0 {
				binary.BigEndian.PutUint32(packet[header+4:], c.limitTTL(uint32(ttl)))
			}
		} else if packet[header+4] != 0 { // Extended RCODE is nonzero.
			return nil
		}
		if i < answers && (typ == q.QType || q.QType == 255) {
			hasAnswer = true
		}
		if i >= answers && i < answers+authority && typ == 6 {
			soaTTLs = append(soaTTLs, header+4)
			_, p, err := decodeName(packet, rdata)
			if err != nil || p > end {
				return nil
			}
			_, p, err = decodeName(packet, p)
			if err != nil || p+20 != end {
				return nil
			}
			minimum := int(binary.BigEndian.Uint32(packet[p+16:]))
			if negativeTTL < 0 {
				negativeTTL = min(ttl, minimum)
			} else {
				negativeTTL = min(negativeTTL, ttl, minimum)
			}
		}
		off = end
	}
	if off != len(packet) || len(ttls) == 0 {
		return nil
	}
	negative := rcode == 3 || answers == 0 || (!hasAnswer && negativeTTL >= 0)
	if negative && (negativeTTL < 0 || c.negativeTTL <= 0) {
		return nil
	}
	// The entire packet expires with its shortest-lived non-OPT record.
	lifetime := int(binary.BigEndian.Uint32(packet[ttls[0]:]))
	for _, p := range ttls[1:] {
		lifetime = min(lifetime, int(binary.BigEndian.Uint32(packet[p:])))
	}
	if negative {
		lifetime = min(lifetime, negativeTTL, c.negativeTTL)
	}
	if lifetime <= 0 {
		return nil
	}
	stored := append([]byte(nil), packet...)
	if negative {
		for _, p := range soaTTLs {
			binary.BigEndian.PutUint32(stored[p:], uint32(lifetime))
		}
	}
	now := time.Now()
	return &cacheEntry{key: key, packet: stored, ttls: ttls, storedAt: now, expires: now.Add(time.Duration(lifetime) * time.Second)}
}

// A late refresh must not replace a newer entry or undo its invalidation.
func (c *Cache) replacePacket(key cacheKey, previous, ent *cacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el := c.items[key]
	if previous != nil && (el == nil || el.Value != previous) {
		return
	}
	if el != nil {
		c.order.Remove(el)
		delete(c.items, key)
	}
	if ent == nil {
		return
	}
	c.items[key] = c.order.PushBack(ent)
	for c.maxSize > 0 && c.order.Len() > c.maxSize {
		front := c.order.Front()
		c.order.Remove(front)
		delete(c.items, front.Value.(*cacheEntry).key)
		c.evictions++
	}
}

func (c *Cache) copyRRs(in []*RR) []*RR {
	out := make([]*RR, 0, len(in))
	for _, rr := range in {
		cp := *rr
		cp.TTL = c.limitTTL(cp.TTL)
		cp.RData = append([]byte(nil), rr.RData...)
		out = append(out, &cp)
	}
	return out
}

func (c *Cache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = map[cacheKey]*list.Element{}
	c.order.Init()
}

func (c *Cache) Stats() (size, hits, misses, evictions int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items), c.hits, c.misses, c.evictions
}
