package forwarder

import (
	"container/list"
	"sync"
	"time"
)

type Cache struct {
	enabled     bool
	maxSize     int
	minTTL      int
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
}

type cacheEntry struct {
	key       cacheKey
	rcode     int
	answers   []*RR
	authority []*RR
	storedAt  time.Time
	expires   time.Time
}

type cacheHit struct {
	RCode     int
	Answers   []*RR
	Authority []*RR
}

func newCache(c CacheConfig) *Cache {
	return &Cache{
		enabled: c.Enabled, maxSize: c.MaxSize, minTTL: c.MinTTL,
		maxTTL: c.MaxTTL, negativeTTL: c.NegativeTTL, serveStale: c.ServeStale,
		items: map[cacheKey]*list.Element{}, order: list.New(),
	}
}

func (c *Cache) clamp(ttl int) int {
	if c.maxTTL > 0 && ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	if ttl < c.minTTL {
		ttl = c.minTTL
	}
	if ttl < 0 {
		ttl = 0
	}
	return ttl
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
	if !c.enabled {
		return nil
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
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
		return &cacheHit{RCode: ent.rcode, Answers: aged(ent.answers, age),
			Authority: aged(ent.authority, age)}
	}
	if c.serveStale && now.Before(ent.expires.Add(30*time.Second)) {
		c.hits++
		return &cacheHit{RCode: ent.rcode, Answers: ent.answers,
			Authority: ent.authority}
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
	ttl = c.clamp(ttl)
	if ttl <= 0 {
		return
	}

	// Match answer TTLs to the clamped cache lifetime.
	storedAnswers := copyRRs(answers)
	for _, rr := range storedAnswers {
		rr.TTL = uint32(ttl)
	}
	now := time.Now()
	ent := &cacheEntry{key: key, rcode: rcode,
		answers: storedAnswers, authority: copyRRs(authority),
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

func copyRRs(in []*RR) []*RR {
	out := make([]*RR, 0, len(in))
	for _, rr := range in {
		cp := *rr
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
