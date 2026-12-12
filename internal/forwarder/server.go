package forwarder

import (
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Server struct {
	cfg        *Config
	configPath string
	rules      []ForwardRule
	cache      *Cache
	mu         sync.RWMutex // guards cfg/rules (written on reload)

	defaultUpstream []UpstreamServer
	upstreamMu      sync.Mutex
	upstreamCache   []UpstreamServer
	upstreamAt      time.Time

	queries   atomic.Uint64
	fwdCnt    atomic.Uint64
	cacheHits atomic.Uint64
	blocked   atomic.Uint64
}

func newServer(cfg *Config, path string) (*Server, error) {
	rules, err := loadForwards(cfg.Forwards, filepath.Dir(path))
	if err != nil {
		return nil, err
	}

	defUp, err := parseUpstreamList(cfg.Upstream.Servers)
	if err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, configPath: path, rules: rules,
		cache: newCache(cfg.Cache), defaultUpstream: defUp}, nil
}

func (s *Server) infof(format string, args ...any) {
	if lvl := strings.ToLower(s.config().LogLevel); lvl == "info" || lvl == "debug" {
		logLine("INFO", format, args...)
	}
}

func (s *Server) debugf(format string, args ...any) {
	if strings.ToLower(s.config().LogLevel) == "debug" {
		logLine("DEBUG", format, args...)
	}
}

func (s *Server) config() *Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

func (s *Server) errorf(format string, args ...any) {
	logLine("ERROR", format, args...)
}

func (s *Server) upstreamServers() []UpstreamServer {
	s.mu.RLock()
	mode := strings.ToLower(s.cfg.Upstream.Mode)
	defaultUpstream := s.defaultUpstream
	s.mu.RUnlock()
	if mode == "static" || mode == "" {
		return defaultUpstream
	}
	s.upstreamMu.Lock()
	defer s.upstreamMu.Unlock()
	if time.Since(s.upstreamAt) > 60*time.Second {
		if parsed, err := parseUpstreamList(dhcpServers()); err == nil {
			s.upstreamCache = parsed
		}
		s.upstreamAt = time.Now()
		if len(s.upstreamCache) > 0 {
			raws := make([]string, len(s.upstreamCache))
			for i, u := range s.upstreamCache {
				raws[i] = u.Raw
			}
			s.infof("dhcp upstream refreshed servers=%v", raws)
		}
	}
	if len(s.upstreamCache) > 0 {
		return s.upstreamCache
	}
	return defaultUpstream
}

func (s *Server) findForward(qname string) *ForwardRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := range s.rules {
		if s.rules[i].matches(qname) {
			r := s.rules[i]
			return &r
		}
	}
	return nil
}

func (s *Server) handle(data []byte, client string) []byte {
	return s.handleNetwork(data, client, "udp")
}

func (s *Server) handleNetwork(data []byte, client, network string) []byte {
	q, err := parseQuery(data)
	if err != nil {
		s.errorf("parse failed client=%s err=%v", client, err)
		return nil
	}
	s.queries.Add(1)
	s.debugf("query client=%s qname=%s qtype=%s", client, q.QName, typeName(q.QType))

	if rule := s.findForward(q.QName); rule != nil {
		if !rule.AddressFamily.AllowType(q.QType) {
			s.blocked.Add(1)
			s.debugf("blocked qname=%s qtype=%s forward=%s", q.QName, typeName(q.QType), rule.Source)
			return buildResponse(q.ID, q.QName, q.QType, q.QClass, nil, nil, 0, false)
		}
		return s.forwardWithCache(q, data, rule.Servers, rule.Timeout, rule.Retries, rule.AddressFamily, network)
	}
	cfg := s.config()
	return s.forwardWithCache(q, data, s.upstreamServers(), cfg.Upstream.Timeout, cfg.Upstream.Retries, AddressFamilyConfig{}, network)
}

func (s *Server) forwardWithCache(q *Query, data []byte, servers []UpstreamServer, timeoutSec float64, retries int, af AddressFamilyConfig, network string) []byte {
	raws := make([]string, len(servers))
	for i, u := range servers {
		raws[i] = u.Raw
	}
	key := cacheKey{Name: q.QName, Type: q.QType, Upstream: strings.Join(raws, ","), Query: fmt.Sprintf("%s:%t:%t:", network, af.AllowIPv4(), af.AllowIPv6()) + string(data[2:])}
	s.mu.RLock()
	cache := s.cache
	s.mu.RUnlock()
	hit := cache.lookup(key, true)
	if hit != nil && !hit.Stale {
		s.cacheHits.Add(1)
		binary.BigEndian.PutUint16(hit.Packet, q.ID)
		return hit.Packet
	}
	result := s.queryUpstreams(q, data, servers, timeoutSec, retries)
	if !result.successful() {
		if hit != nil {
			// Refresh may have crossed the stale deadline or another request may have updated the cache.
			if current := cache.Get(key); current != nil {
				s.cacheHits.Add(1)
				binary.BigEndian.PutUint16(current.Packet, q.ID)
				return current.Packet
			}
		}
		if result == nil {
			return buildResponse(q.ID, q.QName, q.QType, q.QClass, nil, nil, 2, false)
		}
	}
	s.fwdCnt.Add(1)
	var previous *cacheEntry
	if hit != nil {
		previous = hit.entry
	}
	return result.updateCache(q, cache, key, previous, af)
}

func (result *upstreamResponse) successful() bool {
	return result != nil && result.packet[2]&0x02 == 0 && (result.rcode == 0 || result.rcode == 3)
}

func (result *upstreamResponse) updateCache(q *Query, cache *Cache, key cacheKey, previous *cacheEntry, af AddressFamilyConfig) []byte {
	answers := af.filterRRs(result.answers)
	authority := af.filterRRs(result.authority)
	filtered := len(answers) != len(result.answers) || len(authority) != len(result.authority)
	if result.successful() {
		var ent *cacheEntry
		if !filtered {
			ent = cache.packetEntry(key, result.packet)
		}
		if previous != nil || ent != nil {
			cache.replacePacket(key, previous, ent)
		}
	}
	if filtered {
		if cache.enabled && cache.maxTTL > 0 {
			answers = cache.copyRRs(answers)
			authority = cache.copyRRs(authority)
		}
		return buildResponse(q.ID, q.QName, q.QType, q.QClass, answers, authority, result.rcode, false)
	}
	return result.packet
}

type upstreamResponse struct {
	packet             []byte
	answers, authority []*RR
	rcode              int
}

func validateResponse(q *Query, data, resp []byte) *upstreamResponse {
	r, answers, authority, err := parseResponse(resp)
	if err != nil || resp[2]&0x80 == 0 || resp[2]&0x78 != data[2]&0x78 ||
		r.ID != q.ID || r.QName != q.QName || r.QType != q.QType || r.QClass != q.QClass {
		return nil
	}
	return &upstreamResponse{resp, answers, authority, int(r.extRCode)<<4 | rcodeOf(resp)}
}

func (s *Server) forwardQuery(data []byte, parsed []UpstreamServer, timeoutSec float64, retries int) []byte {
	q, err := parseQuery(data)
	if err != nil {
		return nil
	}
	if result := s.queryUpstreams(q, data, parsed, timeoutSec, retries); result != nil {
		return result.packet
	}
	return nil
}

func (s *Server) queryUpstreams(q *Query, data []byte, parsed []UpstreamServer, timeoutSec float64, retries int) *upstreamResponse {
	if len(parsed) == 0 {
		return nil
	}
	if timeoutSec <= 0 {
		timeoutSec = s.config().Upstream.Timeout
	}
	if retries < 1 {
		retries = s.config().Upstream.Retries
	}
	timeout := time.Duration(timeoutSec * float64(time.Second))
	retries = max(1, retries)
	raws := make([]string, len(parsed))
	for i, u := range parsed {
		raws[i] = u.Raw
	}
	var wg sync.WaitGroup
	ch := make(chan *upstreamResponse, len(parsed))
	for _, up := range parsed {
		wg.Add(1)
		go func(up UpstreamServer) {
			defer wg.Done()
			for attempt := 0; attempt < retries; attempt++ {
				var resp []byte
				if up.Scheme == "tcp" {
					resp = s.forwardTCP(data, up, timeout)
				} else {
					resp = s.forwardUDP(data, up, timeout)
				}
				if result := validateResponse(q, data, resp); result != nil {
					ch <- result
					return
				}
			}
		}(up)
	}
	go func() {
		wg.Wait()
		close(ch)
	}()

	deadline := time.After(time.Duration(retries)*timeout + 500*time.Millisecond)
	var firstServfail *upstreamResponse
	for {
		select {
		case resp, ok := <-ch:
			if !ok {
				if firstServfail != nil {
					return firstServfail
				}
				s.errorf("upstream failed servers=%v", raws)
				return nil
			}
			if resp.rcode != 2 {
				return resp
			}
			if firstServfail == nil {
				firstServfail = resp
			}
		case <-deadline:
			if firstServfail != nil {
				return firstServfail
			}
			s.errorf("upstream timeout servers=%v", raws)
			return nil
		}
	}
}

func (s *Server) forwardUDP(data []byte, up UpstreamServer, timeout time.Duration) []byte {
	addr, err := net.ResolveUDPAddr("udp", up.Addr())
	if err != nil {
		return nil
	}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(data); err != nil {
		return nil
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	resp := append([]byte(nil), buf[:n]...)
	// TC (truncated): retry over TCP to the same upstream.
	if len(resp) >= 12 && resp[2]&0x02 != 0 {
		if tcpResp := s.forwardTCP(data, up, timeout); tcpResp != nil {
			return tcpResp
		}
	}
	return resp
}

func (s *Server) forwardTCP(data []byte, up UpstreamServer, timeout time.Duration) []byte {
	conn, err := net.DialTimeout("tcp", up.Addr(), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(data)))
	if _, err := conn.Write(append(hdr[:], data...)); err != nil {
		return nil
	}
	if _, err := readFull(conn, hdr[:]); err != nil {
		return nil
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	buf := make([]byte, n)
	if _, err := readFull(conn, buf); err != nil {
		return nil
	}
	return buf
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (s *Server) serveUDP() error {
	cfg := s.config()
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Server.Listen, fmt.Sprint(cfg.Server.Port)))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	s.mu.RLock()
	ruleCount := len(s.rules)
	s.mu.RUnlock()
	s.infof("listening udp=%s rules=%d upstream_mode=%s cache=%v",
		conn.LocalAddr(), ruleCount, cfg.Upstream.Mode, cfg.Cache.Enabled)
	buf := make([]byte, 65535)
	for {
		n, client, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		data := append([]byte(nil), buf[:n]...)
		go func(c *net.UDPAddr, d []byte) {
			if resp := s.handle(d, c.String()); resp != nil {
				_, _ = conn.WriteToUDP(resp, c)
			}
		}(client, data)
	}
}

func (s *Server) serveTCP() error {
	cfg := s.config()
	ln, err := net.Listen("tcp", net.JoinHostPort(cfg.Server.Listen, fmt.Sprint(cfg.Server.Port)))
	if err != nil {
		return err
	}
	defer ln.Close()
	s.infof("listening tcp=%s", ln.Addr())
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go s.handleTCPConn(conn)
	}
}

func (s *Server) handleTCPConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	for {
		var hdr [2]byte
		if _, err := readFull(conn, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n <= 0 || n > 65535 {
			return
		}
		data := make([]byte, n)
		if _, err := readFull(conn, data); err != nil {
			return
		}
		resp := s.handleNetwork(data, conn.RemoteAddr().String(), "tcp")
		if resp == nil {
			return
		}
		var outHdr [2]byte
		binary.BigEndian.PutUint16(outHdr[:], uint16(len(resp)))
		if _, err := conn.Write(append(outHdr[:], resp...)); err != nil {
			return
		}
	}
}

func (s *Server) reload() error {
	cfg, err := loadConfig(s.configPath)
	if err != nil {
		return err
	}
	rules, err := loadForwards(cfg.Forwards, filepath.Dir(s.configPath))
	if err != nil {
		return err
	}
	defUp, err := parseUpstreamList(cfg.Upstream.Servers)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg = cfg
	s.rules = rules
	s.defaultUpstream = defUp
	s.cache = newCache(cfg.Cache)
	s.mu.Unlock()
	s.infof("config reloaded rules=%d cache=cleared", len(rules))
	return nil
}

func (s *Server) statsString() string {
	s.mu.RLock()
	cache := s.cache
	s.mu.RUnlock()
	size, hits, misses, ev := cache.Stats()
	return fmt.Sprintf("queries=%d forwarded=%d cache_hit=%d blocked=%d cache={size=%d hits=%d misses=%d evictions=%d}",
		s.queries.Load(), s.fwdCnt.Load(), s.cacheHits.Load(), s.blocked.Load(), size, hits, misses, ev)
}
