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
	if lvl := strings.ToLower(s.cfg.LogLevel); lvl == "info" || lvl == "debug" {
		logLine("INFO", format, args...)
	}
}

func (s *Server) debugf(format string, args ...any) {
	if strings.ToLower(s.cfg.LogLevel) == "debug" {
		logLine("DEBUG", format, args...)
	}
}

func (s *Server) errorf(format string, args ...any) {
	logLine("ERROR", format, args...)
}

func (s *Server) upstreamServers() []UpstreamServer {
	mode := strings.ToLower(s.cfg.Upstream.Mode)
	if mode == "static" || mode == "" {
		return s.defaultUpstream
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
	return s.defaultUpstream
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
		return s.forwardWithCache(q, data, rule.Servers, rule.Timeout, rule.Retries, rule.AddressFamily)
	}
	return s.forwardWithCache(q, data, s.upstreamServers(), s.cfg.Upstream.Timeout, s.cfg.Upstream.Retries, AddressFamilyConfig{})
}

func (s *Server) forwardWithCache(q *Query, data []byte, servers []UpstreamServer, timeoutSec float64, retries int, af AddressFamilyConfig) []byte {
	raws := make([]string, len(servers))
	for i, u := range servers {
		raws[i] = u.Raw
	}
	key := cacheKey{Name: q.QName, Type: q.QType, Upstream: strings.Join(raws, ",")}
	if hit := s.cache.Get(key); hit != nil {
		s.cacheHits.Add(1)
		return buildResponse(q.ID, q.QName, q.QType, q.QClass, hit.Answers, hit.Authority, hit.RCode, false)
	}
	resp := s.forwardQuery(data, servers, timeoutSec, retries)
	if resp == nil {
		return buildResponse(q.ID, q.QName, q.QType, q.QClass, nil, nil, 2, false)
	}

	if _, answers, authority, err := parseResponse(resp); err == nil {
		filteredAns := af.filterRRs(answers)
		filteredAuth := af.filterRRs(authority)
		s.cache.Put(key, rcodeOf(resp), filteredAns, filteredAuth)
		s.fwdCnt.Add(1)
		if len(filteredAns) != len(answers) || len(filteredAuth) != len(authority) {
			return buildResponse(q.ID, q.QName, q.QType, q.QClass,
				filteredAns, filteredAuth, rcodeOf(resp), false)
		}
	} else {
		s.errorf("cache parse failed err=%v", err)
		s.fwdCnt.Add(1)
	}
	return resp
}

func (s *Server) forwardQuery(data []byte, parsed []UpstreamServer, timeoutSec float64, retries int) []byte {
	if len(parsed) == 0 {
		return nil
	}
	if timeoutSec <= 0 {
		timeoutSec = s.cfg.Upstream.Timeout
	}
	if retries < 1 {
		retries = s.cfg.Upstream.Retries
	}
	timeout := time.Duration(timeoutSec * float64(time.Second))
	retries = max(1, retries)
	raws := make([]string, len(parsed))
	for i, u := range parsed {
		raws[i] = u.Raw
	}
	ch := make(chan []byte, len(parsed))
	var wg sync.WaitGroup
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
				if resp != nil {
					ch <- resp
					return
				}
			}
		}(up)
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	deadline := time.After(time.Duration(retries)*timeout + 500*time.Millisecond)
	var firstServfail []byte
	for {
		select {
		case resp := <-ch:
			if rcodeOf(resp) != 2 {
				return resp
			}
			if firstServfail == nil {
				firstServfail = resp
			}
		case <-done:
			if firstServfail != nil {
				return firstServfail
			}
			s.errorf("upstream failed servers=%v", raws)
			return nil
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
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(s.cfg.Server.Listen, fmt.Sprint(s.cfg.Server.Port)))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	s.infof("listening udp=%s rules=%d upstream_mode=%s cache=%v",
		conn.LocalAddr(), len(s.rules), s.cfg.Upstream.Mode, s.cfg.Cache.Enabled)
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
	ln, err := net.Listen("tcp", net.JoinHostPort(s.cfg.Server.Listen, fmt.Sprint(s.cfg.Server.Port)))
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
		resp := s.handle(data, conn.RemoteAddr().String())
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
	s.mu.Unlock()
	s.cache.Clear()
	s.cache = newCache(cfg.Cache)
	s.infof("config reloaded rules=%d cache=cleared", len(rules))
	return nil
}

func (s *Server) statsString() string {
	size, hits, misses, ev := s.cache.Stats()
	return fmt.Sprintf("queries=%d forwarded=%d cache_hit=%d blocked=%d cache={size=%d hits=%d misses=%d evictions=%d}",
		s.queries.Load(), s.fwdCnt.Load(), s.cacheHits.Load(), s.blocked.Load(), size, hits, misses, ev)
}
