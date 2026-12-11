package forwarder

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestParseUpstream(t *testing.T) {
	cases := []struct {
		in, scheme, host string
		port             int
	}{
		{"223.5.5.5", "udp", "223.5.5.5", 53},
		{"223.5.5.5:5353", "udp", "223.5.5.5", 5353},
		{"udp://223.5.5.5", "udp", "223.5.5.5", 53},
		{"udp://223.5.5.5:53", "udp", "223.5.5.5", 53},
		{"tcp://8.8.8.8", "tcp", "8.8.8.8", 53},
		{"tcp://8.8.8.8:853", "tcp", "8.8.8.8", 853},
		{"TCP://8.8.8.8", "tcp", "8.8.8.8", 53},
		{"fd00::1", "udp", "fd00::1", 53},
		{"[fd00::1]:5353", "udp", "fd00::1", 5353},
		{"udp://dns.example.com", "udp", "dns.example.com", 53},
	}
	for _, c := range cases {
		u, err := parseUpstream(c.in)
		if err != nil {
			t.Fatalf("upstream parse failed input=%q err=%v", c.in, err)
		}
		if u.Scheme != c.scheme || u.Host != c.host || u.Port != c.port {
			t.Errorf("upstream mismatch input=%q got=%+v want_scheme=%s want_host=%s want_port=%d", c.in, u, c.scheme, c.host, c.port)
		}
	}

	for _, bad := range []string{
		"https://dns.google/dns-query",
		"tls://8.8.8.8:853",
		"doh://1.1.1.1",
		"dot://1.1.1.1",
		"quic://1.1.1.1",
		"udp://",
		"tcp://1.1.1.1:0",
		"tcp://1.1.1.1:99999",
		"",
	} {
		if _, err := parseUpstream(bad); err == nil {
			t.Errorf("upstream validation failed input=%q want=error got=success", bad)
		}
	}
}

func TestListenConfig(t *testing.T) {

	cfg := defaultConfig()
	if !cfg.Server.ListenUDP() || !cfg.Server.ListenTCP() {
		t.Fatalf("default protocols mismatch want=udp,tcp")
	}

	f := false
	cfg.Server.UDP = &f
	if cfg.Server.ListenUDP() || !cfg.Server.ListenTCP() {
		t.Fatalf("protocol mismatch udp=false want=tcp")
	}

	cfg.Server.TCP = &f
	if err := cfg.validate("config.yaml"); err == nil {
		t.Fatalf("protocol validation failed udp=false tcp=false want=error")
	}

	cfg2 := defaultConfig()
	cfg2.Upstream.Servers = []string{"https://dns.google/dns-query"}
	if err := cfg2.validate("config.yaml"); err == nil {
		t.Fatalf("upstream validation failed scheme=doh want=error")
	}
}

func startFakeUpstreamTCP(t *testing.T, ip string, delay time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake upstream listen failed protocol=tcp err=%v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					var hdr [2]byte
					if _, err := readFull(c, hdr[:]); err != nil {
						return
					}
					n := int(binary.BigEndian.Uint16(hdr[:]))
					data := make([]byte, n)
					if _, err := readFull(c, data); err != nil {
						return
					}
					q, err := parseQuery(data)
					if err != nil {
						return
					}
					time.Sleep(delay)
					resp := buildResponse(q.ID, q.QName, q.QType, q.QClass,
						[]*RR{{Name: q.QName, Type: 1, Class: 1, TTL: 300, RData: net.ParseIP(ip).To4()}}, nil, 0, false)
					var outHdr [2]byte
					binary.BigEndian.PutUint16(outHdr[:], uint16(len(resp)))
					_, _ = c.Write(append(outHdr[:], resp...))
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestForwardFastestWinsTCP(t *testing.T) {

	slow := startFakeUpstreamTCP(t, "1.2.3.4", 200*time.Millisecond)
	fast := startFakeUpstreamTCP(t, "5.6.7.8", 10*time.Millisecond)
	srv := testServer(t)
	start := time.Now()
	resp := srv.forwardQuery(buildQuery(t, "example.com", 1),
		mustUpstreams(t, "tcp://"+slow, "tcp://"+fast), 0, 0)
	elapsed := time.Since(start)
	if resp == nil {
		t.Fatalf("forward query failed response=empty")
	}
	_, vals := parseAnswers(t, resp)
	if len(vals) != 1 || vals[0] != "5.6.7.8" {
		t.Fatalf("forward response mismatch want=5.6.7.8 got=%v elapsed=%v", vals, elapsed)
	}
	if elapsed > 150*time.Millisecond {
		t.Fatalf("forward response too slow want=~10ms got=%v", elapsed)
	}
}

func TestForwardTCPUpstream(t *testing.T) {

	addr := startFakeUpstreamTCP(t, "9.9.9.9", 0)
	srv := testServer(t)
	resp := srv.forwardQuery(buildQuery(t, "example.com", 1), mustUpstreams(t, "tcp://"+addr), 0, 0)
	if resp == nil {
		t.Fatalf("upstream query failed protocol=tcp response=empty")
	}
	_, vals := parseAnswers(t, resp)
	if len(vals) != 1 || vals[0] != "9.9.9.9" {
		t.Fatalf("forward response mismatch want=9.9.9.9 got=%v", vals)
	}
}

func TestForwardServfailFallback(t *testing.T) {

	slowOK := startFakeUpstreamTCP(t, "5.6.7.8", 50*time.Millisecond)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed err=%v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var hdr [2]byte
				if _, err := readFull(c, hdr[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(hdr[:]))
				data := make([]byte, n)
				if _, err := readFull(c, data); err != nil {
					return
				}
				q, _ := parseQuery(data)
				resp := buildResponse(q.ID, q.QName, q.QType, q.QClass, nil, nil, 2, false)
				var outHdr [2]byte
				binary.BigEndian.PutUint16(outHdr[:], uint16(len(resp)))
				_, _ = c.Write(append(outHdr[:], resp...))
			}(conn)
		}
	}()
	srv := testServer(t)
	resp := srv.forwardQuery(buildQuery(t, "example.com", 1),
		mustUpstreams(t, "tcp://"+ln.Addr().String(), "tcp://"+slowOK), 0, 0)
	if resp == nil || rcodeOf(resp) != 0 {
		t.Fatalf("forward response mismatch want=NOERROR got_rcode=%d", rcodeOf(resp))
	}
	_, vals := parseAnswers(t, resp)
	if len(vals) != 1 || vals[0] != "5.6.7.8" {
		t.Fatalf("forward response mismatch want=5.6.7.8 got=%v", vals)
	}
}
