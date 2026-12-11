package forwarder

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestAddressFamilyDefaults(t *testing.T) {
	var af AddressFamilyConfig
	if !af.AllowIPv4() || !af.AllowIPv6() {
		t.Fatalf("default address families mismatch want=ipv4,ipv6")
	}
	if !af.AllowType(1) || !af.AllowType(28) || !af.AllowType(5) || !af.AllowType(255) {
		t.Fatalf("default query types mismatch want=all")
	}
	f := false
	af.IPv6 = &f
	if af.AllowIPv6() || !af.AllowType(1) {
		t.Fatalf("address family mismatch ipv6=false want=A")
	}
	if af.AllowType(28) {
		t.Fatalf("address family mismatch ipv6=false want=AAAA_blocked")
	}

	af.IPv4 = &f
	if _, err := loadForwards([]Forward{{File: "a.txt",
		Servers:       StringList{"udp://1.1.1.1"},
		AddressFamily: af}}, t.TempDir()); err == nil {
		t.Fatalf("address family validation failed ipv4=false ipv6=false want=error")
	}
}

func startFakeUpstreamDualTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("fake upstream listen failed err=%v", err)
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
					var ans []*RR
					switch q.QType {
					case 1:
						ans = []*RR{{Name: q.QName, Type: 1, Class: 1, TTL: 300, RData: net.ParseIP("1.2.3.4").To4()}}
					case 28:
						ans = []*RR{{Name: q.QName, Type: 28, Class: 1, TTL: 300, RData: net.ParseIP("fd00::1").To16()}}
					case 255:
						ans = []*RR{
							{Name: q.QName, Type: 1, Class: 1, TTL: 300, RData: net.ParseIP("1.2.3.4").To4()},
							{Name: q.QName, Type: 28, Class: 1, TTL: 300, RData: net.ParseIP("fd00::1").To16()},
						}
					}
					resp := buildResponse(q.ID, q.QName, q.QType, q.QClass, ans, nil, 0, false)
					var outHdr [2]byte
					binary.BigEndian.PutUint16(outHdr[:], uint16(len(resp)))
					_, _ = c.Write(append(outHdr[:], resp...))
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func serverWithPerForwardAF(t *testing.T) *Server {
	t.Helper()
	fake := startFakeUpstreamDualTCP(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("example.com\n"), 0644)
	os.WriteFile(filepath.Join(dir, "b.txt"), []byte("x.example.com\n"), 0644)
	cfgText := "server:\n  listen: 127.0.0.1\n  port: 5353\n" +
		"upstream:\n  mode: static\n  servers: [\"tcp://" + fake + "\"]\n  timeout: 2\n  retries: 1\n" +
		"cache:\n  enabled: true\n  max_size: 100\n  min_ttl: 0\n  max_ttl: 3600\n  negative_ttl: 60\n" +
		"forwards:\n" +
		"  - file: a.txt\n    servers: [\"tcp://" + fake + "\"]\n" +
		"    address_family:\n      ipv6: false\n" +
		"  - file: b.txt\n    servers: [\"tcp://" + fake + "\"]\n" +
		"    address_family:\n      ipv4: true\n      ipv6: true\n"
	cfgPath := filepath.Join(dir, "config.yaml")
	os.WriteFile(cfgPath, []byte(cfgText), 0644)
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatalf("config load failed err=%v", err)
	}
	srv, err := newServer(cfg, cfgPath)
	if err != nil {
		t.Fatalf("server creation failed err=%v", err)
	}
	return srv
}

func TestAddressFamilyPerForwardRejectIPv6(t *testing.T) {
	srv := serverWithPerForwardAF(t)

	resp := srv.handle(buildQuery(t, "example.com", 28), "test")
	rcode, vals := parseAnswers(t, resp)
	if rcode != 0 || len(vals) != 0 {
		t.Fatalf("response mismatch qname=example.com qtype=AAAA want=NODATA got_rcode=%d got_values=%v", rcode, vals)
	}

	resp = srv.handle(buildQuery(t, "example.com", 1), "test")
	rcode, vals = parseAnswers(t, resp)
	if rcode != 0 || len(vals) != 1 || vals[0] != "1.2.3.4" {
		t.Fatalf("response mismatch qname=example.com qtype=A want=1.2.3.4 got_rcode=%d got_values=%v", rcode, vals)
	}

	resp = srv.handle(buildQuery(t, "example.com", 255), "test")
	rcode, vals = parseAnswers(t, resp)
	if rcode != 0 || len(vals) != 1 || vals[0] != "1.2.3.4" {
		t.Fatalf("response mismatch qname=example.com qtype=ANY want=1.2.3.4 got_rcode=%d got_values=%v", rcode, vals)
	}
	if srv.blocked.Load() == 0 {
		t.Fatalf("blocked count mismatch want=>0")
	}

	resp = srv.handle(buildQuery(t, "example.com", 255), "test")
	_, vals = parseAnswers(t, resp)
	if len(vals) != 1 || vals[0] != "1.2.3.4" {
		t.Fatalf("cached response mismatch qtype=ANY want=A got=%v", vals)
	}
}

func TestAddressFamilyOtherForwardAndUpstreamUnaffected(t *testing.T) {
	srv := serverWithPerForwardAF(t)

	resp := srv.handle(buildQuery(t, "x.example.com", 28), "test")
	rcode, vals := parseAnswers(t, resp)
	if rcode != 0 || len(vals) != 1 || vals[0] != "fd00::1" {
		t.Fatalf("response mismatch qname=x.example.com qtype=AAAA want=fd00::1 got_rcode=%d got_values=%v", rcode, vals)
	}

	resp = srv.handle(buildQuery(t, "other.example.org", 28), "test")
	rcode, vals = parseAnswers(t, resp)
	if rcode != 0 || len(vals) != 1 || vals[0] != "fd00::1" {
		t.Fatalf("response mismatch qname=other.example.org qtype=AAAA want=fd00::1 got_rcode=%d got_values=%v", rcode, vals)
	}
	resp = srv.handle(buildQuery(t, "other.example.org", 255), "test")
	_, vals = parseAnswers(t, resp)
	if len(vals) != 2 {
		t.Fatalf("response mismatch qname=other.example.org qtype=ANY want=A,AAAA got=%v", vals)
	}
}
