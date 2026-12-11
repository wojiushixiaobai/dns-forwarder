package forwarder

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildQuery(t *testing.T, name string, qtype uint16) []byte {
	t.Helper()
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:], 0x1234)
	binary.BigEndian.PutUint16(q[2:], 0x0100)
	binary.BigEndian.PutUint16(q[4:], 1)
	q = append(q, encodeName(name)...)
	var tmp [4]byte
	binary.BigEndian.PutUint16(tmp[0:], qtype)
	binary.BigEndian.PutUint16(tmp[2:], 1)
	return append(q, tmp[:]...)
}

func parseAnswers(t *testing.T, resp []byte) (int, []string) {
	t.Helper()
	_, answers, _, err := parseResponse(resp)
	if err != nil {
		t.Fatalf("response parse failed err=%v", err)
	}
	var vals []string
	for _, rr := range answers {
		switch rr.Type {
		case 1:
			vals = append(vals, net.IP(rr.RData).String())
		case 28:
			vals = append(vals, net.IP(rr.RData).String())
		case 5, 12:
			name, _, err := decodeName(rr.RData, 0)
			if err != nil {
				t.Fatalf("CNAME decode failed err=%v", err)
			}
			vals = append(vals, name)
		case 15:
			host, _, _ := decodeName(rr.RData, 2)
			vals = append(vals, host)
		default:
			vals = append(vals, string(rr.RData))
		}
	}
	return rcodeOf(resp), vals
}

func testServer(t *testing.T) *Server {
	t.Helper()
	cfg := defaultConfig()
	srv, err := newServer(cfg, "config.yaml")
	if err != nil {
		t.Fatalf("server creation failed err=%v", err)
	}
	return srv
}

func TestTemplateConfig(t *testing.T) {
	path := filepath.Join("..", "..", "config-example.yaml")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("template config load failed err=%v", err)
	}
	if len(cfg.Forwards) != 0 {
		t.Fatalf("template forwards mismatch want=0 got=%d", len(cfg.Forwards))
	}
	if _, err := newServer(cfg, path); err != nil {
		t.Fatalf("template server creation failed err=%v", err)
	}
	for _, name := range []string{"forward-example.txt", "ai-example.txt"} {
		_, err := loadForwards([]Forward{{File: filepath.Join("forwards", name), Servers: StringList{"udp://8.8.8.8"}}}, filepath.Join("..", ".."))
		if err != nil {
			t.Fatalf("forward example load failed file=%s err=%v", name, err)
		}
	}
}

func TestLogFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "test.log")
	if err := setupLogFile(path); err != nil {
		t.Fatalf("log file setup failed err=%v", err)
	}
	logFile := logger.Writer().(*rotatingLog)
	defer logger.SetOutput(os.Stderr)
	defer logFile.Close()
	logInfo("hello-log-file")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("log file read failed err=%v", err)
	}
	if !strings.Contains(string(raw), "hello-log-file") {
		t.Fatalf("log file content mismatch got=%q", raw)
	}

	if err := setupLogFile(""); err != nil {
		t.Fatalf("log file setup failed path=empty err=%v", err)
	}

	if err := setupLogFile(filepath.Join(path, "x.log")); err == nil {
		t.Fatalf("log file setup mismatch path=unwritable want=error got=success")
	}
}

func TestEncodeDecodeName(t *testing.T) {
	for _, n := range []string{"c.a.com", "a.com", "a.b.c.example.com"} {
		enc := encodeName(n)
		dec, _, err := decodeName(enc, 0)
		if err != nil || dec != n {
			t.Fatalf("name decode mismatch input=%s got=%q err=%v", n, dec, err)
		}
	}
	q := buildQuery(t, "c.a.com", 1)
	resp := buildResponse(1, "c.a.com", 1, 1,
		[]*RR{{Name: "c.a.com", Type: 1, Class: 1, TTL: 300, RData: net.ParseIP("172.16.2.2").To4()}}, nil, 0, true)
	_ = q
	_, answers, _, err := parseResponse(resp)
	if err != nil || len(answers) != 1 || net.IP(answers[0].RData).String() != "172.16.2.2" {
		t.Fatalf("compressed response mismatch err=%v answers=%+v", err, answers)
	}
}

func TestForwardMatching(t *testing.T) {
	cfg := defaultConfig()
	cfg.Forwards = []Forward{
		{Domains: []string{"c.a.com", "*.corp.example.com", ".internal.example.com"}, Servers: StringList{"udp://172.16.2.2", "tcp://172.16.2.2"}},
		{Domains: []string{"x.a.com"}, Servers: StringList{"udp://172.17.2.2", "tcp://172.17.2.2"}},
	}
	srv, err := newServer(cfg, "config.yaml")
	if err != nil {
		t.Fatalf("server creation failed err=%v", err)
	}
	cases := []struct {
		qname string
		want  string
	}{
		{"c.a.com", "172.16.2.2"},
		{"x.c.a.com", "172.16.2.2"},
		{"x.a.com", "172.17.2.2"},
		{"a.corp.example.com", "172.16.2.2"},
		{"x.y.corp.example.com", "172.16.2.2"},
		{"corp.example.com", ""},
		{"internal.example.com", "172.16.2.2"},
		{"a.internal.example.com", "172.16.2.2"},
		{"example.com", ""},
		{"a.com", ""},
	}
	for _, c := range cases {
		rule := srv.findForward(c.qname)
		var got string
		if rule != nil {
			if len(rule.Servers) != 2 {
				t.Errorf("forward server count mismatch qname=%s want=2 got=%d rule=%+v", c.qname, len(rule.Servers), rule)
			}
			if len(rule.Servers) > 0 {
				got = rule.Servers[0].Host
			}
		}
		if got != c.want {
			t.Errorf("forward upstream mismatch qname=%s want=%q got=%q rule=%+v", c.qname, c.want, got, rule)
		}
	}
}

func TestForwardSpecificityAcrossFiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a.b.local\n"), 0644)
	os.WriteFile(filepath.Join(dir, "b.txt"), []byte("b.local\n"), 0644)

	cfgText := "server:\n  listen: 127.0.0.1\n  port: 5353\n" +
		"upstream:\n  mode: static\n  servers: [\"udp://8.8.8.8\"]\n" +
		"forwards:\n" +
		"  - file: b.txt\n    servers: [\"udp://10.0.0.2\"]\n" +
		"  - file: a.txt\n    servers: [\"udp://10.0.0.1\"]\n"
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
	cases := []struct{ q, want string }{
		{"a.b.local", "10.0.0.1"},
		{"x.a.b.local", "10.0.0.1"},
		{"b.local", "10.0.0.2"},
		{"x.b.local", "10.0.0.2"},
	}
	for _, c := range cases {
		r := srv.findForward(c.q)
		if r == nil || r.Servers[0].Host != c.want {
			t.Errorf("forward rule mismatch qname=%s want=%s got=%+v", c.q, c.want, r)
		}
	}

	os.WriteFile(filepath.Join(dir, "c.txt"), []byte("same.local\n"), 0644)
	os.WriteFile(filepath.Join(dir, "d.txt"), []byte("same.local\n"), 0644)
	rules, err := loadForwards([]Forward{
		{File: "c.txt", Servers: StringList{"udp://10.0.0.3"}},
		{File: "d.txt", Servers: StringList{"udp://10.0.0.4"}},
	}, dir)
	if err != nil {
		t.Fatalf("forward load failed err=%v", err)
	}
	srv2 := &Server{rules: rules, cache: newCache(CacheConfig{Enabled: false})}
	if got := srv2.findForward("same.local"); got == nil || got.Servers[0].Host != "10.0.0.3" {
		t.Errorf("forward priority mismatch want=first_loaded got=%+v", got)
	}
}

func TestPlainDomainMatchesSubtree(t *testing.T) {
	plain := ForwardRule{Pattern: "domai.local"}
	for _, q := range []string{"domai.local", "a.domai.local", "x.y.domai.local"} {
		if !plain.matches(q) {
			t.Errorf("domain match mismatch pattern=domai.local want=match qname=%s", q)
		}
	}
	for _, q := range []string{"a.com", "notdomai.local", "domai.local.evil.com"} {
		if plain.matches(q) {
			t.Errorf("domain match mismatch pattern=domai.local want=no_match qname=%s", q)
		}
	}
	wild := ForwardRule{Pattern: "*.domai.local"}
	if wild.matches("domai.local") {
		t.Errorf("domain match mismatch pattern=*.domai.local want=no_match")
	}
	if !wild.matches("a.domai.local") {
		t.Errorf("domain match mismatch pattern=*.domai.local want=match")
	}
	suffix := ForwardRule{Pattern: ".domai.local"}
	if !suffix.matches("domai.local") || !suffix.matches("a.domai.local") {
		t.Errorf("domain match mismatch pattern=.domai.local want=match")
	}
}

func TestForwardLongestWins(t *testing.T) {
	rules := []ForwardRule{
		{Pattern: ".a.com", Servers: mustUpstreams(t, "udp://10.0.0.1")},
		{Pattern: "*.a.com", Servers: mustUpstreams(t, "udp://10.0.0.2")},
		{Pattern: "c.a.com", Servers: mustUpstreams(t, "udp://10.0.0.3")},
	}
	sortRules(rules)
	srv := &Server{rules: rules, cache: newCache(CacheConfig{Enabled: false})}
	if got := srv.findForward("c.a.com"); got == nil || got.Servers[0].Host != "10.0.0.3" {
		t.Fatalf("forward rule mismatch qname=c.a.com want=10.0.0.3 got=%+v", got)
	}
	if got := srv.findForward("x.a.com"); got == nil || got.Servers[0].Host != "10.0.0.2" {
		t.Fatalf("forward rule mismatch qname=x.a.com want=10.0.0.2 got=%+v", got)
	}
	if got := srv.findForward("a.com"); got == nil || got.Servers[0].Host != "10.0.0.1" {
		t.Fatalf("forward rule mismatch qname=a.com want=10.0.0.1 got=%+v", got)
	}
}

func mustUpstreams(t *testing.T, ss ...string) []UpstreamServer {
	t.Helper()
	u, err := parseUpstreamList(ss)
	if err != nil {
		t.Fatalf("upstream parse failed servers=%v err=%v", ss, err)
	}
	return u
}

func TestLoadForwards(t *testing.T) {
	dir := t.TempDir()

	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("# comment\nc.a.com\n*.a.com\n"), 0644)
	os.WriteFile(filepath.Join(dir, "b.txt"), []byte("# comment\nx.a.com\n"), 0644)
	cfgs := []Forward{
		{File: "a.txt", Servers: StringList{"tcp://172.16.2.2", "udp://172.16.2.2"}},
		{File: "b.txt", Servers: StringList{"tcp://172.17.2.2"}},
		{Servers: StringList{"udp://10.0.0.53"}, Domains: []string{"inline.example.com"}},
	}
	rules, err := loadForwards(cfgs, dir)
	if err != nil || len(rules) != 4 {
		t.Fatalf("forward load failed rules=%d err=%v", len(rules), err)
	}

	var cRule *ForwardRule
	for i := range rules {
		if rules[i].Pattern == "c.a.com" {
			cRule = &rules[i]
		}
	}
	if cRule == nil || len(cRule.Servers) != 2 {
		t.Fatalf("forward rule mismatch qname=c.a.com want_servers=2 got=%+v", cRule)
	}

	if _, err := loadForwards([]Forward{{File: "a.txt", Servers: StringList{"https://dns.google/dns-query"}}}, dir); err == nil {
		t.Fatalf("forward validation failed scheme=doh want=error")
	}
	if _, err := loadForwards([]Forward{{File: "missing.txt", Servers: StringList{"udp://1.1.1.1"}}}, dir); err == nil {
		t.Fatalf("forward validation failed file=missing want=error")
	}
	if _, err := loadForwards([]Forward{{File: "a.txt"}}, dir); err == nil {
		t.Fatalf("forward validation failed servers=empty want=error")
	}

	os.WriteFile(filepath.Join(dir, "c.yaml"), []byte("- c.a.com\n"), 0644)
	if _, err := loadForwards([]Forward{{File: "c.yaml", Servers: StringList{"udp://1.1.1.1"}}}, dir); err == nil {
		t.Fatalf("forward validation failed file=yaml want=error")
	}
	if _, err := loadForwards([]Forward{{Servers: StringList{"udp://1.1.1.1"}}}, dir); err == nil {
		t.Fatalf("forward validation failed file=empty domains=empty want=error")
	}
}

func TestForwardRouting(t *testing.T) {
	fakeA := startFakeUpstreamTCP(t, "10.1.1.1", 0)
	fakeB := startFakeUpstreamTCP(t, "10.2.2.2", 0)
	fakeDefault := startFakeUpstreamTCP(t, "10.9.9.9", 0)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("c.a.com\n"), 0644)
	os.WriteFile(filepath.Join(dir, "b.txt"), []byte("x.a.com\n"), 0644)
	cfgText := "server:\n  listen: 127.0.0.1\n  port: 5353\n" +
		"upstream:\n  mode: static\n  servers: [\"tcp://" + fakeDefault + "\"]\n  timeout: 2\n  retries: 1\n" +
		"cache:\n  enabled: true\n  max_size: 100\n  min_ttl: 0\n  max_ttl: 3600\n  negative_ttl: 60\n" +
		"forwards:\n" +
		"  - file: a.txt\n    servers: [\"tcp://" + fakeA + "\"]\n" +
		"  - file: b.txt\n    servers: [\"tcp://" + fakeB + "\", \"udp://" + fakeB + "\"]\n"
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
	cases := []struct{ name, want string }{
		{"c.a.com", "10.1.1.1"},
		{"x.a.com", "10.2.2.2"},
		{"other.example.com", "10.9.9.9"},
	}
	for _, c := range cases {
		resp := srv.handle(buildQuery(t, c.name, 1), "test")
		if resp == nil {
			t.Fatalf("forward query failed qname=%s response=empty", c.name)
		}
		_, vals := parseAnswers(t, resp)
		if len(vals) != 1 || vals[0] != c.want {
			t.Errorf("forward response mismatch qname=%s want=%s got=%v", c.name, c.want, vals)
		}
	}

	resp := srv.handle(buildQuery(t, "c.a.com", 1), "test")
	_, vals := parseAnswers(t, resp)
	if len(vals) != 1 || vals[0] != "10.1.1.1" {
		t.Errorf("cached response mismatch qname=c.a.com want=10.1.1.1 got=%v", vals)
	}
	if srv.cacheHits.Load() == 0 {
		t.Errorf("cache hit count mismatch want=>0")
	}
}

func TestCacheAging(t *testing.T) {
	c := newCache(CacheConfig{Enabled: true, MaxSize: 10, MinTTL: 0, MaxTTL: 3600, NegativeTTL: 60})
	key := cacheKey{Name: "example.com", Type: 1, Upstream: "223.5.5.5"}
	ans := []*RR{{Name: "example.com", Type: 1, Class: 1, TTL: 100, RData: net.ParseIP("1.2.3.4").To4()}}
	c.Put(key, 0, ans, nil)
	hit := c.Get(key)
	if hit == nil || len(hit.Answers) != 1 || hit.Answers[0].TTL > 100 || hit.Answers[0].TTL < 90 {
		t.Fatalf("cache TTL mismatch want=~100 got=%+v", hit)
	}
	c.mu.Lock()
	for _, el := range c.items {
		el.Value.(*cacheEntry).storedAt = el.Value.(*cacheEntry).storedAt.Add(-90 * time.Second)
		el.Value.(*cacheEntry).expires = el.Value.(*cacheEntry).storedAt.Add(100 * time.Second)
	}
	c.mu.Unlock()
	hit = c.Get(key)
	if hit == nil || hit.Answers[0].TTL > 15 || hit.Answers[0].TTL == 0 {
		t.Fatalf("cache TTL mismatch want=~10 got=%+v", hit)
	}
	c.mu.Lock()
	for _, el := range c.items {
		el.Value.(*cacheEntry).expires = time.Now().Add(-time.Second)
	}
	c.mu.Unlock()
	if hit := c.Get(key); hit != nil {
		t.Fatalf("cache expiry mismatch want=miss got=%+v", hit)
	}
}
