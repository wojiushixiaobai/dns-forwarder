package forwarder

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Server   ServerConfig   `yaml:"server" json:"server"`
	Upstream UpstreamConfig `yaml:"upstream" json:"upstream"`
	Cache    CacheConfig    `yaml:"cache" json:"cache"`
	LogLevel string         `yaml:"log_level" json:"log_level"`
	LogFile  string         `yaml:"log_file" json:"log_file"`

	Forwards []Forward `yaml:"forwards" json:"forwards"`
}

// Nil allows the address family; false blocks it.
type AddressFamilyConfig struct {
	IPv4 *bool `yaml:"ipv4" json:"ipv4"`
	IPv6 *bool `yaml:"ipv6" json:"ipv6"`
}

func (a AddressFamilyConfig) AllowIPv4() bool { return a.IPv4 == nil || *a.IPv4 }
func (a AddressFamilyConfig) AllowIPv6() bool { return a.IPv6 == nil || *a.IPv6 }

func (a AddressFamilyConfig) AllowType(qtype uint16) bool {
	switch qtype {
	case 1:
		return a.AllowIPv4()
	case 28:
		return a.AllowIPv6()
	default:
		return true
	}
}

func (a AddressFamilyConfig) filterRRs(in []*RR) []*RR {
	if a.AllowIPv4() && a.AllowIPv6() {
		return in
	}
	out := make([]*RR, 0, len(in))
	for _, rr := range in {
		if rr.Type == 1 && !a.AllowIPv4() {
			continue
		}
		if rr.Type == 28 && !a.AllowIPv6() {
			continue
		}
		out = append(out, rr)
	}
	return out
}

type ServerConfig struct {
	Listen string `yaml:"listen" json:"listen"`
	Port   int    `yaml:"port" json:"port"`

	UDP *bool `yaml:"udp" json:"udp"`
	TCP *bool `yaml:"tcp" json:"tcp"`
}

func (s ServerConfig) ListenUDP() bool {
	if s.UDP == nil {
		return true
	}
	return *s.UDP
}

func (s ServerConfig) ListenTCP() bool {
	if s.TCP == nil {
		return true
	}
	return *s.TCP
}

type UpstreamConfig struct {
	Mode    string   `yaml:"mode" json:"mode"`
	Servers []string `yaml:"servers" json:"servers"`
	Timeout float64  `yaml:"timeout" json:"timeout"`
	Retries int      `yaml:"retries" json:"retries"`
}

type CacheConfig struct {
	Enabled     bool `yaml:"enabled" json:"enabled"`
	MaxSize     int  `yaml:"max_size" json:"max_size"`
	MaxTTL      int  `yaml:"max_ttl" json:"max_ttl"`
	NegativeTTL int  `yaml:"negative_ttl" json:"negative_ttl"`
	ServeStale  bool `yaml:"serve_stale" json:"serve_stale"`
}

func loadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	if strings.Contains(string(raw), "forward_files:") {
		return nil, fmt.Errorf("forward_files is now forwards, define each forward with file + servers (list), see config.yaml")
	}
	cfg := defaultConfig()

	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		if err := yaml.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
	default:
		return nil, fmt.Errorf("unknown config suffix %s, only .yaml/.yml supported", filepath.Ext(path))
	}
	if err := cfg.validate(path); err != nil {
		return nil, err
	}
	return cfg, nil
}

func defaultConfig() *Config {
	return &Config{
		Server:   ServerConfig{Listen: "0.0.0.0", Port: 53},
		Upstream: UpstreamConfig{Mode: "auto", Servers: []string{"udp://223.5.5.5", "udp://114.114.114.114"}, Timeout: 2, Retries: 1},
		Cache:    CacheConfig{Enabled: true, MaxSize: 10000, NegativeTTL: 60},
		LogLevel: "info",
		LogFile:  "logs/dns-forwarder.log",
	}
}

func (c *Config) validate(configPath string) error {
	if c.Cache.MaxTTL < 0 {
		return fmt.Errorf("cache.max_ttl invalid: %d (expected non-negative seconds)", c.Cache.MaxTTL)
	}
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return fmt.Errorf("server.port invalid: %d", c.Server.Port)
	}
	if !c.Server.ListenUDP() && !c.Server.ListenTCP() {
		return fmt.Errorf("server.udp and server.tcp cannot both be off, at least one protocol must listen")
	}

	switch strings.ToLower(c.Upstream.Mode) {
	case "", "static", "dhcp", "auto":
	default:
		return fmt.Errorf("upstream.mode invalid: %s (static|dhcp|auto)", c.Upstream.Mode)
	}
	if c.Upstream.Timeout <= 0 {
		c.Upstream.Timeout = 2
	}
	if c.Upstream.Retries < 1 {
		c.Upstream.Retries = 1
	}

	if _, err := parseUpstreamList(c.Upstream.Servers); err != nil {
		return fmt.Errorf("upstream.servers: %w", err)
	}

	baseDir := filepath.Dir(configPath)
	if _, err := loadForwards(c.Forwards, baseDir); err != nil {
		return err
	}
	return nil
}

var nameserverRe = regexp.MustCompile(`(?m)^\s*nameserver\s+(\S+)`)

func dhcpServers() []string {
	raw, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range nameserverRe.FindAllStringSubmatch(string(raw), -1) {
		if !strings.HasPrefix(m[1], "127.") {
			out = append(out, m[1])
		}
	}
	return out
}
