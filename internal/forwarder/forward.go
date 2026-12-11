package forwarder

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type ForwardRule struct {
	Pattern string
	Servers []UpstreamServer
	Source  string
	Timeout float64
	Retries int

	AddressFamily AddressFamilyConfig
}

// Plain and suffix patterns match the domain and subdomains; wildcards match subdomains only.
func (r ForwardRule) matches(qname string) bool {
	p := r.Pattern
	switch {
	case strings.HasPrefix(p, "*."):

		return strings.HasSuffix(qname, "."+p[2:])
	case strings.HasPrefix(p, "."):

		return qname == p[1:] || strings.HasSuffix(qname, p)
	default:

		return qname == p || strings.HasSuffix(qname, "."+p)
	}
}

// Longer patterns win; ties favor plain, then wildcard, then suffix.
func (r ForwardRule) specificity() int {

	p := r.Pattern
	kind := 2
	if strings.HasPrefix(p, "*.") {
		kind = 1
	} else if strings.HasPrefix(p, ".") {
		kind = 0
	}
	return len(p)*10 + kind
}

func sortRules(rules []ForwardRule) {
	sort.SliceStable(rules, func(i, j int) bool {
		return rules[i].specificity() > rules[j].specificity()
	})
}

type StringList []string

func (s *StringList) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		*s = []string{value.Value}
		return nil
	}
	var list []string
	if err := value.Decode(&list); err != nil {
		return err
	}
	*s = list
	return nil
}

type Forward struct {
	File    string     `yaml:"file"`
	Servers StringList `yaml:"servers"`
	Timeout float64    `yaml:"timeout"`
	Retries int        `yaml:"retries"`
	Domains []string   `yaml:"domains"`

	AddressFamily AddressFamilyConfig `yaml:"address_family" json:"address_family"`
}

func loadForwards(cfgs []Forward, baseDir string) ([]ForwardRule, error) {
	var rules []ForwardRule
	for i, cfg := range cfgs {
		servers := []string(cfg.Servers)
		if len(servers) == 0 {
			return nil, fmt.Errorf("forwards[%d]: missing servers (write several DNS as a list)", i)
		}
		if !cfg.AddressFamily.AllowIPv4() && !cfg.AddressFamily.AllowIPv6() {
			return nil, fmt.Errorf("forwards[%d]: address_family.ipv4 and ipv6 cannot both be off, at least one family must be allowed", i)
		}
		parsed, err := parseUpstreamList(servers)
		if err != nil {
			return nil, fmt.Errorf("forwards[%d]: %w", i, err)
		}
		if cfg.File == "" && len(cfg.Domains) == 0 {
			return nil, fmt.Errorf("forwards[%d]: missing file or domains, at least one required", i)
		}

		for _, d := range cfg.Domains {
			p, err := normalizePattern(d)
			if err != nil {
				return nil, fmt.Errorf("forwards[%d]: %w", i, err)
			}
			rules = append(rules, ForwardRule{Pattern: p, Servers: parsed,
				Source: "config", Timeout: cfg.Timeout, Retries: cfg.Retries,
				AddressFamily: cfg.AddressFamily})
		}

		if cfg.File != "" {
			rs, err := loadDomainListFile(resolvePath(baseDir, cfg.File), parsed)
			if err != nil {
				return nil, fmt.Errorf("forwards[%d]: %w", i, err)
			}
			for j := range rs {
				rs[j].Timeout = cfg.Timeout
				rs[j].Retries = cfg.Retries
				rs[j].AddressFamily = cfg.AddressFamily
			}
			rules = append(rules, rs...)
		}
	}
	sortRules(rules)
	return rules, nil
}

func resolvePath(baseDir, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(baseDir, p)
}

func normalizePattern(s string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(s))
	p = strings.TrimSuffix(p, ".")
	if p == "" || p == "*" || p == "." {
		return "", fmt.Errorf("invalid domain pattern %q", s)
	}
	return p, nil
}

func loadDomainListFile(path string, servers []UpstreamServer) ([]ForwardRule, error) {
	if strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml") {
		return nil, fmt.Errorf("forward file %s: yaml not supported, use .txt, one domain per line", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read forward file %s: %w", path, err)
	}
	defer f.Close()
	var rules []ForwardRule
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := normalizePattern(strings.Fields(line)[0])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		rules = append(rules, ForwardRule{Pattern: p, Servers: servers, Source: path})
	}
	return rules, sc.Err()
}
