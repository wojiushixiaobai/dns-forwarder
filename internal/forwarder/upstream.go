package forwarder

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

type UpstreamServer struct {
	Scheme string
	Host   string
	Port   int
	Raw    string
}

func (u UpstreamServer) Addr() string {
	return net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
}

func parseUpstream(s string) (UpstreamServer, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return UpstreamServer{}, fmt.Errorf("empty upstream address")
	}
	scheme := "udp"
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		scheme = strings.ToLower(rest[:i])
		rest = rest[i+3:]
		switch scheme {
		case "udp", "tcp":
		case "https", "http", "tls", "doh", "dot", "dns-over-https", "dns-over-tls":
			return UpstreamServer{}, fmt.Errorf("upstream %q: DoH/DoT not implemented (only udp:// / tcp:// supported)", raw)
		default:
			return UpstreamServer{}, fmt.Errorf("upstream %q: unknown scheme %q, only udp:// / tcp:// supported", raw, scheme)
		}
		if rest == "" {
			return UpstreamServer{}, fmt.Errorf("upstream %q: missing address", raw)
		}
	}
	host, port, err := splitHostPort(rest)
	if err != nil {
		return UpstreamServer{}, fmt.Errorf("upstream %q: %w", raw, err)
	}
	if port < 1 || port > 65535 {
		return UpstreamServer{}, fmt.Errorf("upstream %q: invalid port %d", raw, port)
	}
	return UpstreamServer{Scheme: scheme, Host: host, Port: port, Raw: raw}, nil
}

func splitHostPort(rest string) (string, int, error) {
	if strings.HasPrefix(rest, "[") {
		host, portStr, err := net.SplitHostPort(rest)
		if err != nil {
			return "", 0, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return "", 0, fmt.Errorf("invalid port: %s", portStr)
		}
		return host, port, nil
	}
	switch strings.Count(rest, ":") {
	case 0:
		return rest, 53, nil
	case 1:
		host, portStr, err := net.SplitHostPort(rest)
		if err != nil {
			return "", 0, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return "", 0, fmt.Errorf("invalid port: %s", portStr)
		}
		return host, port, nil
	default:

		return rest, 53, nil
	}
}

func parseUpstreamList(list []string) ([]UpstreamServer, error) {
	var out []UpstreamServer
	for _, s := range list {
		u, err := parseUpstream(s)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("upstream list empty")
	}
	return out, nil
}
