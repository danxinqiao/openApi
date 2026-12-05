package config

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ChainProxy is one extra first-hop proxy the operator configured by hand,
// alongside the chain subscription.
//
// A chain subscription carries a whole node list; a hand-written entry carries
// a single endpoint, optionally with a username and a password. Both are
// first hops: mihomo dials the front nodes through whichever of them is
// alive, so the operator can add a private relay next to a public list.
type ChainProxy struct {
	// Name is the proxy name mihomo knows it by. It is derived from the
	// endpoint, because the operator only types a URL.
	Name string `json:"name"`
	// Type is the mihomo proxy type: socks5 or http.
	Type string `json:"type"`
	// Server is the host or address of the proxy.
	Server string `json:"server"`
	// Port is the port of the proxy.
	Port int `json:"port"`
	// Username and Password authenticate against the proxy. Both are empty
	// when the endpoint needs no credentials.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// TLS marks an https endpoint, which mihomo reaches with tls: true.
	TLS bool `json:"tls,omitempty"`
}

// proxyCommentPrefixes turn a line into a comment. Only a leading prefix counts:
// a subscription URL may carry a #fragment, so an inline # is data, not a
// comment. Commented lines are kept in the configuration so the operator can
// switch an entry back on, but they never dial anything.
var proxyCommentPrefixes = []string{"#", "//"}

// IsProxyComment reports whether a line is a comment rather than an entry.
func IsProxyComment(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	for _, prefix := range proxyCommentPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

// proxyEntryCount counts the lines that actually dial something, so a list
// holding nothing but comments does not read as a configured pool.
func proxyEntryCount(raws []string) int {
	count := 0
	for _, raw := range raws {
		if strings.TrimSpace(raw) == "" || IsProxyComment(raw) {
			continue
		}
		count++
	}
	return count
}

// ChainProxySchemes are the URL schemes a chain proxy may use. socks5h is
// the same proxy as socks5 with the name resolution done by the proxy.
var ChainProxySchemes = []string{"socks5", "socks5h", "http", "https"}

// DefaultChainProxyPort is the port used when the URL carries none.
func DefaultChainProxyPort(scheme string) int {
	switch strings.ToLower(scheme) {
	case "http":
		return 80
	case "https":
		return 443
	default:
		return 1080
	}
}

// ParseChainProxy reads one chain proxy from its URL form, e.g.
// "socks5://user:pass@host:1080" or "http://host:3128".
//
// The scheme decides the mihomo proxy type, and the userinfo carries the
// credentials. A URL without a port takes the default port of the scheme.
func ParseChainProxy(raw string) (ChainProxy, error) {
	return ParseProxyURL(raw, ChainProxyNamePrefix)
}

// ParseFrontProxy reads one hand-written front node. It is the same URL form as
// a chain proxy, but the name is namespaced differently: a relay used both as a
// first hop and as a front node must not be defined twice in one mihomo config.
func ParseFrontProxy(raw string) (ChainProxy, error) {
	return ParseProxyURL(raw, FrontProxyNamePrefix)
}

// ParseProxyURL parses one proxy URL and names it with the given prefix.
func ParseProxyURL(raw, prefix string) (ChainProxy, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ChainProxy{}, errors.New("chain proxy is empty")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return ChainProxy{}, fmt.Errorf("chain proxy %q is not a URL", trimmed)
	}
	scheme := strings.ToLower(parsed.Scheme)
	// mihomo has no "https" proxy type: an https endpoint is an http proxy
	// reached over TLS. The port default still follows the typed scheme.
	portScheme := scheme
	tls := false
	switch scheme {
	case "socks5", "socks5h":
		scheme = "socks5"
	case "http":
	case "https":
		scheme = "http"
		tls = true
	default:
		return ChainProxy{}, fmt.Errorf("chain proxy %q uses an unsupported scheme", trimmed)
	}
	if parsed.Hostname() == "" {
		return ChainProxy{}, fmt.Errorf("chain proxy %q has no host", trimmed)
	}
	port := DefaultChainProxyPort(portScheme)
	if raw := parsed.Port(); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value <= 0 || value > 65535 {
			return ChainProxy{}, fmt.Errorf("chain proxy %q has an invalid port", trimmed)
		}
		port = value
	}
	proxy := ChainProxy{
		Name:   ProxyName(prefix, scheme, parsed.Hostname(), port),
		Type:   scheme,
		Server: parsed.Hostname(),
		Port:   port,
		TLS:    tls,
	}
	if parsed.User != nil {
		proxy.Username = parsed.User.Username()
		proxy.Password, _ = parsed.User.Password()
	}
	return proxy, nil
}

// Namespace prefixes keep a hand-written proxy from colliding with a node of a
// subscription, and from colliding with itself when it is used in both roles.
const (
	ChainProxyNamePrefix = "chain-proxy"
	FrontProxyNamePrefix = "front-node"
)

// ChainProxyName is the name a chain proxy carries in mihomo.
func ChainProxyName(scheme, server string, port int) string {
	return ProxyName(ChainProxyNamePrefix, scheme, server, port)
}

// ProxyName derives the mihomo proxy name from the endpoint and the role prefix,
// so the same proxy always gets the same name.
func ProxyName(prefix, scheme, server string, port int) string {
	return fmt.Sprintf("%s-%s-%s-%d", prefix, scheme, server, port)
}

// ParseChainProxies reads every entry of a hand-written chain proxy list.
func ParseChainProxies(raws []string) ([]ChainProxy, error) {
	return parseProxyList(raws, ParseChainProxy)
}

// ParseFrontProxies reads every entry of a hand-written front node list.
func ParseFrontProxies(raws []string) ([]ChainProxy, error) {
	return parseProxyList(raws, ParseFrontProxy)
}

func parseProxyList(raws []string, parse func(string) (ChainProxy, error)) ([]ChainProxy, error) {
	proxies := make([]ChainProxy, 0, len(raws))
	seen := make(map[string]struct{}, len(raws))
	for _, raw := range raws {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || IsProxyComment(trimmed) {
			continue
		}
		proxy, err := parse(trimmed)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[proxy.Name]; ok {
			continue
		}
		seen[proxy.Name] = struct{}{}
		proxies = append(proxies, proxy)
	}
	return proxies, nil
}

// trimChainProxies drops blank entries and keeps the order the operator typed,
// so the list they see in the admin page is the list mihomo gets.
func trimChainProxies(raws []string) []string {
	if len(raws) == 0 {
		return nil
	}
	proxies := make([]string, 0, len(raws))
	for _, raw := range raws {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		proxies = append(proxies, trimmed)
	}
	if len(proxies) == 0 {
		return nil
	}
	return proxies
}
