package mihomo

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Subscription formats mcode accepts.
//
// Clash providers (a body carrying a top-level proxies: block) are written to
// disk as they arrive. Everything else public subscription services publish is
// a list of share links, one per line, sometimes wrapped in base64. mihomo
// cannot read those, so they are rendered into a proxies: block here. Doing the
// conversion inside the gateway keeps one link usable everywhere instead of
// asking the operator to pre-convert per platform.
const (
	SubscriptionFormatClash     = "clash"
	SubscriptionFormatShareLink = "sharelink"
)

// NormalizeSubscription turns a downloaded body into something mihomo can load
// as a file provider. It reports the detected format and how many lines it had
// to drop because no supported protocol could be built from them.
func NormalizeSubscription(body []byte) ([]byte, string, int, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, "", 0, errors.New("subscription is empty")
	}
	if hasClashProvider(body) {
		return body, SubscriptionFormatClash, 0, nil
	}
	text := string(body)
	if decoded, ok := decodeSubscriptionBase64(text); ok {
		text = decoded
	}
	nodes, dropped := ParseShareLinks(text)
	if len(nodes) == 0 {
		return nil, "", dropped, errors.New("subscription carries neither a proxies: section nor supported share links")
	}
	return renderProviderYAML(nodes), SubscriptionFormatShareLink, dropped, nil
}

// hasClashProvider reports whether the body already is a Clash provider: a
// top-level proxies: or proxy-providers: block is all mihomo needs. It scans
// bytes so detecting the format does not copy and split the whole body.
func hasClashProvider(body []byte) bool {
	for len(body) > 0 {
		var line []byte
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			line, body = body[:i], body[i+1:]
		} else {
			line, body = body, nil
		}
		trimmed := bytes.TrimSpace(line)
		if bytes.HasPrefix(trimmed, []byte("proxies:")) || bytes.HasPrefix(trimmed, []byte("proxy-providers:")) {
			return true
		}
	}
	return false
}

// decodeSubscriptionBase64 unwraps the base64 envelope most subscription
// services use. A body that is already plain text stays untouched.
func decodeSubscriptionBase64(text string) (string, bool) {
	compact := strings.Join(strings.Fields(text), "")
	if compact == "" {
		return "", false
	}
	if !looksBase64(compact) {
		return "", false
	}
	decoded, ok := decodeBase64(compact)
	if !ok {
		return "", false
	}
	// A decoded body has to look like a link list; random bytes decode just as
	// well as a subscription does.
	if !strings.Contains(decoded, "://") {
		return "", false
	}
	return decoded, true
}

// looksBase64 rejects text with characters base64 never carries, so a share
// link list is not mistaken for an envelope.
func looksBase64(text string) bool {
	for _, r := range text {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '+', r == '/', r == '=', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// decodeBase64 accepts the four alphabets subscription services use.
func decodeBase64(text string) (string, bool) {
	encodings := []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	}
	for _, encoding := range encodings {
		if decoded, err := encoding.DecodeString(text); err == nil {
			return string(decoded), true
		}
	}
	return "", false
}

// ParseShareLinks builds one Clash proxy per supported share link and reports
// how many lines carried a protocol it cannot build.
func ParseShareLinks(text string) ([]map[string]any, int) {
	nodes := make([]map[string]any, 0, 256)
	dropped := 0
	seen := make(map[string]int, 256)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if !strings.Contains(line, "://") {
			continue
		}
		node, ok := parseShareLink(line)
		if !ok {
			dropped++
			continue
		}
		node["name"] = uniqueNodeName(node["name"], seen)
		nodes = append(nodes, node)
	}
	return nodes, dropped
}

// uniqueNodeName keeps provider names unique: mihomo addresses a node by name,
// so duplicates would make the health check and the pruning lookups collide.
func uniqueNodeName(raw any, seen map[string]int) string {
	name, _ := raw.(string)
	name = strings.TrimSpace(name)
	if name == "" {
		name = "node"
	}
	seen[name]++
	if count := seen[name]; count > 1 {
		return fmt.Sprintf("%s #%d", name, count)
	}
	return name
}

// parseShareLink dispatches on the link scheme.
func parseShareLink(raw string) (map[string]any, bool) {
	marker := strings.Index(raw, "://")
	if marker <= 0 {
		return nil, false
	}
	scheme := strings.ToLower(strings.TrimSpace(raw[:marker]))
	body := raw[marker+3:]
	var name string
	if hash := strings.Index(body, "#"); hash >= 0 {
		name = decodeFragment(body[hash+1:])
		body = body[:hash]
	}
	switch scheme {
	case "ss":
		return parseShadowsocks(body, name)
	case "vmess":
		return parseVMess(body, name)
	case "vless":
		return parseVLESS(body, name)
	case "trojan":
		return parseTrojan(body, name)
	case "hysteria2", "hy2":
		return parseHysteria2(body, name)
	case "hysteria":
		return parseHysteria(body, name)
	case "tuic":
		return parseTUIC(body, name)
	default:
		return nil, false
	}
}

// decodeFragment resolves a percent-encoded node name.
func decodeFragment(raw string) string {
	if decoded, err := url.PathUnescape(strings.TrimSpace(raw)); err == nil {
		return decoded
	}
	return strings.TrimSpace(raw)
}

// cutQuery splits the query string off a link body.
func cutQuery(body string) (string, url.Values) {
	body = strings.TrimSuffix(body, "/")
	if index := strings.Index(body, "?"); index >= 0 {
		values, err := url.ParseQuery(body[index+1:])
		if err != nil {
			return body[:index], url.Values{}
		}
		return body[:index], values
	}
	return body, url.Values{}
}

// splitUserHost splits "userinfo@host:port".
func splitUserHost(body string) (userinfo, host string, port int, ok bool) {
	at := strings.LastIndex(body, "@")
	if at <= 0 {
		return "", "", 0, false
	}
	host, port, ok = splitHostPort(body[at+1:])
	if !ok {
		return "", "", 0, false
	}
	return body[:at], host, port, true
}

// splitHostPort reads "host:port" and "[v6]:port".
func splitHostPort(raw string) (string, int, bool) {
	raw = strings.TrimSpace(raw)
	host, portText, err := net.SplitHostPort(raw)
	if err != nil {
		return "", 0, false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", 0, false
	}
	return host, port, true
}

// firstNonEmpty returns the first non-empty candidate.
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// boolParam reads the boolean spellings subscription links use.
func boolParam(values url.Values, keys ...string) bool {
	for _, key := range keys {
		raw, ok := values[key]
		if !ok || len(raw) == 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(raw[0])) {
		case "1", "true", "yes", "on":
			return true
		}
	}
	return false
}

// alpnList turns a comma separated alpn into a list, which is what mihomo wants.
func alpnList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// parseShadowsocks handles both the modern (base64 userinfo) and the legacy
// (whole payload base64) shapes.
func parseShadowsocks(body, name string) (map[string]any, bool) {
	body, query := cutQuery(body)
	var userinfo string
	var host string
	var port int

	if bootstrapUser, bootstrapHost, bootstrapPort, ok := splitUserHost(body); ok {
		userinfo, host, port = bootstrapUser, bootstrapHost, bootstrapPort
	} else {
		decoded, ok := decodeBase64(strings.TrimSpace(body))
		if !ok {
			return nil, false
		}
		userinfo, host, port, ok = splitUserHost(decoded)
		if !ok {
			return nil, false
		}
	}
	if decoded, ok := decodeBase64(strings.TrimSpace(userinfo)); ok {
		userinfo = decoded
	}
	method, password, ok := strings.Cut(userinfo, ":")
	if !ok || method == "" || password == "" {
		return nil, false
	}
	method = strings.ToLower(strings.TrimSpace(method))
	if !shadowsocksCipherUsable(method, password) {
		return nil, false
	}
	node := map[string]any{
		"name":     name,
		"type":     "ss",
		"server":   host,
		"port":     port,
		"cipher":   method,
		"password": password,
		"udp":      true,
	}
	applyShadowsocksPlugin(node, query.Get("plugin"))
	return node, true
}

// shadowsocksCiphers are the methods mihomo can initialise. An unknown method is
// not a node with a quirk: mihomo refuses the whole provider file, which empties
// the pool and with it every tunnel, so the entry is dropped here instead.
var shadowsocksCiphers = map[string]bool{
	"none": true, "plain": true, "dummy": true,
	"aes-128-gcm": true, "aes-192-gcm": true, "aes-256-gcm": true,
	"chacha20-ietf-poly1305": true, "xchacha20-ietf-poly1305": true,
	"chacha20-poly1305": true, "xchacha20-poly1305": true,
	"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true,
	"2022-blake3-chacha20-poly1305": true,
	"aes-128-ctr":                   true, "aes-192-ctr": true, "aes-256-ctr": true,
	"aes-128-cfb": true, "aes-192-cfb": true, "aes-256-cfb": true,
	"aes-128-ofb": true, "aes-192-ofb": true, "aes-256-ofb": true,
	"chacha20": true, "chacha20-ietf": true, "xchacha20": true,
	"rc4-md5": true, "rc4": true, "bf-cfb": true, "cast5-cfb": true,
	"des-cfb": true, "idea-cfb": true, "seed-cfb": true,
	"camellia-128-cfb": true, "camellia-192-cfb": true, "camellia-256-cfb": true,
	"salsa20": true,
}

// shadowsocksCipherUsable also checks the 2022 methods, whose password is a
// base64 key of an exact length: a short or non-base64 key is what a public
// subscription publishes when it copies a password from another protocol.
func shadowsocksCipherUsable(method, password string) bool {
	if !shadowsocksCiphers[method] {
		return false
	}
	var want int
	switch method {
	case "2022-blake3-aes-128-gcm":
		want = 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		want = 32
	default:
		return true
	}
	decoded, ok := decodeBase64(strings.TrimSpace(password))
	return ok && len(decoded) == want
}

// validUUID accepts the two shapes mihomo's uuid parser takes: the canonical
// 36-character form and the 32-character hex form. An invalid id aborts the
// whole provider, so a node carrying one is dropped.
func validUUID(raw string) bool {
	value := strings.TrimSpace(strings.Trim(raw, "{}"))
	if len(value) == 32 {
		_, err := strconv.ParseUint(value[:16], 16, 64)
		_, err2 := strconv.ParseUint(value[16:], 16, 64)
		return err == nil && err2 == nil
	}
	if len(value) != 36 {
		return false
	}
	for i, r := range value {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !isHexDigit(byte(r)) {
				return false
			}
		}
	}
	return true
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// applyShadowsocksPlugin maps the SIP002 plugin string onto mihomo's plugin
// options: "obfs-local;obfs=http;obfs-host=example.com".
func applyShadowsocksPlugin(node map[string]any, raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	parts := strings.Split(raw, ";")
	plugin := strings.ToLower(strings.TrimSpace(parts[0]))
	options := make(map[string]any, 4)
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		options[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(value)
	}
	switch plugin {
	case "obfs-local", "simple-obfs", "obfs":
		mode := firstNonEmpty(textOption(options, "obfs"), textOption(options, "mode"), "http")
		opts := map[string]any{"mode": mode}
		if host := firstNonEmpty(textOption(options, "obfs-host"), textOption(options, "host")); host != "" {
			opts["host"] = host
		}
		node["plugin"] = "obfs"
		node["plugin-opts"] = opts
	case "v2ray-plugin":
		mode := firstNonEmpty(textOption(options, "mode"), "websocket")
		opts := map[string]any{"mode": mode}
		if host := textOption(options, "host"); host != "" {
			opts["host"] = host
		}
		if path := textOption(options, "path"); path != "" {
			opts["path"] = path
		}
		if _, tls := options["tls"]; tls {
			opts["tls"] = true
		}
		node["plugin"] = "v2ray-plugin"
		node["plugin-opts"] = opts
	}
}

// textOption reads a string option.
func textOption(options map[string]any, key string) string {
	if value, ok := options[key]; ok {
		if text, ok := value.(string); ok {
			return text
		}
	}
	return ""
}

// parseVMess reads the base64 JSON payload. Keys are single letters, and an
// empty value means "absent" for every one of them.
func parseVMess(body, name string) (map[string]any, bool) {
	decoded, ok := decodeBase64(strings.TrimSpace(body))
	if !ok {
		return nil, false
	}
	var payload struct {
		PS   string `json:"ps"`
		Add  string `json:"add"`
		Port any    `json:"port"`
		ID   string `json:"id"`
		Aid  any    `json:"aid"`
		Scy  string `json:"scy"`
		Net  string `json:"net"`
		Type string `json:"type"`
		Host string `json:"host"`
		Path string `json:"path"`
		TLS  string `json:"tls"`
		SNI  string `json:"sni"`
		ALPN string `json:"alpn"`
		FP   string `json:"fp"`
	}
	if err := json.Unmarshal([]byte(decoded), &payload); err != nil {
		return nil, false
	}
	host := strings.Trim(strings.TrimSpace(payload.Add), "[]")
	port := intValue(payload.Port)
	if host == "" || port < 1 || port > 65535 || !validUUID(payload.ID) {
		return nil, false
	}
	if strings.TrimSpace(name) == "" {
		name = payload.PS
	}
	node := map[string]any{
		"name":    name,
		"type":    "vmess",
		"server":  host,
		"port":    port,
		"uuid":    payload.ID,
		"alterId": intValue(payload.Aid),
		"cipher":  vmessCipher(payload.Scy),
		"udp":     true,
	}
	network := strings.ToLower(strings.TrimSpace(payload.Net))
	if network == "" {
		network = "tcp"
	}
	if tls := strings.ToLower(strings.TrimSpace(payload.TLS)); tls == "tls" || tls == "reality" {
		node["tls"] = true
		if server := firstNonEmpty(payload.SNI, payload.Host); server != "" {
			node["servername"] = server
		}
	}
	if fp := strings.TrimSpace(payload.FP); fp != "" {
		node["client-fingerprint"] = fp
	}
	if alpn := alpnList(payload.ALPN); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	applyTransport(node, network, payload.Host, payload.Path, "")
	return node, true
}

// vmessCipher keeps only the ciphers mihomo's vmess outbound accepts; anything
// else is treated as the default rather than failing the whole provider.
func vmessCipher(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "none", "zero", "aes-128-gcm", "chacha20-poly1305", "auto":
		return strings.ToLower(strings.TrimSpace(raw))
	}
	return "auto"
}

// applyTransport fills the network and the transport options for vmess, vless
// and trojan, which all spell them the same way.
func applyTransport(node map[string]any, network, host, path, serviceName string) {
	if network == "" || network == "tcp" || network == "none" {
		return
	}
	node["network"] = network
	switch network {
	case "ws":
		opts := map[string]any{}
		if path = firstNonEmpty(path, "/"); path != "" {
			opts["path"] = path
		}
		if host != "" {
			opts["headers"] = map[string]any{"Host": host}
		}
		node["ws-opts"] = opts
	case "grpc":
		name := firstNonEmpty(serviceName, path)
		opts := map[string]any{}
		if name != "" {
			opts["grpc-service-name"] = name
		}
		node["grpc-opts"] = opts
	case "h2", "http":
		opts := map[string]any{}
		if path != "" {
			opts["path"] = path
		}
		if host != "" {
			opts["host"] = []string{host}
		}
		node["h2-opts"] = opts
	}
}

// parseVLESS reads the vless query parameters, including the reality block.
func parseVLESS(body, name string) (map[string]any, bool) {
	body, query := cutQuery(body)
	userinfo, host, port, ok := splitUserHost(body)
	if !ok {
		return nil, false
	}
	uuid, _, _ := strings.Cut(userinfo, ":")
	uuid = strings.TrimSpace(uuid)
	if !validUUID(uuid) {
		return nil, false
	}
	node := map[string]any{
		"name":   name,
		"type":   "vless",
		"server": host,
		"port":   port,
		"uuid":   uuid,
		"udp":    true,
	}
	security := strings.ToLower(firstNonEmpty(query.Get("security"), "none"))
	if security == "tls" || security == "reality" || security == "xtls" {
		node["tls"] = true
		if server := firstNonEmpty(query.Get("sni"), query.Get("host"), query.Get("peer")); server != "" {
			node["servername"] = server
		}
	}
	if security == "reality" {
		reality := map[string]any{}
		if key := strings.TrimSpace(query.Get("pbk")); key != "" {
			reality["public-key"] = key
		}
		if id := strings.TrimSpace(query.Get("sid")); id != "" {
			reality["short-id"] = id
		}
		if len(reality) > 0 {
			node["reality-opts"] = reality
		}
	}
	if fingerprint := strings.TrimSpace(query.Get("fp")); fingerprint != "" {
		node["client-fingerprint"] = fingerprint
	}
	if flow := strings.TrimSpace(query.Get("flow")); flow != "" {
		node["flow"] = flow
	}
	if alpn := alpnList(query.Get("alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	network := strings.ToLower(strings.TrimSpace(query.Get("type")))
	applyTransport(node, network, query.Get("host"), query.Get("path"), firstNonEmpty(query.Get("serviceName"), query.Get("servicename")))
	return node, true
}

// parseTrojan reads the password form with its ws/grpc options.
func parseTrojan(body, name string) (map[string]any, bool) {
	body, query := cutQuery(body)
	userinfo, host, port, ok := splitUserHost(body)
	if !ok {
		return nil, false
	}
	password := strings.TrimSpace(userinfo)
	if unescaped, err := url.PathUnescape(password); err == nil {
		password = unescaped
	}
	if password == "" {
		return nil, false
	}
	node := map[string]any{
		"name":     name,
		"type":     "trojan",
		"server":   host,
		"port":     port,
		"password": password,
		"udp":      true,
	}
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer")); sni != "" {
		node["sni"] = sni
	}
	if boolParam(query, "allowInsecure", "insecure", "skip-cert-verify") {
		node["skip-cert-verify"] = true
	}
	if alpn := alpnList(query.Get("alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	if fingerprint := strings.TrimSpace(query.Get("fp")); fingerprint != "" {
		node["client-fingerprint"] = fingerprint
	}
	// trojan only speaks tcp, ws and grpc in mihomo; any other network value
	// would make the whole provider invalid.
	network := strings.ToLower(strings.TrimSpace(query.Get("type")))
	if network != "ws" && network != "grpc" {
		network = ""
	}
	applyTransport(node, network, query.Get("host"), query.Get("path"), firstNonEmpty(query.Get("serviceName"), query.Get("servicename")))
	return node, true
}

// parseHysteria2 reads hysteria2/hy2. The password may arrive as userinfo with
// a colon-separated suffix, which is why everything before the first colon is
// not assumed to be the password.
func parseHysteria2(body, name string) (map[string]any, bool) {
	body, query := cutQuery(body)
	userinfo, host, port, ok := splitUserHost(body)
	if !ok {
		return nil, false
	}
	password := strings.TrimSpace(userinfo)
	if unescaped, err := url.PathUnescape(password); err == nil {
		password = unescaped
	}
	if password == "" {
		return nil, false
	}
	node := map[string]any{
		"name":     name,
		"type":     "hysteria2",
		"server":   host,
		"port":     port,
		"password": password,
	}
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer")); sni != "" {
		node["sni"] = sni
	}
	if boolParam(query, "insecure", "allowInsecure", "skip-cert-verify") {
		node["skip-cert-verify"] = true
	}
	if obfs := strings.ToLower(strings.TrimSpace(query.Get("obfs"))); obfs != "" {
		// mihomo implements exactly one obfuscator here; an unknown name makes
		// the whole provider invalid.
		if obfs != "salamander" {
			return nil, false
		}
		node["obfs"] = obfs
		if value := firstNonEmpty(query.Get("obfs-password"), query.Get("obfs_password")); value != "" {
			node["obfs-password"] = value
		} else {
			return nil, false
		}
	}
	if alpn := alpnList(query.Get("alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	if up := strings.TrimSpace(query.Get("up")); up != "" {
		node["up"] = up
	}
	if down := strings.TrimSpace(query.Get("down")); down != "" {
		node["down"] = down
	}
	return node, true
}

// parseHysteria reads the first hysteria protocol, which puts the auth and the
// bandwidth in the query string instead of the userinfo.
func parseHysteria(body, name string) (map[string]any, bool) {
	body, query := cutQuery(body)
	host, port, ok := splitHostPort(strings.TrimPrefix(body, "//"))
	if !ok {
		return nil, false
	}
	node := map[string]any{
		"name":   name,
		"type":   "hysteria",
		"server": host,
		"port":   port,
	}
	if auth := firstNonEmpty(query.Get("auth"), query.Get("auth-str"), query.Get("authStr")); auth != "" {
		node["auth-str"] = auth
	}
	if peer := firstNonEmpty(query.Get("peer"), query.Get("sni")); peer != "" {
		node["sni"] = peer
	}
	if up := firstNonEmpty(query.Get("upmbps"), query.Get("up")); up != "" {
		node["up"] = up
	}
	if down := firstNonEmpty(query.Get("downmbps"), query.Get("down")); down != "" {
		node["down"] = down
	}
	if boolParam(query, "insecure", "allowInsecure") {
		node["skip-cert-verify"] = true
	}
	if protocol := strings.TrimSpace(query.Get("protocol")); protocol != "" {
		node["protocol"] = protocol
	}
	if obfs := strings.TrimSpace(query.Get("obfs")); obfs != "" {
		node["obfs"] = obfs
	}
	if alpn := alpnList(query.Get("alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	return node, true
}

// parseTUIC reads tuic v4/v5 links, which carry uuid and password in the
// userinfo.
func parseTUIC(body, name string) (map[string]any, bool) {
	body, query := cutQuery(body)
	userinfo, host, port, ok := splitUserHost(body)
	if !ok {
		return nil, false
	}
	uuid, password, hasPassword := strings.Cut(userinfo, ":")
	if unescaped, err := url.PathUnescape(password); err == nil {
		password = unescaped
	}
	uuid = strings.TrimSpace(uuid)
	if !validUUID(uuid) {
		return nil, false
	}
	node := map[string]any{
		"name":   name,
		"type":   "tuic",
		"server": host,
		"port":   port,
		"uuid":   uuid,
		"udp":    true,
	}
	if hasPassword && password != "" {
		node["password"] = password
	}
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer")); sni != "" {
		node["sni"] = sni
	}
	if alpn := alpnList(query.Get("alpn")); len(alpn) > 0 {
		node["alpn"] = alpn
	}
	if boolParam(query, "allow_insecure", "insecure", "allowInsecure") {
		node["skip-cert-verify"] = true
	}
	if mode := firstNonEmpty(query.Get("udp_relay_mode"), query.Get("udp-relay-mode")); mode != "" {
		node["udp-relay-mode"] = mode
	}
	if controller := firstNonEmpty(query.Get("congestion_control"), query.Get("congestion-controller")); controller != "" {
		node["congestion-controller"] = controller
	}
	return node, true
}

// intValue reads a port or alterId that a JSON payload may carry as a number or
// as a string.
func intValue(raw any) int {
	switch value := raw.(type) {
	case float64:
		return int(value)
	case json.Number:
		if parsed, err := value.Int64(); err == nil {
			return int(parsed)
		}
	case string:
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
			return parsed
		}
	}
	return 0
}

// renderProviderYAML writes the proxies: block mcode stores for mihomo. Field
// order is stable (the fields mihomo always needs first, the rest sorted) so the
// file stays readable and diffs stay small.
func renderProviderYAML(nodes []map[string]any) []byte {
	var b strings.Builder
	b.WriteString("proxies:\n")
	for _, node := range nodes {
		first := true
		for _, key := range orderedProxyKeys(node) {
			writeYAMLField(&b, "  ", key, node[key], first)
			first = false
		}
	}
	return []byte(b.String())
}

// orderedProxyKeys puts the identifying fields first and sorts the rest.
func orderedProxyKeys(node map[string]any) []string {
	head := []string{"name", "type", "server", "port"}
	keys := make([]string, 0, len(node))
	seen := make(map[string]struct{}, len(node))
	for _, key := range head {
		if _, ok := node[key]; ok {
			keys = append(keys, key)
			seen[key] = struct{}{}
		}
	}
	rest := make([]string, 0, len(node))
	for key := range node {
		if _, ok := seen[key]; ok {
			continue
		}
		rest = append(rest, key)
	}
	sort.Strings(rest)
	return append(keys, rest...)
}

// writeYAMLField renders one key at the given indentation. The first field of an
// entry carries the list dash; nested mappings are written one level deeper.
func writeYAMLField(b *strings.Builder, indent, key string, value any, first bool) {
	prefix := indent
	if first {
		prefix = indent + "- "
	} else {
		prefix = indent + "  "
	}
	switch typed := value.(type) {
	case map[string]any:
		fmt.Fprintf(b, "%s%s:\n", prefix, key)
		keys := make([]string, 0, len(typed))
		for nested := range typed {
			keys = append(keys, nested)
		}
		sort.Strings(keys)
		for _, nested := range keys {
			writeYAMLField(b, indent+"    ", nested, typed[nested], false)
		}
	default:
		fmt.Fprintf(b, "%s%s: %s\n", prefix, key, yamlScalar(value))
	}
}

// yamlScalar renders a scalar with JSON quoting, which is also a valid YAML
// double-quoted scalar, so names, paths and passwords survive unchanged.
func yamlScalar(value any) string {
	switch typed := value.(type) {
	case string:
		return strconv.Quote(typed)
	case bool:
		if typed {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(typed)
	case []string:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			parts = append(parts, strconv.Quote(item))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	default:
		return strconv.Quote(fmt.Sprint(value))
	}
}
