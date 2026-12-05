package mihomo

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

// SanitizeProxies strips proxy entries mihomo would reject from a downloaded
// Clash provider. One malformed node in a public subscription is enough to make
// mihomo refuse the whole file, and with it every tunnel, so the pool is
// filtered down to the entries that provably carry the four fields a proxy
// needs instead of trusting the list as published.
//
// The rest of the file (port, mixed-port, proxy-groups, rules, ...) is kept
// byte for byte: this only rewrites the proxies block, and returns the input
// untouched when there is no proxies block to inspect.
func SanitizeProxies(body []byte) ([]byte, int, error) {
	lines := strings.Split(string(body), "\n")
	start, end, ok := proxiesSection(lines)
	if !ok {
		return body, 0, nil
	}

	blocks := splitProxyBlocks(lines[start+1 : end])
	kept := make([][]string, 0, len(blocks))
	dropped := 0
	seen := make(map[string]struct{}, len(blocks))
	for _, block := range blocks {
		proxy, ok := parseProxyBlock(block)
		if !ok {
			dropped++
			continue
		}
		if _, duplicate := seen[proxy.name]; duplicate {
			dropped++
			continue
		}
		seen[proxy.name] = struct{}{}
		kept = append(kept, block)
	}
	out := make([]string, 0, len(lines))
	out = append(out, lines[:start+1]...)
	for _, block := range kept {
		out = append(out, block...)
	}
	if len(kept) == 0 && len(blocks) > 0 {
		return nil, dropped, errors.New("subscription contains no usable proxy")
	}
	out = append(out, lines[end:]...)
	cleaned := []byte(strings.Join(out, "\n"))
	if len(kept) == 0 {
		return body, dropped, nil
	}
	return cleaned, dropped, nil
}

// proxiesSection locates the top-level proxies block in a provider body. It
// reports false when the body has no such block, or when the block is written
// inline ("proxies: []"), in which case there is nothing to rewrite.
func proxiesSection(lines []string) (int, int, bool) {
	start := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "proxies:") {
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				continue
			}
			start = i
			break
		}
	}
	if start < 0 {
		return 0, 0, false
	}
	if rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[start]), "proxies:")); rest != "" {
		return 0, 0, false
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indented := strings.HasPrefix(lines[i], " ") || strings.HasPrefix(lines[i], "\t")
		if !indented && !strings.HasPrefix(trimmed, "-") {
			end = i
			break
		}
	}
	return start, end, true
}

// CleanProxies applies the whole publish pipeline to one downloaded body:
// drop entries mihomo cannot dial, drop duplicates, then keep at most maxNodes
// entries. It parses the proxies block once; the refresh path used to split and
// re-parse the same body in SanitizeProxies, LimitProxies and CountProxies.
//
// It returns the body to publish, how many usable entries it holds, how many
// were dropped and how many were cut by the cap. A body with no proxies block
// comes back unchanged with kept == 0, so the caller can keep the copy on disk.
func CleanProxies(body []byte, maxNodes int) ([]byte, int, int, int, error) {
	lines := strings.Split(string(body), "\n")
	start, end, ok := proxiesSection(lines)
	if !ok {
		return body, 0, 0, 0, nil
	}
	blocks := splitProxyBlocks(lines[start+1 : end])
	kept := make([][]string, 0, len(blocks))
	dropped := 0
	seen := make(map[string]struct{}, len(blocks))
	for _, block := range blocks {
		proxy, parsed := parseProxyBlock(block)
		if !parsed {
			dropped++
			continue
		}
		if _, duplicate := seen[proxy.name]; duplicate {
			dropped++
			continue
		}
		seen[proxy.name] = struct{}{}
		kept = append(kept, block)
	}
	if len(blocks) > 0 && len(kept) == 0 {
		return nil, 0, dropped, 0, errors.New("subscription contains no usable proxy")
	}
	truncated := 0
	if maxNodes > 0 && len(kept) > maxNodes {
		truncated = len(kept) - maxNodes
		kept = kept[:maxNodes]
	}
	if dropped == 0 && truncated == 0 {
		return body, len(kept), 0, 0, nil
	}
	return assembleProxies(lines, start, end, kept), len(kept), dropped, truncated, nil
}

// the rest of the file untouched, so a provider can be trimmed in place without
// re-downloading the subscription.
//
// Nodes are matched by name, which is the only identifier mihomo keeps for a
// provider entry. Refusing to empty the block is deliberate: an empty provider
// leaves every tunnel behind it with no candidate, so the caller must see the
// error and keep the file it already has.
func PruneProxies(body []byte, drop map[string]struct{}) ([]byte, int, error) {
	if len(drop) == 0 {
		return body, 0, nil
	}
	lines := strings.Split(string(body), "\n")
	start, end, ok := proxiesSection(lines)
	if !ok {
		return body, 0, nil
	}
	blocks := splitProxyBlocks(lines[start+1 : end])
	kept := make([][]string, 0, len(blocks))
	removed := 0
	for _, block := range blocks {
		if proxy, parsed := parseProxyBlock(block); parsed {
			if _, hit := drop[proxy.name]; hit {
				removed++
				continue
			}
		}
		kept = append(kept, block)
	}
	if removed == 0 {
		return body, 0, nil
	}
	if len(kept) == 0 {
		return nil, removed, errors.New("pruning would remove every proxy")
	}
	return assembleProxies(lines, start, end, kept), removed, nil
}

// CountProxies reports how many entries a provider body carries, counting only
// blocks that parse, so a comment or a blank line cannot inflate the number.
func CountProxies(body []byte) int {
	lines := strings.Split(string(body), "\n")
	start, end, ok := proxiesSection(lines)
	if !ok {
		return 0
	}
	count := 0
	for _, block := range splitProxyBlocks(lines[start+1 : end]) {
		if _, parsed := parseProxyBlock(block); parsed {
			count++
		}
	}
	return count
}

// LimitProxies keeps at most maxNodes entries from a provider body and drops the
// rest. The entries kept are the first ones in file order, so a subscription
// that publishes thousands of nodes cannot force mihomo to carry them all
// through every health round.
func LimitProxies(body []byte, maxNodes int) ([]byte, int, error) {
	if maxNodes <= 0 {
		return body, 0, nil
	}
	lines := strings.Split(string(body), "\n")
	start, end, ok := proxiesSection(lines)
	if !ok {
		return body, 0, nil
	}
	blocks := splitProxyBlocks(lines[start+1 : end])
	if len(blocks) <= maxNodes {
		return body, 0, nil
	}
	kept := make([][]string, 0, maxNodes)
	for i, block := range blocks {
		if i >= maxNodes {
			break
		}
		kept = append(kept, block)
	}
	return assembleProxies(lines, start, end, kept), len(blocks) - len(kept), nil
}

// assembleProxies rebuilds a provider body with kept as its proxies block; every
// other line stays where it was.
func assembleProxies(lines []string, start, end int, kept [][]string) []byte {
	out := make([]string, 0, len(lines))
	out = append(out, lines[:start+1]...)
	for _, block := range kept {
		out = append(out, block...)
	}
	out = append(out, lines[end:]...)
	return []byte(strings.Join(out, "\n"))
}

// splitProxyBlocks groups the proxies section into one slice of lines per entry.
// A list item starts a new entry; every following line belongs to it until the
// next item, so nested mappings inside a proxy stay attached to their owner.
func splitProxyBlocks(lines []string) [][]string {
	blocks := make([][]string, 0, len(lines)/8+1)
	var current []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			if len(current) > 0 {
				blocks = append(blocks, current)
			}
			current = []string{line}
			continue
		}
		if len(current) == 0 {
			// Leading comments or blank lines before the first entry.
			continue
		}
		current = append(current, line)
	}
	if len(current) > 0 {
		blocks = append(blocks, current)
	}
	return blocks
}

type proxyFields struct {
	name string
}

// parseProxyBlock reads the flat fields of one block and reports whether the
// entry has everything mihomo needs to dial it.
func parseProxyBlock(block []string) (proxyFields, bool) {
	fields := make(map[string]string, 8)
	for _, line := range block {
		trimmed := strings.TrimSpace(line)
		trimmed = strings.TrimPrefix(trimmed, "- ")
		if strings.HasPrefix(trimmed, "{") {
			// A flow-style single-line map: every field lives on this line.
			for _, part := range strings.Split(strings.Trim(trimmed, "{} "), ",") {
				key, value, ok := strings.Cut(part, ":")
				if !ok {
					continue
				}
				fields[normalizeProxyKey(key)] = decodeProxyValue(value)
			}
			continue
		}
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = normalizeProxyKey(key)
		if key == "" || strings.HasPrefix(key, "#") {
			continue
		}
		if _, exists := fields[key]; exists {
			continue
		}
		fields[key] = decodeProxyValue(value)
	}
	name := fields["name"]
	if name == "" || fields["type"] == "" || fields["server"] == "" {
		return proxyFields{}, false
	}
	port, err := strconv.Atoi(fields["port"])
	if err != nil || port < 1 || port > 65535 {
		return proxyFields{}, false
	}
	if !usableProxyServer(fields["server"]) {
		return proxyFields{}, false
	}
	return proxyFields{name: name}, true
}

// decodeProxyValue resolves one YAML scalar. Public subscriptions habitually
// write node names as double-quoted escapes (a flag emoji becomes
// "\U0001F1FA\U0001F1F8"), while the controller reports the decoded string, so
// names only line up once the escapes are resolved. This matters for pruning:
// without it every lookup misses and nothing is ever removed.
func decodeProxyValue(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		if unquoted, err := strconv.Unquote(value); err == nil {
			return unquoted
		}
		return unescapeYAML(value[1 : len(value)-1])
	}
	if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
		return strings.ReplaceAll(value[1:len(value)-1], "''", "'")
	}
	return strings.Trim(value, `"'`)
}

// unescapeYAML is the fallback for quoted scalars Go's unquoting rejects. It only
// handles the escapes that show up in node names, and leaves anything unknown
// alone instead of dropping it.
func unescapeYAML(value string) string {
	if !strings.Contains(value, "\\") {
		return value
	}
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' || i+1 >= len(value) {
			b.WriteByte(value[i])
			continue
		}
		switch value[i+1] {
		case '\\', '"', '\'', '/':
			b.WriteByte(value[i+1])
			i++
		case 'n':
			b.WriteByte('\n')
			i++
		case 't':
			b.WriteByte('\t')
			i++
		case 'u', 'U':
			width := 4
			if value[i+1] == 'U' {
				width = 8
			}
			if i+1+width < len(value) {
				if code, err := strconv.ParseInt(value[i+2:i+2+width], 16, 32); err == nil {
					b.WriteRune(rune(code))
					i += 1 + width
					continue
				}
			}
			b.WriteByte(value[i])
		default:
			b.WriteByte(value[i])
		}
	}
	return b.String()
}

// normalizeProxyKey keeps field names comparable: mihomo writes both
// "server-name" and "servername", and a block may quote its keys.
func normalizeProxyKey(key string) string {
	key = strings.TrimSpace(strings.Trim(key, `"'`))
	return strings.ToLower(key)
}

// usableProxyServer rejects the loopback and unspecified addresses that decoy
// subscriptions are built from: every such node fails at dial time, so keeping
// it only burns a health check.
func usableProxyServer(server string) bool {
	server = strings.Trim(server, "[]")
	if server == "" {
		return false
	}
	ip := net.ParseIP(server)
	if ip == nil {
		// A hostname is acceptable; mihomo resolves it later.
		return !strings.EqualFold(server, "localhost")
	}
	return !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast()
}
