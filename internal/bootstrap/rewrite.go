package bootstrap

import (
	"fmt"
	"net/url"
	"runtime"
	"strings"
)

// proxiedHosts are the hosts that are unreachable from a domestic network.
// Only these are rewritten, so a subscription served from an ordinary CDN keeps
// its original address.
var proxiedHosts = map[string]struct{}{
	"github.com":                            {},
	"raw.githubusercontent.com":             {},
	"gist.githubusercontent.com":            {},
	"objects.githubusercontent.com":         {},
	"codeload.github.com":                   {},
	"github-releases.githubusercontent.com": {},
}

// NormalizePrefix returns the prefix with exactly one trailing slash, so a
// configured "https://ghfast.top" and "https://ghfast.top/" behave alike.
func NormalizePrefix(prefix string) string {
	trimmed := strings.TrimSpace(prefix)
	if trimmed == "" {
		return ""
	}
	return strings.TrimRight(trimmed, "/") + "/"
}

// JoinPrefix builds the mirror form of a URL: prefix + full original URL, which
// is what ghfast.top and the other release mirrors expect.
func JoinPrefix(prefix, raw string) string {
	normalized := NormalizePrefix(prefix)
	if normalized == "" {
		return raw
	}
	return normalized + strings.TrimSpace(raw)
}

// RewriteForProxy returns the mirror form of raw when prefix is set and raw
// points at a host that is blocked domestically. ok reports whether the URL was
// rewritten, so the caller knows it may still fall back to raw.
func RewriteForProxy(raw, prefix string) (rewritten string, ok bool) {
	candidate := strings.TrimSpace(raw)
	if candidate == "" || NormalizePrefix(prefix) == "" {
		return raw, false
	}
	parsed, err := url.Parse(candidate)
	if err != nil || parsed.Hostname() == "" {
		return raw, false
	}
	if _, known := proxiedHosts[strings.ToLower(parsed.Hostname())]; !known {
		return raw, false
	}
	return JoinPrefix(prefix, candidate), true
}

// Supporters lists the proxied hosts; the doctor report prints it.
func Supporters() []string {
	hosts := make([]string, 0, len(proxiedHosts))
	for host := range proxiedHosts {
		hosts = append(hosts, host)
	}
	return hosts
}

// AssetArch maps a Go architecture to the mihomo release asset for it. goarm is
// only consulted for 32-bit ARM, where the release ships armv6 and armv7.
func AssetArch(goarch, goarm string) (string, error) {
	switch goarch {
	case "amd64":
		return "amd64", nil
	case "arm64":
		return "arm64", nil
	case "arm":
		if goarm == "6" {
			return "armv6", nil
		}
		return "armv7", nil
	case "386":
		return "386", nil
	case "mipsle":
		return "mipsle-softfloat", nil
	case "mips":
		return "mips-softfloat", nil
	case "riscv64":
		return "riscv64", nil
	case "loong64":
		return "loong64", nil
	default:
		return "", fmt.Errorf("mihomo has no release asset for GOARCH=%s", goarch)
	}
}

// MihomoBinaryName is the file name the release unpacks to. Windows releases
// carry the .exe suffix, and the loader will not start a bare "mihomo".
func MihomoBinaryName() string {
	if runtime.GOOS == "windows" {
		return "mihomo.exe"
	}
	return "mihomo"
}

// compatibleAsset is the release to retry with when the primary build will not
// start. mihomo's plain amd64 release is compiled for GOAMD64 v3 (AVX2) and
// dies with SIGILL on older CPUs; "-compatible" keeps the v1 baseline and runs
// there, which is what a NAS with a low-power Celeron/Atom needs.
func compatibleAsset(asset string) string {
	if asset != "amd64" {
		return ""
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		return ""
	}
	return asset + "-compatible"
}

// CPUAsset picks the release asset for this host, not just its architecture:
// amd64 hosts without AVX2 need the compatible build, otherwise the very first
// start installs a binary that cannot execute.
func CPUAsset(goarch string) (string, error) {
	return assetForCPU(goarch, supportsAVX2())
}

func assetForCPU(goarch string, avx2 bool) (string, error) {
	asset, err := AssetArch(goarch, "6")
	if err != nil {
		return "", err
	}
	if asset == "amd64" && !avx2 {
		return "amd64-compatible", nil
	}
	return asset, nil
}

// MihomoURL is the upstream release URL for a version and asset. Windows ships
// a zip of one exe, every other platform a gzipped binary.
func MihomoURL(version, asset string) string {
	extension := "gz"
	if runtime.GOOS == "windows" {
		extension = "zip"
	}
	return fmt.Sprintf("https://github.com/MetaCubeX/mihomo/releases/download/v%s/mihomo-%s-%s-v%s.%s", version, runtime.GOOS, asset, version, extension)
}
