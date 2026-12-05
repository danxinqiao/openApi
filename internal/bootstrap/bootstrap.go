// Package bootstrap checks the runtime dependencies the tunnel stack needs and
// repairs what it can before the gateway starts.
//
// The gateway ships as a single static binary, so the only moving parts are the
// mihomo executable it supervises, the CA bundle TLS needs, and the network path
// to GitHub. On a domestic host that last one is the problem: both the mihomo
// release and GitHub-hosted subscriptions are unreachable, so the bootstrap
// detects the egress country and routes those downloads through a mirror.
package bootstrap

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"opencode2api/internal/quietproc"
)

const (
	// traceURL reports the egress country as "loc=XX".
	traceURL = "https://www.cloudflare.com/cdn-cgi/trace"
	// countryURLs are the fallbacks when the trace endpoint is blocked.
	countryURL = "https://ipinfo.io/country"
	// certMirror is where a CA bundle is fetched when no package manager can
	// install one.
	certBundleURL  = "https://curl.se/ca/cacert.pem"
	maxBinaryBytes = 128 << 20
	maxCertBytes   = 4 << 20
)

// Options describes one bootstrap run.
type Options struct {
	// DataDir is the mihomo home; a downloaded binary lands there.
	DataDir string
	// BinaryHint is the configured mihomo path (config or environment).
	BinaryHint string
	// Version is the mihomo release to install, without the leading v.
	Version string
	// Prefixes are candidate mirrors for GitHub downloads.
	Prefixes []string
	// AutoInstall downloads mihomo when nothing was found.
	AutoInstall bool
	// DetectRegion probes the egress country. When false, Region decides.
	DetectRegion bool
	// Region forces the region decision ("CN" or "GLOBAL").
	Region string
	// Logger receives the audit trail; nil silences it.
	Logger *slog.Logger
	// Client overrides the HTTP client, mainly for tests.
	Client *http.Client
	// ProbeBinary overrides the "mihomo -v" check, so tests can accept fixture
	// binaries that are not real executables.
	ProbeBinary func(path string) string
	// TraceURL and CountryURL override the region probes (tests).
	TraceURL   string
	CountryURL string
	// ProbeURL overrides the file the mirror selection downloads (tests).
	ProbeURL string
}

// Report is the dependency audit the doctor prints and the startup logs.
type Report struct {
	OS            string   `json:"os"`
	Arch          string   `json:"arch"`
	Asset         string   `json:"asset"`
	Region        string   `json:"region"`
	Domestic      bool     `json:"domestic"`
	Proxy         string   `json:"proxy,omitempty"`
	CACerts       string   `json:"ca_certs"`
	Mihomo        string   `json:"mihomo,omitempty"`
	MihomoVersion string   `json:"mihomo_version,omitempty"`
	MihomoSource  string   `json:"mihomo_source,omitempty"`
	Actions       []string `json:"actions,omitempty"`
	Missing       []string `json:"missing,omitempty"`
}

// Ready reports whether every dependency the tunnel stack needs is in place.
func (r Report) Ready() bool { return len(r.Missing) == 0 }

// Run audits the host and repairs what it can. It never fails hard: a
// dependency it could not satisfy is listed in Report.Missing so the caller can
// keep serving without tunnels instead of refusing to start.
func Run(ctx context.Context, opts Options) Report {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	report := Report{OS: runtime.GOOS, Arch: runtime.GOARCH}
	// 32-bit ARM always takes the armv6 asset: it is the oldest ABI, so it runs
	// on armv6, armv7 and armv8 hosts alike.
	// The asset is chosen from the CPU, not just the architecture: mihomo's
	// amd64 release needs AVX2, and a host without it must get -compatible or
	// every start would install a binary that cannot execute.
	asset, err := CPUAsset(runtime.GOARCH)
	if err != nil {
		logger.Warn("bootstrap: unsupported architecture", "component", "bootstrap", "event", "bootstrap_arch_unsupported", "error", err)
		report.Missing = append(report.Missing, "mihomo-binary")
	} else {
		report.Asset = asset
	}

	report.CACerts = ensureCACerts(ctx, opts, logger)
	if report.CACerts == "missing" {
		report.Missing = append(report.Missing, "ca-certificates")
	}

	report.Region, report.Domestic = region(ctx, opts, logger)
	if report.Domestic {
		report.Proxy = choosePrefix(ctx, opts, logger)
		if report.Proxy == "" {
			logger.Warn("bootstrap: no mirror answered, GitHub downloads may fail", "component", "bootstrap", "event", "bootstrap_proxy_unavailable")
		}
	}

	if path := findBinary(opts.BinaryHint, opts.DataDir); path != "" {
		if version := opts.probe(path); version != "" {
			report.Mihomo = path
			report.MihomoSource = "existing"
			report.MihomoVersion = version
			// Reuse is the default: a restart must not download mihomo again.
			recordBinary(opts.DataDir, path, report.Asset, version, logger)
		} else {
			// A binary that cannot run is worse than none: mihomo would die on
			// every restart and the pool would never come up. Reinstall below.
			logger.Warn("bootstrap: installed mihomo does not run on this CPU",
				"component", "bootstrap", "event", "bootstrap_binary_unusable", "path", path)
			report.Mihomo = path
			report.MihomoSource = "unusable"
		}
	}
	logger.Info("bootstrap: install decision", "component", "bootstrap", "event", "bootstrap_decision",
		"auto_install", opts.AutoInstall, "data_dir", opts.DataDir, "existing", report.MihomoSource, "asset", report.Asset)
	if report.MihomoSource != "existing" && opts.AutoInstall {
		// The copy shipped with the app is tried before any download: it is the
		// only source that works offline, and a domestic line cannot reach the
		// GitHub release at all.
		bundlePath, bundleErr := installBundled(opts.DataDir, logger)
		if bundleErr != nil {
			// Expected on builds without a shipped copy; never an error worth a
			// warning, but the reason matters when a download then fails too.
			logger.Info("bootstrap: no bundled mihomo in this build",
				"component", "bootstrap", "event", "bootstrap_bundle_absent", "error", bundleErr)
		}
		if path, err := bundlePath, bundleErr; err == nil {
			if version := opts.probe(path); version != "" {
				report.Mihomo = path
				report.MihomoSource = "bundled"
				report.MihomoVersion = version
				recordBinary(opts.DataDir, path, report.Asset, version, logger)
				report.Actions = append(report.Actions, "installed bundled mihomo "+version)
			} else {
				logger.Warn("bootstrap: bundled mihomo does not run on this CPU",
					"component", "bootstrap", "event", "bootstrap_bundled_unusable", "path", path)
			}
		}
	}
	if report.MihomoSource != "existing" && report.MihomoSource != "bundled" {
		if opts.AutoInstall && report.Asset != "" {
			path, version, usedAsset, err := installWithFallback(ctx, opts, report.Asset, report.Proxy, logger)
			if err != nil {
				logger.Error("bootstrap: mihomo install failed", "component", "bootstrap", "event", "bootstrap_install_failed", "error", err)
				report.Missing = append(report.Missing, "mihomo-binary")
			} else {
				report.Mihomo = path
				report.MihomoSource = "downloaded"
				report.MihomoVersion = version
				report.Asset = usedAsset
				recordBinary(opts.DataDir, path, usedAsset, version, logger)
				report.Actions = append(report.Actions, "installed mihomo "+version+" for "+runtime.GOOS+"/"+usedAsset)
			}
		} else if report.MihomoSource != "unusable" {
			report.Missing = append(report.Missing, "mihomo-binary")
		}
	}

	logger.Info("bootstrap: dependency check complete",
		"component", "bootstrap", "event", "bootstrap_checked",
		"os", report.OS, "arch", report.Arch, "asset", report.Asset,
		"region", report.Region, "domestic", report.Domestic, "proxy", report.Proxy,
		"ca_certs", report.CACerts, "mihomo", report.Mihomo, "mihomo_source", report.MihomoSource,
		"missing", strings.Join(report.Missing, ","))
	return report
}

// systemRootsUsable reports whether this host already verifies HTTPS with its
// own root store, which is the only thing the bootstrap is allowed to conclude:
// a domestic host cannot reach the fallback bundle URL, so probing it every
// start used to cost a timeout and a scary warning while TLS worked fine.
//
// Windows and macOS hand verification to the platform, so a pool that reports no
// subjects there is still authoritative; the subject count only means something
// for the file-based stores used on the other platforms.
func systemRootsUsable() bool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		return false
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return true
	}
	return len(pool.Subjects()) > 0
}

// ensureCACerts verifies the system trust store and repairs it when it is empty:
// the package manager first (the result outlives this process), then a bundle
// file that SSL_CERT_FILE points at.
func ensureCACerts(ctx context.Context, opts Options, logger *slog.Logger) string {
	if systemRootsUsable() {
		return "system"
	}
	client := httpClient(opts)
	logger.Warn("bootstrap: system CA bundle missing, attempting repair", "component", "bootstrap", "event", "bootstrap_ca_missing")
	for _, installer := range certInstallers() {
		runCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		cmd := exec.CommandContext(runCtx, installer[0], installer[1:]...)
		cmd.SysProcAttr = quietproc.Attr()
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		output, err := cmd.CombinedOutput()
		cancel()
		if err == nil {
			logger.Info("bootstrap: CA bundle installed", "component", "bootstrap", "event", "bootstrap_ca_installed", "command", strings.Join(installer, " "))
			return "installed:" + installer[0]
		}
		logger.Debug("bootstrap: CA installer failed", "command", strings.Join(installer, " "), "error", err, "output", strings.TrimSpace(string(output)))
	}
	body, err := fetch(ctx, client, certBundleURL, maxCertBytes)
	if err != nil {
		logger.Warn("bootstrap: CA bundle download failed", "component", "bootstrap", "event", "bootstrap_ca_download_failed", "error", err)
		return "missing"
	}
	path := filepath.Join(opts.DataDir, "cacert.pem")
	if err := os.MkdirAll(opts.DataDir, 0o700); err != nil {
		return "missing"
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return "missing"
	}
	// Go's TLS stack reads SSL_CERT_FILE on every handshake, so pointing it at
	// the downloaded bundle fixes the process that just installed it.
	if err := os.Setenv("SSL_CERT_FILE", path); err != nil {
		return "missing"
	}
	logger.Info("bootstrap: CA bundle downloaded", "component", "bootstrap", "event", "bootstrap_ca_downloaded", "path", path)
	return path
}

// certInstallers lists the package commands to try, in order.
func certInstallers() [][]string {
	installers := [][]string{}
	if _, err := exec.LookPath("apt-get"); err == nil {
		installers = append(installers, []string{"apt-get", "install", "-y", "--no-install-recommends", "ca-certificates"})
	}
	if _, err := exec.LookPath("apk"); err == nil {
		installers = append(installers, []string{"apk", "add", "--no-cache", "ca-certificates"})
	}
	for _, manager := range []string{"dnf", "yum"} {
		if _, err := exec.LookPath(manager); err == nil {
			installers = append(installers, []string{manager, "install", "-y", "ca-certificates"})
		}
	}
	return installers
}

// region decides whether the host is domestic, from an override or a probe.
func region(ctx context.Context, opts Options, logger *slog.Logger) (string, bool) {
	if forced := strings.ToUpper(strings.TrimSpace(opts.Region)); forced != "" {
		switch forced {
		case "CN", "CHINA", "DOMESTIC":
			return "CN", true
		case "GLOBAL", "OFF", "NONE":
			return "GLOBAL", false
		}
	}
	if !opts.DetectRegion {
		return "", false
	}
	client := httpClient(opts)
	trace := opts.TraceURL
	if trace == "" {
		trace = traceURL
	}
	country := opts.CountryURL
	if country == "" {
		country = countryURL
	}
	if body, err := fetch(ctx, client, trace, 64<<10); err == nil {
		for _, line := range strings.Split(string(body), "\n") {
			if code, ok := strings.CutPrefix(line, "loc="); ok {
				code = strings.ToUpper(strings.TrimSpace(code))
				logger.Info("bootstrap: egress region detected", "component", "bootstrap", "event", "bootstrap_region", "region", code)
				return code, code == "CN"
			}
		}
	}
	if body, err := fetch(ctx, client, country, 8<<10); err == nil {
		code := strings.ToUpper(strings.TrimSpace(string(body)))
		if len(code) >= 2 {
			code = code[:2]
			logger.Info("bootstrap: egress region detected", "component", "bootstrap", "event", "bootstrap_region", "region", code)
			return code, code == "CN"
		}
	}
	logger.Warn("bootstrap: egress region unknown, assuming direct GitHub access", "component", "bootstrap", "event", "bootstrap_region_unknown")
	return "", false
}

// choosePrefix returns the first mirror that actually serves a GitHub raw file,
// so a dead mirror does not turn into a failed install.
func choosePrefix(ctx context.Context, opts Options, logger *slog.Logger) string {
	client := httpClient(opts)
	probe := "https://raw.githubusercontent.com/MetaCubeX/mihomo/Meta/README.md"
	if opts.ProbeURL != "" {
		probe = opts.ProbeURL
	}
	for _, prefix := range opts.Prefixes {
		normalized := NormalizePrefix(prefix)
		if normalized == "" {
			continue
		}
		probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		body, err := fetch(probeCtx, client, JoinPrefix(normalized, probe), 32<<10)
		cancel()
		if err == nil && len(body) > 0 {
			logger.Info("bootstrap: mirror selected", "component", "bootstrap", "event", "bootstrap_proxy_selected", "proxy", normalized)
			return normalized
		}
		logger.Debug("bootstrap: mirror probe failed", "proxy", normalized, "error", err)
	}
	return ""
}

// binaryStatePath is where the chosen binary is remembered, so a restart finds
// it again instead of downloading mihomo a second time.
func binaryStatePath(dataDir string) string {
	if dataDir == "" {
		return ""
	}
	return filepath.Join(dataDir, "mihomo.install.json")
}

type binaryState struct {
	Path    string `json:"path"`
	Asset   string `json:"asset"`
	Version string `json:"version"`
}

// RecordedBinary returns the mihomo executable a previous bootstrap run
// installed for this data directory, when it still exists. The supervisor uses
// it so a config that lost mihomo.binary — an older console save dropped it —
// still finds the kernel instead of failing every tunnel start.
func RecordedBinary(dataDir string) string {
	state := readBinaryState(dataDir)
	if state.Path == "" {
		return ""
	}
	if info, err := os.Stat(state.Path); err == nil && !info.IsDir() {
		return state.Path
	}
	return ""
}

func readBinaryState(dataDir string) binaryState {
	var state binaryState
	path := binaryStatePath(dataDir)
	if path == "" {
		return state
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return state
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return binaryState{}
	}
	return state
}

// recordBinary persists the working binary so later starts reuse it. It stays
// silent on failure: a read-only data directory must not break startup.
func recordBinary(dataDir, path, asset, version string, logger *slog.Logger) {
	target := binaryStatePath(dataDir)
	if target == "" || path == "" {
		return
	}
	if current := readBinaryState(dataDir); current.Path == path && current.Asset == asset && current.Version == version {
		return
	}
	payload, err := json.MarshalIndent(binaryState{Path: path, Asset: asset, Version: version}, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		logger.Debug("bootstrap: binary state not saved", "component", "bootstrap", "event", "bootstrap_state_failed", "error", err)
		return
	}
	if err := os.WriteFile(target, payload, 0o600); err != nil {
		logger.Debug("bootstrap: binary state not saved", "component", "bootstrap", "event", "bootstrap_state_failed", "error", err)
		return
	}
	logger.Info("bootstrap: mihomo recorded for reuse", "component", "bootstrap", "event", "bootstrap_binary_reused",
		"path", path, "asset", asset, "version", version)
}

// findBinary returns the first usable mihomo executable: an explicit hint, the
// environment override, the recorded install, PATH, the system locations, and
// finally the copy bootstrap keeps in the data directory.
func findBinary(hint, dataDir string) string {
	candidates := make([]string, 0, 8)
	if hint != "" {
		candidates = append(candidates, hint)
	}
	if env := os.Getenv("MIHOMO_BIN"); env != "" {
		candidates = append(candidates, env)
	}
	if state := readBinaryState(dataDir); state.Path != "" {
		candidates = append(candidates, state.Path)
	}
	if found, err := exec.LookPath("mihomo"); err == nil {
		candidates = append(candidates, found)
	}
	candidates = append(candidates, "/usr/local/bin/mihomo", "/usr/bin/mihomo")
	if exe, err := os.Executable(); err == nil {
		// A portable package puts mihomo next to mcode.exe; honouring that means
		// such a package never has to install or download anything.
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, MihomoBinaryName()),
			filepath.Join(dir, "mihomo"),
			filepath.Join(dir, "mihomo.exe"),
		)
	}
	if dataDir != "" {
		// The binary bootstrap itself installs lives here; without this a host
		// that has no system-wide mihomo re-downloaded it on every start.
		candidates = append(candidates, filepath.Join(dataDir, MihomoBinaryName()))
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

// installWithFallback downloads asset and, when the binary will not execute on
// this host, retries once with the compatible release. The returned version is
// the one the winning binary reports.
func installWithFallback(ctx context.Context, opts Options, asset, proxy string, logger *slog.Logger) (string, string, string, error) {
	path, err := installMihomo(ctx, opts, asset, proxy, logger)
	if err == nil {
		if version := opts.probe(path); version != "" {
			return path, version, asset, nil
		}
		logger.Warn("bootstrap: downloaded mihomo does not run, retrying compatible build",
			"component", "bootstrap", "event", "bootstrap_compatible_retry", "asset", asset)
	} else if retry := compatibleAsset(asset); retry == "" {
		return "", "", "", err
	}
	retry := compatibleAsset(asset)
	if retry == "" {
		return "", "", "", errors.New("mihomo downloaded but does not run on this CPU")
	}
	path, err = installMihomo(ctx, opts, retry, proxy, logger)
	if err != nil {
		return "", "", "", err
	}
	version := opts.probe(path)
	if version == "" {
		return "", "", "", errors.New("compatible mihomo build does not run either")
	}
	return path, version, retry, nil
}

// probe runs the configured binary check: the real "-v" probe unless a test
// injected its own.
func (o Options) probe(path string) string {
	if o.ProbeBinary != nil {
		return o.ProbeBinary(path)
	}
	return probeBinary(path)
}

// installMihomo downloads the release for this architecture. A domestic host
// tries the mirrors first and the direct URL last; a foreign host the reverse.
func installMihomo(ctx context.Context, opts Options, asset, proxy string, logger *slog.Logger) (string, error) {
	if opts.DataDir == "" {
		return "", errors.New("mihomo data directory is unknown")
	}
	source := MihomoURL(opts.Version, asset)
	targets := make([]string, 0, len(opts.Prefixes)+1)
	if proxy != "" {
		targets = append(targets, JoinPrefix(proxy, source))
	}
	targets = append(targets, source)
	if proxy == "" {
		for _, prefix := range opts.Prefixes {
			if normalized := NormalizePrefix(prefix); normalized != "" {
				targets = append(targets, JoinPrefix(normalized, source))
			}
		}
	}
	client := httpClient(opts)
	var lastErr error
	for _, target := range targets {
		downloadCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		body, err := fetch(downloadCtx, client, target, maxBinaryBytes)
		cancel()
		if err != nil {
			lastErr = err
			logger.Warn("bootstrap: mihomo download failed", "component", "bootstrap", "event", "bootstrap_download_failed", "url", target, "error", err)
			continue
		}
		path, err := writeBinary(opts.DataDir, body)
		if err != nil {
			lastErr = err
			continue
		}
		logger.Info("bootstrap: mihomo installed", "component", "bootstrap", "event", "bootstrap_installed", "path", path, "source", target)
		return path, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no download source available")
	}
	return "", lastErr
}

// writeBinary unpacks the release asset into DataDir/mihomo (mihomo.exe on
// Windows) and makes it executable. A partial download never replaces a working
// binary: the data is written to a temp file first and renamed into place.
func writeBinary(dataDir string, body []byte) (string, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", fmt.Errorf("create %s: %w", dataDir, err)
	}
	path := filepath.Join(dataDir, MihomoBinaryName())
	tmp, err := os.CreateTemp(dataDir, ".mihomo-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	written, err := unpackRelease(tmp, body)
	closeErr := tmp.Close()
	if err != nil {
		return "", err
	}
	if closeErr != nil {
		return "", closeErr
	}
	if written < 1<<20 {
		return "", fmt.Errorf("mihomo release is implausibly small: %d bytes", written)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return "", err
	}
	return path, nil
}

// unpackRelease writes the executable contained in a release asset to dst. The
// Windows release is a zip holding mihomo.exe; every other platform ships the
// gzipped binary.
func unpackRelease(dst io.Writer, body []byte) (int64, error) {
	if len(body) > 4 && string(body[:4]) == "PK\x03\x04" {
		archive, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			return 0, fmt.Errorf("open mihomo archive: %w", err)
		}
		for _, entry := range archive.File {
			if entry.FileInfo().IsDir() {
				continue
			}
			if !strings.HasSuffix(strings.ToLower(entry.Name), ".exe") &&
				!strings.EqualFold(filepath.Base(entry.Name), "mihomo") {
				continue
			}
			reader, err := entry.Open()
			if err != nil {
				return 0, fmt.Errorf("open %s in archive: %w", entry.Name, err)
			}
			written, err := io.Copy(dst, io.LimitReader(reader, maxBinaryBytes))
			reader.Close()
			if err != nil {
				return 0, fmt.Errorf("extract %s: %w", entry.Name, err)
			}
			return written, nil
		}
		return 0, errors.New("mihomo archive holds no executable")
	}
	reader, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("decompress mihomo release: %w", err)
	}
	defer reader.Close()
	written, err := io.Copy(dst, io.LimitReader(reader, maxBinaryBytes))
	if err != nil {
		return 0, fmt.Errorf("write mihomo: %w", err)
	}
	return written, nil
}

// probeBinary runs "mihomo -v" to prove the binary starts on this host.
func probeBinary(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-v")
	cmd.SysProcAttr = quietproc.Attr()
	output, err := cmd.CombinedOutput()
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(strings.SplitN(string(output), "\n", 2)[0])
	return line
}

// fetch performs one bounded GET.
func fetch(ctx context.Context, client *http.Client, target string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "mcode-bootstrap")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("response larger than %d bytes", limit)
	}
	return body, nil
}

// httpClient is the bootstrap transport: no proxy env games, bounded timeouts.
func httpClient(opts Options) *http.Client {
	if opts.Client != nil {
		return opts.Client
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			MaxIdleConns:          8,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
		},
	}
}
