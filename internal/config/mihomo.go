package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

// Defaults for the mihomo tunnel integration.
const (
	DefaultMihomoTimeoutSeconds     = 5
	DefaultMihomoMinIntervalSeconds = 20
	DefaultMihomoMaxRotations       = 3
	// DefaultMihomoTunnels is how many WARP tunnels run when the switch is on
	// but no count was chosen. Ten is the tested size: enough distinct exits to
	// spread the free lane's quota, still inside the registration limits.
	DefaultMihomoTunnels = 10
	// MaxMihomoTunnels caps the derived providers, listeners and accounts.
	MaxMihomoTunnels = 32
	// DefaultMihomoStandbyMultiplier keeps half as many warm standbys as
	// request slots, rounded up: five request slots run eight tunnels.
	DefaultMihomoStandbyMultiplier = 1.5
	// MaxMihomoStandbyMultiplier bounds the ratio. One keeps only the request
	// pool (lowest memory), 1.5 keeps half the pool as standbys, three keeps
	// two standbys per request slot.
	MaxMihomoStandbyMultiplier = 4.0
	// DefaultMihomoController is the loopback address mihomo listens on; the
	// gateway derives it, the operator never types it.
	DefaultMihomoController = "127.0.0.1:19100"
	// DefaultMihomoListenerBasePort is the first SOCKS listener port. It can be
	// moved as a hidden override when the range is already in use.
	DefaultMihomoListenerBasePort = 18001
	// DefaultMihomoDataDir is created next to the config file.
	DefaultMihomoDataDir = "mihomo"
	// DefaultSubscriptionProvider is the mihomo provider the subscription
	// download feeds.
	DefaultSubscriptionProvider = "front"
	// DefaultSubscriptionPath is the provider file the download lands in,
	// relative to the mihomo data directory.
	DefaultSubscriptionPath = "front.yaml"
	// DefaultChainProvider is the provider the chain (first-hop) subscription
	// feeds, and DefaultChainGroup is the url-test group the front nodes dial
	// through. The group name differs from the provider name so a group and a
	// provider never collide in mihomo's namespace.
	DefaultChainProvider = "chain"
	DefaultChainGroup    = "chain-in"
	// DefaultChainPath is the file the chain download lands in.
	DefaultChainPath = "chain.yaml"
)

// Subscription defaults, all overridable per deployment.
const (
	DefaultSubscriptionRefreshHours      = 3
	DefaultSubscriptionHealthMinutes     = 10
	DefaultSubscriptionHealthURL         = "https://cp.cloudflare.com/generate_204"
	DefaultSubscriptionHealthTimeoutSecs = 5
)

// DNSFallbackSetting is the mihomo.dns_fallback value. The boolean form keeps
// the automatic behaviour (render mihomo's resolver only when the host resolver
// cannot answer AAAA); the string "always" renders it unconditionally, for
// hosts that do answer AAAA but have no working IPv6 egress - a masque exit is
// IPv6-only, so that AAAA is unreachable and every domain target fails with
// "network is unreachable".
type DNSFallbackSetting struct {
	Enabled bool
	Always  bool
}

// UnmarshalJSON accepts the boolean form, "auto" and "always" (alias "force").
//
// It also accepts the object form {Enabled, Always} that older builds wrote
// whenever they re-serialised a config, so upgrading does not require hand
// editing a config that was valid before.
func (d *DNSFallbackSetting) UnmarshalJSON(data []byte) error {
	var flag bool
	if err := json.Unmarshal(data, &flag); err == nil {
		d.Enabled, d.Always = flag, false
		return nil
	}
	var mode string
	if err := json.Unmarshal(data, &mode); err == nil {
		switch strings.ToLower(strings.TrimSpace(mode)) {
		case "always", "force":
			d.Enabled, d.Always = true, true
		case "auto", "true":
			d.Enabled, d.Always = true, false
		case "off", "never", "false":
			d.Enabled, d.Always = false, false
		default:
			return fmt.Errorf("mihomo.dns_fallback: unknown mode %q (use true, false or \"always\")", mode)
		}
		return nil
	}
	var legacy map[string]json.RawMessage
	if err := json.Unmarshal(data, &legacy); err == nil && len(legacy) > 0 {
		var found bool
		for key, raw := range legacy {
			var value bool
			if err := json.Unmarshal(raw, &value); err != nil {
				return fmt.Errorf("mihomo.dns_fallback: expected true, false or \"always\"")
			}
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "enabled":
				d.Enabled, found = value, true
			case "always":
				d.Always, found = value, true
			default:
				return fmt.Errorf("mihomo.dns_fallback: unknown field %q", key)
			}
		}
		if found {
			return nil
		}
	}
	return fmt.Errorf("mihomo.dns_fallback: expected true, false or \"always\"")
}

// MihomoConfig is the whole mihomo surface the operator sees, and it is three
// fields: whether tunnels are on, how many, and which subscription supplies the
// front nodes. Everything else (controller address, ports, provider names,
// accounts, config file, process) is generated.
//
// When Enabled is true the gateway ignores the proxy list: traffic leaves
// through the derived WARP tunnels exactly like the built-in WARP mode used to,
// and each tunnel gets its own public exit address.
//
// SubscriptionURL is required while tunnels are on: the tunnel dials through
// the subscription's front nodes, which is what keeps one WARP egress pinned to
// one region. It is the only link the operator supplies.
//
// The remaining fields still exist so an existing config keeps working and so
// advanced deployments can override a derived value; the UI does not expose
// them.
type MihomoConfig struct {
	Enabled bool `json:"enabled"`
	// Tunnels is the number of WARP tunnels, 1 to 32.
	Tunnels int `json:"tunnels,omitempty"`
	// StandbyMultiplier is the total pool divided by the request pool. One
	// disables warm standbys and is the low-memory setting; 1.5 keeps
	// ceil(request/2) standbys; three keeps two standbys per request slot.
	StandbyMultiplier float64 `json:"standby_multiplier,omitempty"`
	// SubscriptionURL is the single optional front-node subscription.
	SubscriptionURL string `json:"subscription_url,omitempty"`
	// Proxies are the hand-written front nodes, one URL per entry: socks5 or
	// http, optionally authenticated. They join every front group next to the
	// subscription's nodes, and they are enough on their own — a pool built only
	// from these needs no subscription and no provider file.
	Proxies []string `json:"proxies,omitempty"`
	// Controller overrides the derived mihomo API address.
	Controller string `json:"controller,omitempty"`
	// DataDir overrides the derived mihomo home (config, providers, accounts).
	DataDir string `json:"data_dir,omitempty"`
	// Binary overrides mihomo discovery.
	Binary string `json:"binary,omitempty"`
	// MemoryLimitMB sets the mihomo child's GOMEMLIMIT in MiB. Zero inherits
	// the gateway environment, which is useful when the container limit is not
	// known at config time.
	MemoryLimitMB int `json:"memory_limit_mb,omitempty"`
	// ListenerBasePort is a hidden override for the derived tunnel ports.
	ListenerBasePort int    `json:"listener_base_port,omitempty"`
	Secret           string `json:"secret,omitempty"`
	// TimeoutSeconds bounds one controller call.
	TimeoutSeconds int   `json:"timeout_seconds,omitempty"`
	RotateOn429    *bool `json:"rotate_on_429,omitempty"`
	RotateOnBlock  *bool `json:"rotate_on_block,omitempty"`
	// ExitPrefixBlock compares a fresh exit with the /64s the pool already
	// condemned, not only with the exact addresses: the upstream limit is
	// counted per /64, so a neighbour of a limited address is limited too.
	// Defaults to true.
	ExitPrefixBlock *bool `json:"exit_prefix_block,omitempty"`
	// ExitPrefixRetry caps the rebuilds one tunnel spends on blocked /64s
	// before it is moved to another front node and region. Defaults to 3.
	ExitPrefixRetry int `json:"exit_prefix_retry,omitempty"`
	// ExitRotateSeconds re-registers one tunnel at a time on a fresh node of
	// its own region, so a tunnel cycles through that region's address bucket
	// instead of staying on the exit it drew first. Defaults to
	// DefaultExitRotateSeconds; a negative value leaves the exits alone.
	ExitRotateSeconds int `json:"exit_rotate_seconds,omitempty"`
	// FrontRetry is how many front-node switches one tunnel may spend before the
	// WARP device behind it is rebuilt. A rate limit is frequently the path the
	// front node takes rather than the exit address itself: pinning another node
	// costs milliseconds and no registration quota, while a rebuild burns a fresh
	// /64. Defaults to DefaultFrontRetry; a negative value rebuilds at once, which
	// is the historical behaviour.
	FrontRetry int `json:"front_retry,omitempty"`
	// ProbeTimeoutSeconds is how long one exit probe attempt may take. A line
	// that resets WARP exits slowly needs the default; a probe that has not
	// answered in ten seconds is a dead route there, not a slow one. Zero keeps
	// the built-in twenty seconds, a negative value is treated as zero.
	ProbeTimeoutSeconds int `json:"probe_timeout_seconds,omitempty"`
	// FrontRegisterAttempts caps how many front nodes one device enrolment may
	// try. A node that cannot hand back an exit address proves itself unusable,
	// so the next attempt moves on at once instead of giving the same node a
	// second full timeout. Zero uses DefaultFrontRegisterAttempts, a negative
	// value keeps the historical three.
	FrontRegisterAttempts int `json:"front_register_attempts,omitempty"`
	// RegisterRegionSpread makes registration pick front nodes inside the
	// tunnel's own region bucket before falling back to the whole pool.
	// Defaults to true.
	RegisterRegionSpread *bool `json:"register_region_spread,omitempty"`
	// MinIntervalSeconds is the shortest gap between two rotations of one
	// tunnel: re-registering faster than mihomo can re-dial only burns accounts.
	MinIntervalSeconds int `json:"min_interval_seconds,omitempty"`
	// MaxRotations caps rotations per tunnel per minute.
	MaxRotations int `json:"max_rotations,omitempty"`
	// Bindings is derived from Tunnels; kept for configs written by earlier
	// builds and as a manual override.
	Bindings map[string]string `json:"bindings,omitempty"`
	// RotateCommand is no longer needed: the gateway registers the replacement
	// account itself. Kept for compatibility with older configs.
	RotateCommand []string `json:"rotate_command,omitempty"`
	// Subscription carries the schedule for SubscriptionURL.
	Subscription *MihomoSubscription `json:"subscription,omitempty"`
	// DNSFallback lets the generated config carry mihomo's own resolver as a
	// fallback for hosts whose resolver cannot answer AAAA. A masque exit is
	// IPv6-only, so an A-only resolver leaves every domain target unreachable.
	// Nil means on (auto); false turns it off; the string "always" renders the
	// fallback even when the host resolver does answer AAAA, which a host with
	// no working IPv6 egress needs because that AAAA is unreachable.
	DNSFallback *DNSFallbackSetting `json:"dns_fallback,omitempty"`
	// SubscriptionProxy is the URL prefix prepended to a GitHub-hosted
	// subscription link. The bootstrap fills it on startup when the host is
	// domestic; a direct request is still tried when the prefix fails.
	SubscriptionProxy string `json:"subscription_proxy,omitempty"`
	// ClearSubscription is accepted for compatibility; emptying SubscriptionURL
	// is rejected while tunnels are on, so the UI sends an empty link only when
	// the operator turns mihomo tunnels off.
	ClearSubscription bool `json:"clear_subscription,omitempty"`
	// Chain adds a first hop in front of the front nodes. A domestic line
	// cannot reach most subscription nodes directly while a Cloudflare-fronted
	// node is reachable, so the front nodes are dialed through the chain
	// instead of from this host.
	Chain *MihomoChain `json:"chain,omitempty"`
}

// MihomoChain is the optional first hop.
//
// It carries its own subscription: the gateway downloads it into chain.yaml and
// the rendered config dials every front node through a url-test group over that
// provider. Provider and Path are derived; an existing config keeps working.
type MihomoChain struct {
	Enabled bool `json:"enabled"`
	// SubscriptionURL is the chain (first-hop) node subscription.
	SubscriptionURL string `json:"subscription_url,omitempty"`
	// Proxies are extra first-hop proxies the operator configured by hand,
	// next to the subscription: one URL per entry, e.g.
	// "socks5://user:pass@host:1080". They join the chain pool, so the front
	// nodes can dial through them as well.
	Proxies []string `json:"proxies,omitempty"`
	// Provider names the mihomo provider the download feeds.
	Provider string `json:"provider,omitempty"`
	// Path is the file the download is written to.
	Path string `json:"path,omitempty"`
	// HealthCheckURL overrides the probe target used to pick a chain node.
	HealthCheckURL string `json:"health_check_url,omitempty"`
}

// ProviderName returns the provider name, defaulted.
func (c *MihomoChain) ProviderName() string {
	if c == nil || strings.TrimSpace(c.Provider) == "" {
		return DefaultChainProvider
	}
	return strings.TrimSpace(c.Provider)
}

// Link returns the address stored in the legacy subscription mirror, empty
// when the section is absent.
func (s *MihomoSubscription) Link() string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(s.URL)
}

// SubscriptionLink returns the chain link, empty when the section is absent, so
// callers never have to think about a nil MihomoChain.
func (c *MihomoChain) SubscriptionLink() string {
	if c == nil {
		return ""
	}
	return strings.TrimSpace(c.SubscriptionURL)
}

// EnabledAndLinked reports whether the chain is on and has something to dial
// through, which is what the renderer needs: a subscription, a hand-written
// proxy, or both.
func (c *MihomoChain) EnabledAndLinked() bool {
	if c == nil || !c.Enabled {
		return false
	}
	return strings.TrimSpace(c.SubscriptionURL) != "" || proxyEntryCount(c.Proxies) > 0
}

// MihomoSubscription drives the single front-node subscription.
//
// Exactly one link is allowed. The gateway downloads it, writes it to Path (a
// file provider mihomo reads) and reloads that provider, so the node list in
// mihomo follows the subscription without touching the tunnels.
//
// Health checks are delegated to mihomo: it probes the whole provider in one
// batch with its own worker pool, which keeps the gateway's memory flat no
// matter how many nodes the subscription carries. HealthCheckURL is the probe
// target and defaults to the OpenCode endpoint.
type MihomoSubscription struct {
	URL string `json:"url,omitempty"`
	// Provider names the mihomo file provider Path feeds.
	Provider string `json:"provider,omitempty"`
	// Path is the file the download is written to, under mihomo's home.
	Path string `json:"path,omitempty"`
	// RefreshHours is the download interval; defaults to 3.
	RefreshHours int `json:"refresh_hours,omitempty"`
	// HealthCheckMinutes is the gap after a completed health round before the
	// next one starts; defaults to 10.
	HealthCheckMinutes int `json:"health_check_minutes,omitempty"`
	// HealthCheckURL is the probe target. Defaults to the OpenCode endpoint.
	HealthCheckURL string `json:"health_check_url,omitempty"`
	// HealthCheckTimeoutSeconds bounds one node's probe; defaults to 5.
	HealthCheckTimeoutSeconds int `json:"health_check_timeout_seconds,omitempty"`
}

// ChainSubscription returns the configured first-hop link even while the chain
// is switched off. The link therefore survives a toggle, which is what the
// operator expects: turning the chain off and on again must not mean retyping
// the subscription.
func (m MihomoConfig) ChainSubscription() string {
	if m.Chain == nil {
		return ""
	}
	return strings.TrimSpace(m.Chain.SubscriptionURL)
}

// ChainDialer returns the link only while the chain is on, which is what the
// supervisor needs: a configured-but-off chain must not dial anything.
func (m MihomoConfig) ChainDialer() string {
	if !m.Chain.EnabledAndLinked() {
		return ""
	}
	return m.ChainSubscription()
}

// ChainProviderName returns the provider the chain subscription feeds.
func (m MihomoConfig) ChainProviderName() string {
	return m.Chain.ProviderName()
}

// ChainProxies returns the hand-written first-hop proxies, parsed. An entry
// that cannot be parsed is skipped: the config was validated on load, so this
// only guards a caller that built the block in memory.
func (m MihomoConfig) ChainProxies() []ChainProxy {
	if m.Chain == nil {
		return nil
	}
	proxies, err := ParseChainProxies(m.Chain.Proxies)
	if err != nil {
		return nil
	}
	return proxies
}

// ChainProxyLinks returns the hand-written first hops exactly as the operator
// typed them, so the settings form round trips. An empty list means "no
// hand-written first hop", which is why it is not masked.
func (m MihomoConfig) ChainProxyLinks() []string {
	if m.Chain == nil || len(m.Chain.Proxies) == 0 {
		return nil
	}
	return append([]string(nil), m.Chain.Proxies...)
}

// FrontProxies returns the hand-written front nodes, parsed.
func (m MihomoConfig) FrontProxies() []ChainProxy {
	if len(m.Proxies) == 0 {
		return nil
	}
	proxies, err := ParseFrontProxies(m.Proxies)
	if err != nil {
		return nil
	}
	return proxies
}

// FrontProxyLinks returns the hand-written front nodes exactly as the operator
// typed them, so the settings form round trips.
func (m MihomoConfig) FrontProxyLinks() []string {
	if len(m.Proxies) == 0 {
		return nil
	}
	return append([]string(nil), m.Proxies...)
}

// TunnelCount is the number of tunnels to run.
func (m MihomoConfig) TunnelCount() int {
	if m.Tunnels <= 0 {
		return DefaultMihomoTunnels
	}
	if m.Tunnels > MaxMihomoTunnels {
		return MaxMihomoTunnels
	}
	return m.Tunnels
}

// PoolMultiplier is the effective total-pool-to-request-pool ratio.
func (m MihomoConfig) PoolMultiplier() float64 {
	n := m.StandbyMultiplier
	if n <= 0 {
		return DefaultMihomoStandbyMultiplier
	}
	if n < 1 {
		return 1
	}
	if n > MaxMihomoStandbyMultiplier {
		return MaxMihomoStandbyMultiplier
	}
	return n
}

// PoolCount is how many tunnels actually run for the chosen TunnelCount. With
// the default multiplier of 1.5, half as many standbys as request slots wait
// with their own device, listener and front node, so a tunnel that a rate limit
// retires is covered by a standby that is already answering instead of by a
// registration the client would have to wait for. Setting standby_multiplier to
// one keeps only the request pool, which removes the standby devices, listeners
// and front nodes at the cost of a slower replacement after a failure.
func (m MihomoConfig) PoolCount() int {
	base := m.TunnelCount()
	pool := int(math.Ceil(float64(base) * m.PoolMultiplier()))
	if pool > MaxMihomoTunnels {
		pool = MaxMihomoTunnels
	}
	return pool
}

// DataDirFor resolves the mihomo home directory for a config file path.
func (m MihomoConfig) DataDirFor(configPath string) string {
	if dir := strings.TrimSpace(m.DataDir); dir != "" {
		if filepath.IsAbs(dir) || configPath == "" {
			return dir
		}
		return filepath.Join(filepath.Dir(configPath), dir)
	}
	if configPath == "" {
		return DefaultMihomoDataDir
	}
	return filepath.Join(filepath.Dir(configPath), DefaultMihomoDataDir)
}

// SubscriptionRefresh is the download interval.
func (m MihomoConfig) SubscriptionRefresh() time.Duration {
	if m.Subscription == nil || m.Subscription.RefreshHours <= 0 {
		return DefaultSubscriptionRefreshHours * time.Hour
	}
	return time.Duration(m.Subscription.RefreshHours) * time.Hour
}

// HealthCheckInterval is the gap after a completed health round.
func (m MihomoConfig) HealthCheckInterval() time.Duration {
	if m.Subscription == nil || m.Subscription.HealthCheckMinutes <= 0 {
		return DefaultSubscriptionHealthMinutes * time.Minute
	}
	return time.Duration(m.Subscription.HealthCheckMinutes) * time.Minute
}

// HealthCheckTarget is the URL mihomo probes every node against.
func (m MihomoConfig) HealthCheckTarget() string {
	if m.Subscription == nil || strings.TrimSpace(m.Subscription.HealthCheckURL) == "" {
		return DefaultSubscriptionHealthURL
	}
	return strings.TrimSpace(m.Subscription.HealthCheckURL)
}

// HealthCheckTimeout bounds a single node probe.
func (m MihomoConfig) HealthCheckTimeout() time.Duration {
	seconds := DefaultSubscriptionHealthTimeoutSecs
	if m.Subscription != nil && m.Subscription.HealthCheckTimeoutSeconds > 0 {
		seconds = m.Subscription.HealthCheckTimeoutSeconds
	}
	return time.Duration(seconds) * time.Second
}

// Normalize derives every hidden setting from the three visible ones and
// validates the block. Only a malformed subscription link can fail it: an
// enabled block with no other field is a valid local-registration setup.
func (m *MihomoConfig) Normalize(path string) error {
	if !m.Enabled {
		return nil
	}
	m.Controller = strings.TrimSpace(m.Controller)
	if m.Controller == "" {
		m.Controller = DefaultMihomoController
	}
	// A bare host:port is what the derived default looks like, so add the
	// scheme before validating rather than rejecting it as opaque.
	controller := m.Controller
	if !strings.Contains(controller, "://") {
		controller = "http://" + controller
	}
	parsed, err := url.Parse(controller)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("mihomo.controller: %q is not an http(s) URL", m.Controller)
	}
	m.Controller = controller
	if m.Tunnels < 0 || m.Tunnels > MaxMihomoTunnels {
		return fmt.Errorf("mihomo.tunnels must be between 1 and %d", MaxMihomoTunnels)
	}
	if m.StandbyMultiplier != 0 && (m.StandbyMultiplier < 1 || m.StandbyMultiplier > MaxMihomoStandbyMultiplier) {
		return fmt.Errorf("mihomo.standby_multiplier must be 0 (default) or between 1 and %v", MaxMihomoStandbyMultiplier)
	}
	if m.MemoryLimitMB < 0 || m.MemoryLimitMB > 4096 {
		return errors.New("mihomo.memory_limit_mb must be between 0 and 4096")
	}
	if m.ListenerBasePort <= 0 {
		m.ListenerBasePort = DefaultMihomoListenerBasePort
	}
	if m.ListenerBasePort < 1024 || m.ListenerBasePort+MaxMihomoTunnels > 65535 {
		return errors.New("mihomo.listener_base_port must be between 1024 and 65503")
	}
	m.Secret = strings.TrimSpace(m.Secret)
	if m.TimeoutSeconds <= 0 {
		m.TimeoutSeconds = DefaultMihomoTimeoutSeconds
	}
	if m.TimeoutSeconds > 120 {
		return errors.New("mihomo.timeout_seconds must not exceed 120")
	}
	if m.MinIntervalSeconds <= 0 {
		m.MinIntervalSeconds = DefaultMihomoMinIntervalSeconds
	}
	if m.MinIntervalSeconds > 3600 {
		return errors.New("mihomo.min_interval_seconds must not exceed 3600")
	}
	if m.MaxRotations <= 0 {
		m.MaxRotations = DefaultMihomoMaxRotations
	}
	if m.MaxRotations > 240 {
		return errors.New("mihomo.max_rotations must not exceed 240")
	}
	for proxy, provider := range m.Bindings {
		if strings.TrimSpace(proxy) == "" || strings.TrimSpace(provider) == "" {
			return errors.New("mihomo.bindings: both the proxy entry and the provider name are required")
		}
	}

	// The mihomo home is derived once so the runtime never has to guess it.
	m.DataDir = m.DataDirFor(path)

	// The subscription is one link; its provider and path are internal.
	// Clearing wins: an explicit clear must not be undone by the legacy field.
	if m.ClearSubscription {
		m.SubscriptionURL = ""
		m.Subscription = nil
		m.ClearSubscription = false
	}
	m.SubscriptionURL = strings.TrimSpace(m.SubscriptionURL)
	if m.Subscription != nil && strings.TrimSpace(m.Subscription.URL) == "" {
		m.Subscription = nil
	}
	if m.SubscriptionURL == "" && m.Subscription != nil {
		// Older configs stored the link inside the subscription block.
		m.SubscriptionURL = strings.TrimSpace(m.Subscription.URL)
	}
	// The release ships with the tunnels on and no link yet: the operator pastes
	// the subscription in the console. Without front nodes a tunnel dials WARP
	// from this host, which the console reports, so an empty link is a state and
	// not a configuration error.
	if m.SubscriptionURL == "" {
		m.Subscription = nil
	} else {
		link, err := url.Parse(m.SubscriptionURL)
		if err != nil || (link.Scheme != "http" && link.Scheme != "https") || link.Host == "" {
			return fmt.Errorf("mihomo.subscription_url: %q is not an http(s) URL", m.SubscriptionURL)
		}
		if m.Subscription == nil {
			m.Subscription = &MihomoSubscription{}
		}
		sub := m.Subscription
		sub.URL = m.SubscriptionURL
		if strings.TrimSpace(sub.Provider) == "" {
			sub.Provider = DefaultSubscriptionProvider
		}
		if strings.TrimSpace(sub.Path) == "" {
			sub.Path = filepath.Join(m.DataDirFor(path), DefaultSubscriptionPath)
		}
		if sub.RefreshHours < 0 || sub.RefreshHours > 168 {
			return errors.New("mihomo.subscription.refresh_hours must be between 1 and 168")
		}
		if sub.HealthCheckMinutes < 0 || sub.HealthCheckMinutes > 1440 {
			return errors.New("mihomo.subscription.health_check_minutes must be between 1 and 1440")
		}
		if sub.HealthCheckTimeoutSeconds < 0 || sub.HealthCheckTimeoutSeconds > 120 {
			return errors.New("mihomo.subscription.health_check_timeout_seconds must be between 1 and 120")
		}
		if sub.HealthCheckURL != "" {
			probe, err := url.Parse(sub.HealthCheckURL)
			if err != nil || (probe.Scheme != "http" && probe.Scheme != "https") || probe.Host == "" {
				return fmt.Errorf("mihomo.subscription.health_check_url: %q is not an http(s) URL", sub.HealthCheckURL)
			}
		}

	}

	// Hand-written front nodes are validated here so a typo is refused on save
	// instead of taking the whole rendered config down with it.
	m.Proxies = trimChainProxies(m.Proxies)
	if proxyEntryCount(m.Proxies) > 0 {
		if _, err := ParseFrontProxies(m.Proxies); err != nil {
			return fmt.Errorf("mihomo.proxies: %w", err)
		}
	}

	// The chain is optional, but a chain that is on without a link cannot dial
	// anything: refuse it instead of rendering an empty provider that makes
	// mihomo reject the whole file.
	if m.Chain != nil {
		chain := m.Chain
		chain.SubscriptionURL = strings.TrimSpace(chain.SubscriptionURL)
		chain.HealthCheckURL = strings.TrimSpace(chain.HealthCheckURL)
		chain.Proxies = trimChainProxies(chain.Proxies)
		// An empty box while the chain is ticked is a mistake worth refusing. A box
		// holding only commented-out entries is not: the operator parked them on
		// purpose, so the chain is switched off below instead of refusing to save.
		if chain.Enabled && chain.SubscriptionURL == "" && len(chain.Proxies) == 0 {
			return errors.New("mihomo.chain needs a subscription URL or at least one proxy while the chain is enabled")
		}
		if chain.SubscriptionURL == "" && proxyEntryCount(chain.Proxies) == 0 {
			// Nothing left to dial. Keep the object when it still holds commented-out
			// entries so the console can show them again, but switch it off: an
			// enabled chain with nothing to dial renders a provider pointing at a
			// file nobody writes.
			if len(chain.Proxies) > 0 {
				chain.Enabled = false
				m.Chain = chain
			} else {
				m.Chain = nil
			}
		} else {
			if chain.SubscriptionURL != "" {
				hop, err := url.Parse(chain.SubscriptionURL)
				if err != nil || (hop.Scheme != "http" && hop.Scheme != "https") || hop.Host == "" {
					return fmt.Errorf("mihomo.chain.subscription_url: %q is not an http(s) URL", chain.SubscriptionURL)
				}
			}
			if proxyEntryCount(chain.Proxies) > 0 {
				if _, err := ParseChainProxies(chain.Proxies); err != nil {
					return fmt.Errorf("mihomo.chain.proxies: %w", err)
				}
			}
			if strings.TrimSpace(chain.Provider) == "" {
				chain.Provider = DefaultChainProvider
			}
			if strings.TrimSpace(chain.Path) == "" {
				chain.Path = filepath.Join(m.DataDirFor(path), DefaultChainPath)
			}
			if chain.HealthCheckURL != "" {
				probe, err := url.Parse(chain.HealthCheckURL)
				if err != nil || (probe.Scheme != "http" && probe.Scheme != "https") || probe.Host == "" {
					return fmt.Errorf("mihomo.chain.health_check_url: %q is not an http(s) URL", chain.HealthCheckURL)
				}
			}
		}
	}
	return nil
}

// DNSFallbackEnabled reports whether mcode may add mihomo's own resolver to the
// generated config when the host's resolver cannot answer AAAA. It defaults to
// true: Unikraft's built-in resolver answers AAAA with "not known", and an
// IPv6-only masque exit cannot reach a domain that resolves to IPv4 only.
func (m MihomoConfig) DNSFallbackEnabled() bool {
	return m.Enabled && (m.DNSFallback == nil || m.DNSFallback.Enabled)
}

// DNSFallbackForced reports whether mihomo's resolver has to be rendered even
// when the host resolver does answer AAAA (mihomo.dns_fallback: "always").
func (m MihomoConfig) DNSFallbackForced() bool {
	return m.Enabled && m.DNSFallback != nil && m.DNSFallback.Always
}

// RotateOn429Enabled reports whether an upstream 429 should rotate the tunnel
// that carried it. Defaults to true.
func (m MihomoConfig) RotateOn429Enabled() bool {
	return m.Enabled && (m.RotateOn429 == nil || *m.RotateOn429)
}

// RotateOnBlockEnabled reports whether the free tier's IP abuse block should
// rotate the tunnel that carried it. Defaults to true.
func (m MihomoConfig) RotateOnBlockEnabled() bool {
	return m.Enabled && (m.RotateOnBlock == nil || *m.RotateOnBlock)
}

// ExitPrefixBlockEnabled reports whether a fresh exit is compared against the
// /64s the pool condemned, not only against the exact addresses. Defaults to
// true: the upstream limit is counted per /64, so a neighbour of a limited
// address is limited too.
func (m MihomoConfig) ExitPrefixBlockEnabled() bool {
	return m.Enabled && (m.ExitPrefixBlock == nil || *m.ExitPrefixBlock)
}

// ExitPrefixRetryLimit is how many rebuilds one tunnel spends on blocked /64s
// before it is moved to another front node and region. Defaults to 3.
func (m MihomoConfig) ExitPrefixRetryLimit() int {
	if m.ExitPrefixRetry > 0 {
		return m.ExitPrefixRetry
	}
	return 3
}

// DefaultExitRotateSeconds is the cycling period when the config says nothing.
// Half an hour per tunnel is long enough that the registration it costs is
// cheaper than the 429 it prevents, and short enough that a region's bucket is
// walked within a day.
const DefaultExitRotateSeconds = 1800

// DefaultFrontRetry is how many front-node switches a standby tunnel walks for a
// new exit before its device is re-registered and the walk starts over. Five
// nodes answering with the same address is a verdict on the device's exit; the
// standby slot pays that cost out of the request path.
const DefaultFrontRetry = 5

// FrontRetries resolves front_retry: unset means DefaultFrontRetry, and a
// negative value means "rebuild the exit first", i.e. no front switching.
func (m MihomoConfig) FrontRetries() int {
	if m.FrontRetry < 0 {
		return 0
	}
	if m.FrontRetry == 0 {
		return DefaultFrontRetry
	}
	return m.FrontRetry
}

// ExitRotateInterval is how often one tunnel is re-registered so the exits
// cycle through the region's address bucket. A negative exit_rotate_seconds
// disables the cycling.
func (m MihomoConfig) ExitRotateInterval() time.Duration {
	if !m.Enabled || m.ExitRotateSeconds < 0 {
		return 0
	}
	seconds := m.ExitRotateSeconds
	if seconds == 0 {
		seconds = DefaultExitRotateSeconds
	}
	return time.Duration(seconds) * time.Second
}

// DefaultFrontRegisterAttempts is how many front nodes one enrolment may try
// before the pool is treated as exhausted and this host registers on its own.
const DefaultFrontRegisterAttempts = 6

// DefaultProbeTimeout is how long one exit probe attempt may take when the
// operator has not chosen otherwise.
const DefaultProbeTimeout = 20 * time.Second

// ProbeTimeout is the budget of one exit probe attempt.
func (m MihomoConfig) ProbeTimeout() time.Duration {
	if m.ProbeTimeoutSeconds <= 0 {
		return DefaultProbeTimeout
	}
	return time.Duration(m.ProbeTimeoutSeconds) * time.Second
}

// FrontRegisterAttemptsLimit is how many front nodes one enrolment may try.
func (m MihomoConfig) FrontRegisterAttemptsLimit() int {
	if m.FrontRegisterAttempts < 0 {
		return 3
	}
	if m.FrontRegisterAttempts > 0 {
		return m.FrontRegisterAttempts
	}
	return DefaultFrontRegisterAttempts
}

// RegisterRegionSpreadEnabled reports whether registration prefers the tunnel's
// own region bucket over the whole pool. Defaults to true.
func (m MihomoConfig) RegisterRegionSpreadEnabled() bool {
	return m.Enabled && (m.RegisterRegionSpread == nil || *m.RegisterRegionSpread)
}

// ProviderFor returns the provider bound to any of the given proxy spellings,
// or the empty string when the route is not backed by a mihomo provider.
func (m MihomoConfig) ProviderFor(spellings ...string) string {
	if len(m.Bindings) == 0 {
		return ""
	}
	for _, spelling := range spellings {
		trimmed := strings.TrimSpace(spelling)
		if trimmed == "" {
			continue
		}
		if provider, ok := m.Bindings[trimmed]; ok {
			return strings.TrimSpace(provider)
		}
	}
	return ""
}

// RotateInterval is the configured minimum gap between two rotations of one
// tunnel.
func (m MihomoConfig) RotateInterval() time.Duration {
	return time.Duration(m.MinIntervalSeconds) * time.Second
}
