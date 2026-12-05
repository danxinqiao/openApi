package mihomo

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Provisioning here is intentionally user-invisible: the gateway derives every
// mihomo knob (controller address, ports, provider names, dialer groups) from
// two numbers the operator picks in the UI -- how many tunnels and which
// subscription, if any, supplies the front nodes.

const (
	// SubscriptionProvider is the provider that holds the subscription nodes.
	SubscriptionProvider = "front"
	// DefaultChainProvider feeds the optional first hop, and DefaultChainGroup
	// is the url-test group over it that every front node dials through.
	DefaultChainProvider = "chain"
	DefaultChainGroup    = "chain-in"
	// SubscriptionGroup is the url-test group that picks the fastest front node.
	SubscriptionGroup = "fronts"
	// SubscriptionHealthURL is what front-node health checks measure. Every node
	// in the provider is a Cloudflare WARP exit, so the probe goes to Cloudflare
	// itself: the request never leaves the edge the exit already sits on.
	SubscriptionHealthURL = "https://cp.cloudflare.com/generate_204"
	// FrontHealthURL is what a front pool ranks its nodes by. A 204 proves only
	// reachability, and on a congested line the lowest-latency node is routinely
	// the one that then moves a few hundred bytes per second, so the pool kept
	// picking nodes that could not carry a reply. Measuring a small real
	// download makes url-test choose by transfer speed. 8 KiB is deliberately
	// small: it already separates ~1 KB/s from ~300 KB/s, and a node still has to
	// fail a 5s per-node budget to be dropped, so no pool is emptied by a slow
	// line where every candidate is merely mediocre.
	FrontHealthURL = "https://speed.cloudflare.com/__down?bytes=8192"
	// ListenerBasePort is the first SOCKS listener port handed to the gateway.
	ListenerBasePort = 18001
	// RegistrationPortOffset is where the registration listeners sit relative to
	// the data listeners. They live far above them so a large pool can never walk
	// its data ports into the registration block, and so a host that already uses
	// the low 18xxx range for something else still has room for both.
	RegistrationPortOffset = 10000
	// RegListenerBasePort is the first listener that registration dials through.
	// These are front-only socks listeners, one per tunnel, so a WARP device can
	// be created from that tunnel's region instead of from this host.
	RegListenerBasePort = ListenerBasePort + RegistrationPortOffset
	// DefaultControllerAddr is where the gateway expects mihomo's API.
	DefaultControllerAddr = "127.0.0.1:19100"
	// DefaultTunnelCount is used when the operator enables tunnels without a count.
	DefaultTunnelCount = 10
	// MaxTunnelCount caps the derived listeners and providers.
	MaxTunnelCount = 32
	// MasqueEndpointPort is the Cloudflare masque port.
	MasqueEndpointPort = 443
	// MasqueMTU keeps the tunnel inside the smallest path MTU these fronts give us.
	MasqueMTU = 1280
)

// DNSFallbackYAML is the resolver block mcode adds when the host's own resolver
// cannot serve the tunnels.
//
// Two cases force it. On a domestic line, and inside a masque exit that is
// IPv6-only, every domain target needs an answer: a host whose resolver returns
// nothing for a proxy server domain surfaces as
//
//	connect error: dns resolve failed: couldn't find ip
//
// for every node in the subscription, because subscriptions name their servers
// by domain far more often than by address.
//
// The resolvers therefore lead with plain domestic DNS: a DoH-only list (the
// old 1.1.1.1/8.8.8.8 pair) is unreachable from a domestic line, which is worse
// than the host resolver it replaced. Foreign resolvers stay listed last, where
// they cost nothing on a host that can reach them.
const DNSFallbackYAML = `dns:
  enable: true
  ipv6: true
  enhanced-mode: normal
  nameserver:
    - 223.5.5.5
    - 119.29.29.29
    - https://dns.alidns.com/dns-query
    - https://doh.pub/dns-query
    - https://1.1.1.1/dns-query
    - tls://8.8.8.8
  proxy-server-nameserver:
    - 223.5.5.5
    - 119.29.29.29
    - https://dns.alidns.com/dns-query
`

// Tunnel describes one derived tunnel: its provider name, its listener, the
// WARP account behind it, and, when a subscription supplies front nodes, the
// region its front group is pinned to.
type Tunnel struct {
	Index    int
	Provider string
	Listener string
	Account  Account
	// Region and Front are set when the tunnel dials through the subscription:
	// Front is the url-test group that only holds that region's nodes, and
	// Filter is the regex that group applies. Filter is carried explicitly
	// because a mixed bucket spans several small regions at once.
	Region Region
	Filter string
	// Exclude is the complement filter of the unknown bucket: the group keeps
	// the nodes whose name claims no country by excluding the ones that do.
	Exclude string
	Front   string
	// RegListener is this slot's registration listener, empty when the default
	// base applies. It is carried explicitly because the base moves when a host
	// already binds one of the derived ports.
	RegListener string
	// Active marks the request pool. Only these tunnels carry gateway traffic;
	// the rest of the pool is warm standby, registered and probed so a request
	// tunnel can be replaced without waiting for a fresh registration.
	Active bool
	// ChainShard is the chain subgroup this tunnel's front nodes dial through,
	// 1-based, or zero when the pool is not sharded. Sharding spreads the first
	// hop over several Cloudflare nodes instead of funnelling every front node
	// through the single node a shared url-test group would pick.
	ChainShard int
}

// ListenerFor returns the loopback SOCKS address for tunnel index (1-based).
func ListenerFor(index int) string {
	return ListenerForBase(ListenerBasePort, index)
}

// ListenerForBase is ListenerFor with a caller-chosen first port. Deployments
// that already use 18001 for something else can derive the same layout at
// another base without changing any provider or group name.
func ListenerForBase(base, index int) string {
	if base <= 0 {
		base = ListenerBasePort
	}
	return fmt.Sprintf("127.0.0.1:%d", base+index-1)
}

// ProviderFor returns the provider name for tunnel index (1-based).
func ProviderFor(index int) string {
	return fmt.Sprintf("prov-%d", index)
}

// FrontGroupFor returns the front-node group a tunnel dials through. Each
// tunnel owns one group, filtered to its region, so tunnels do not compete for
// the same fastest node.
func FrontGroupFor(index int) string {
	return fmt.Sprintf("front-%d", index)
}

// RegListenerFor is the loopback socks listener that tunnel index registers
// through. It is pinned to the same front group as the tunnel, so the WARP
// device is created from that region's address.
func RegListenerFor(index int) string {
	return RegListenerForBase(ListenerBasePort, index)
}

// RegListenerForBase is RegListenerFor with a caller-chosen data base: the
// registration block always trails the data block by RegistrationPortOffset, so
// a port base that moved to avoid a busy host moves both blocks together.
func RegListenerForBase(base, index int) string {
	if base <= 0 {
		base = ListenerBasePort
	}
	return fmt.Sprintf("127.0.0.1:%d", base+RegistrationPortOffset+index-1)
}

// ResolveBasePort finds a data-port base whose whole block is free on this host,
// for both the data and the registration listeners. A host that already binds one
// of the derived ports (a leftover proxy, another agent) would otherwise make
// mihomo reject the config and take the whole pool down.
func ResolveBasePort(preferred, count int) int {
	if preferred <= 0 {
		preferred = ListenerBasePort
	}
	if count < 1 {
		count = 1
	}
	for attempt := 0; attempt < 40; attempt++ {
		base := preferred + attempt*count
		if portBlockFree(base, count) && portBlockFree(base+RegistrationPortOffset, count) {
			return base
		}
	}
	return preferred
}

// ControllerAnswers reports whether a mihomo already answers on this controller.
// It tells a busy port block that belongs to the runtime being replaced apart
// from one held by a foreign process.
func ControllerAnswers(controller, secret string) bool {
	if controller == "" {
		return false
	}
	if !strings.Contains(controller, "://") {
		controller = "http://" + controller
	}
	client := &http.Client{Timeout: 2 * time.Second}
	request, err := http.NewRequest(http.MethodGet, controller+"/version", nil)
	if err != nil {
		return false
	}
	if secret != "" {
		request.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := client.Do(request)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == http.StatusOK
}

// portBlockFree reports whether every port in [base, base+count) can be bound.
func portBlockFree(base, count int) bool {
	for i := 0; i < count; i++ {
		listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+i))
		if err != nil {
			return false
		}
		_ = listener.Close()
	}
	return true
}

// regListener is the address this slot registers through.
func (t Tunnel) regListener() string {
	if t.RegListener != "" {
		return t.RegListener
	}
	return RegListenerFor(t.Index)
}

func regListenerName(index int) string {
	return fmt.Sprintf("reg-%d", index)
}

// RegPickGroupFor is the selector behind a tunnel's registration listener. It
// holds exactly the nodes the tunnel's front group holds, but the node is
// chosen by the supervisor before each registration, so the registration path
// walks the whole pool instead of dialing whichever node won a latency race.
func RegPickGroupFor(index int) string {
	return fmt.Sprintf("frontpick-%d", index)
}

// DataDialer is the group a tunnel's WARP outbound dials through. It is the
// pick group, not the front url-test group: mihomo answers 204 to a PUT on a
// url-test group and keeps its own latency winner, so pinning that group never
// reaches the data path. The pick group holds the same members and is a
// selector, which is what lets one front rotation move enrolment *and* traffic.
func DataDialer(index int, front string) string {
	if front == "" {
		return ""
	}
	return RegPickGroupFor(index)
}

// MasqueYAML renders one masque outbound. The tunnel is IPv6-only on purpose:
// the verification and the operator view both report the WARP IPv6 egress, and
// leaving the IPv4 assignment out keeps every exit on the same family.
func MasqueYAML(name string, account Account, dialer string) []byte {
	var b strings.Builder
	b.WriteString("proxies:\n")
	fmt.Fprintf(&b, "  - name: %s\n", name)
	b.WriteString("    type: masque\n")
	fmt.Fprintf(&b, "    server: %s\n", orDefault(account.EndpointV4, masqueDefaultEndpoint))
	fmt.Fprintf(&b, "    port: %d\n", MasqueEndpointPort)
	fmt.Fprintf(&b, "    sni: %s\n", masqueSNI)
	b.WriteString("    network: h2\n")
	fmt.Fprintf(&b, "    private-key: %s\n", stripPEM(account.PrivateKey))
	fmt.Fprintf(&b, "    public-key: %s\n", stripPEM(account.EndpointPublicKey))
	if ipv6 := strings.TrimSpace(account.IPv6); ipv6 != "" {
		fmt.Fprintf(&b, "    ipv6: %s/128\n", strings.TrimSuffix(ipv6, "/128"))
	}
	fmt.Fprintf(&b, "    mtu: %d\n", MasqueMTU)
	b.WriteString("    udp: true\n")
	if dialer != "" {
		fmt.Fprintf(&b, "    dialer-proxy: %s\n", dialer)
	}
	return []byte(b.String())
}

// ProviderYAML renders the file provider that holds one tunnel's WARP account.
// dialer is the pinned front group; empty means the tunnel dials from this host.
func ProviderYAML(index int, account Account, dialer string) []byte {
	return MasqueYAML(fmt.Sprintf("warp-%d", index), account, dialer)
}

// ConfigYAML renders the whole mihomo configuration for the derived tunnels.
// withSubscription adds the file provider and url-test group the front nodes
// live in; without it every tunnel dials directly, which is the plain
// local-registration WARP case. dnsFallback adds mihomo's own resolver, which is
// the fallback for hosts whose resolver cannot answer AAAA (see DNSFallbackYAML).
// ChainSpec is the optional first hop rendered in front of the front nodes.
//
// Zero value means "no chain": the front nodes dial from this host. It is a
// value type because the renderer is also used by tests and by the fallback
// path, neither of which has a supervisor to ask.
type ChainSpec struct {
	Enabled bool
	// Provider is the provider name the chain subscription feeds.
	Provider string
	// HealthURL is the probe target used to rank chain nodes.
	HealthURL string
	// Shards splits the first hop into several url-test groups, each fed by a
	// filter over the same chain provider. Empty means one shared group, which
	// makes a single Cloudflare node carry every front dial.
	Shards []ChainShard
	// Proxies are first hops the operator typed by hand: socks5 or http,
	// optionally authenticated. They join every chain group next to the
	// subscription's nodes, so a private relay can carry what a public node
	// list cannot.
	Proxies []ChainProxy
	// ProxiesOnly marks a chain with no subscription behind it. The groups
	// then list the hand-written proxies alone: no provider file and no use:
	// line is rendered, because there is nothing for them to point at.
	ProxiesOnly bool
}

// ChainProxy is one hand-written first hop, already resolved to the fields the
// renderer writes. config.ParseChainProxy produces this shape from a URL.
type ChainProxy struct {
	Name     string
	Type     string
	Server   string
	Port     int
	Username string
	Password string
	TLS      bool
}

// ChainShard is one first-hop subgroup: the group name derived from Index and
// the node filter that selects its slice of the chain provider.
type ChainShard struct {
	Index  int
	Filter string
}

const (
	// DefaultProbeIntervalSeconds is how often a front group measures its nodes
	// on a plain-dial deployment.
	DefaultProbeIntervalSeconds = 600
	// ChainProbeIntervalSeconds is the same cadence when the chain is on. Every
	// front probe travels through the first hop, and the Cloudflare accounts
	// behind it are rate limited per day, so the sweep is spread out.
	ChainProbeIntervalSeconds = 1800
)

// Sharded reports whether the first hop is split into per-tunnel groups.
func (c ChainSpec) Sharded() bool {
	return c.Enabled && len(c.Shards) > 0
}

// ProbeIntervalSeconds is the front-group health cadence for this deployment.
func (c ChainSpec) ProbeIntervalSeconds() int {
	if c.Enabled {
		return ChainProbeIntervalSeconds
	}
	return DefaultProbeIntervalSeconds
}

// ChainGroupForShard names one first-hop subgroup.
func ChainGroupForShard(index int) string {
	return fmt.Sprintf("%s-%d", DefaultChainGroup, index)
}

// FrontProviderForShard names the provider copy whose nodes dial through one
// first-hop subgroup. It cannot be called "front-N": that is a group name.
func FrontProviderForShard(index int) string {
	return fmt.Sprintf("%s%d", frontProviderPrefix, index)
}

// frontProviderPrefix names the per-shard copies of the front pool. They are
// hard links to the same file, so any one of them lists the whole pool.
const frontProviderPrefix = "frontsrc-"

// ShardIndexFor returns the first-hop subgroup a tunnel's front nodes dial
// through. It resolves against the shards this render actually declares, so a
// tunnel carrying a number from an earlier plan — or one left over after the
// chain subscription shrank — can never point at a provider the file does not
// define. mihomo rejects the whole configuration in that case, which took the
// front pool to zero nodes and left every tunnel dialling WARP directly.
func (c ChainSpec) ShardIndexFor(chainShard int) int {
	if len(c.Shards) == 0 {
		return 0
	}
	if chainShard < 1 {
		chainShard = 1
	}
	return c.Shards[(chainShard-1)%len(c.Shards)].Index
}

// ProviderName returns the provider name, defaulted.
func (c ChainSpec) ProviderName() string {
	if c.Provider == "" {
		return DefaultChainProvider
	}
	return c.Provider
}

// GroupName returns the group the front nodes dial through. It is derived from
// the provider so two deployments never share a name by accident.
func (c ChainSpec) GroupName() string {
	return ChainGroupFor(c.ProviderName())
}

// TargetURL returns the probe target for the chain group.
func (c ChainSpec) TargetURL() string {
	if c.HealthURL == "" {
		return SubscriptionHealthURL
	}
	return c.HealthURL
}

// chainSpecOf normalises the variadic argument the renderers take, so existing
// call sites keep compiling without the chain.
func chainSpecOf(chain []ChainSpec) ChainSpec {
	if len(chain) == 0 {
		return ChainSpec{}
	}
	return chain[0]
}

// ChainGroupFor derives the chain group name from the provider name.
func ChainGroupFor(provider string) string {
	if provider == "" || provider == DefaultChainProvider {
		return DefaultChainGroup
	}
	return provider + "-in"
}

func ConfigYAML(controller string, tunnels []Tunnel, withSubscription, dnsFallback bool, chain ...ChainSpec) []byte {
	return ConfigYAMLWith(controller, tunnels, withSubscription, dnsFallback, FrontSpec{}, chainSpecOf(chain))
}

// ConfigYAMLWith renders the live config for a pool whose every slot is ready to
// serve; a caller whose pool still has slots without a device uses
// ConfigYAMLWithPool.
func ConfigYAMLWith(controller string, tunnels []Tunnel, withSubscription, dnsFallback bool, front FrontSpec, spec ChainSpec) []byte {
	return ConfigYAMLWithPool(controller, tunnels, tunnels, withSubscription, dnsFallback, front, spec)
}

// ConfigYAMLWithPool renders the live config for a pool in which only some slots
// hold a WARP device. Data listeners, out-* selectors and provider blocks only
// make sense for the slots that can serve, but front groups, frontpick selectors
// and registration listeners have to exist for every slot: a slot without a
// device registers itself through its own registration listener, so dropping
// that listener leaves it unable to ever obtain one.
func ConfigYAMLWithPool(controller string, pool, serving []Tunnel, withSubscription, dnsFallback bool, front FrontSpec, spec ChainSpec) []byte {
	// One entry per index: a duplicate emits two groups with the same name and
	// mihomo rejects the whole file for it, taking the front pool down with it.
	pool = uniqueTunnels(pool)
	serving = uniqueTunnels(serving)
	var b strings.Builder
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: warning\n")
	b.WriteString("ipv6: true\n")
	if dnsFallback {
		b.WriteString(DNSFallbackYAML)
	}
	// mihomo wants a bare host:port here; the controller client wants an URL,
	// so strip a scheme if one was supplied.
	controller = strings.TrimPrefix(strings.TrimPrefix(controller, "http://"), "https://")
	// Keep the process cheap and quiet about state it does not own; see cpuLightYAML.
	b.WriteString(cpuLightYAML)
	fmt.Fprintf(&b, "external-controller: %s\n", orDefault(controller, DefaultControllerAddr))
	// The hand-written entries are top-level proxies: mihomo resolves a group's
	// proxies: entries from that namespace, while the subscription's nodes
	// arrive through use:. Emitting one twice would duplicate names.
	b.WriteString(proxiesBlockYAML(front.Proxies, spec.Proxies))
	b.WriteString("proxy-providers:\n")
	if withSubscription {
		if spec.Sharded() {
			// One copy of the front list per first-hop subgroup: the dialer has
			// to be set on the proxy, and mihomo refuses dialer-proxy on a
			// group, so the split has to happen at the provider level.
			for _, shard := range spec.Shards {
				fmt.Fprintf(&b, "  %s:\n", FrontProviderForShard(shard.Index))
				b.WriteString("    type: file\n")
				fmt.Fprintf(&b, "    path: ./%s.yaml\n", FrontProviderForShard(shard.Index))
				b.WriteString("    override:\n")
				fmt.Fprintf(&b, "      dialer-proxy: %s\n", ChainGroupForShard(shard.Index))
			}
		} else {
			fmt.Fprintf(&b, "  %s:\n", SubscriptionProvider)
			b.WriteString("    type: file\n")
			b.WriteString("    path: ./front.yaml\n")
			if spec.Enabled {
				// Every front node is dialled through the chain group instead of
				// from this host, which is what makes a node that the local line
				// cannot reach usable at all.
				b.WriteString("    override:\n")
				fmt.Fprintf(&b, "      dialer-proxy: %s\n", spec.GroupName())
			}
		}
	}
	if spec.Enabled && !spec.ProxiesOnly {
		fmt.Fprintf(&b, "  %s:\n", spec.ProviderName())
		b.WriteString("    type: file\n")
		b.WriteString("    path: ./chain.yaml\n")
	}
	for _, tunnel := range serving {
		fmt.Fprintf(&b, "  %s:\n", tunnel.Provider)
		b.WriteString("    type: file\n")
		fmt.Fprintf(&b, "    path: ./providers/%s.yaml\n", tunnel.Provider)
	}
	b.WriteString("proxy-groups:\n")
	if spec.Enabled {
		if spec.Sharded() {
			for _, shard := range spec.Shards {
				fmt.Fprintf(&b, "  - name: %s\n", ChainGroupForShard(shard.Index))
				b.WriteString("    type: url-test\n")
				b.WriteString(chainGroupUse(spec))
				if shard.Filter != "" {
					fmt.Fprintf(&b, "    filter: '%s'\n", escapeSingleQuoted(shard.Filter))
				}
				b.WriteString(chainGroupProxies(spec))
				fmt.Fprintf(&b, "    url: %s\n", spec.TargetURL())
				fmt.Fprintf(&b, "    interval: %d\n", ChainProbeIntervalSeconds)
				b.WriteString("    tolerance: 100\n")
				b.WriteString("    lazy: true\n")
			}
		} else {
			fmt.Fprintf(&b, "  - name: %s\n", spec.GroupName())
			b.WriteString("    type: url-test\n")
			b.WriteString(chainGroupUse(spec))
			b.WriteString(chainGroupProxies(spec))
			fmt.Fprintf(&b, "    url: %s\n", spec.TargetURL())
			fmt.Fprintf(&b, "    interval: %d\n", ChainProbeIntervalSeconds)
			b.WriteString("    tolerance: 100\n")
			b.WriteString("    lazy: true\n")
		}
	}
	if withSubscription || front.On() {
		// One url-test group per tunnel, each filtered to that tunnel's region.
		// A single shared group would put every tunnel on the same fastest node,
		// which is what made the whole pool share one exit country.
		for _, tunnel := range pool {
			if tunnel.Front == "" {
				continue
			}
			fmt.Fprintf(&b, "  - name: %s\n", tunnel.Front)
			b.WriteString("    type: url-test\n")
			// use: and the filter that goes with it only exist when there is a
			// provider to fill them. Hand-written nodes are listed directly.
			if withSubscription {
				provider := SubscriptionProvider
				if spec.Sharded() {
					if shard := spec.ShardIndexFor(tunnel.ChainShard); shard >= 1 {
						provider = FrontProviderForShard(shard)
					}
				}
				fmt.Fprintf(&b, "    use: [%s]\n", provider)
				// An empty filter would be an empty YAML scalar inside an
				// otherwise valid group, so a tunnel with no region simply keeps
				// every node of its provider.
				if filter := tunnelFilter(tunnel); filter != "" {
					fmt.Fprintf(&b, "    filter: '%s'\n", escapeSingleQuoted(filter))
				}
			}
			b.WriteString(front.groupProxies())
			fmt.Fprintf(&b, "    url: %s\n", FrontHealthURL)
			fmt.Fprintf(&b, "    interval: %d\n", frontGroupInterval(tunnel, spec.ProbeIntervalSeconds()))
			b.WriteString("    tolerance: 50\n")
			b.WriteString("    lazy: true\n")
		}
	}
	if withSubscription || front.On() {
		// Registration dials a selector with the same members as the tunnel's
		// front group, not the url-test group itself: the supervisor pins it to
		// the next node in turn, so every node in the pool carries registrations
		// instead of only the one that answered the first race fastest.
		for _, tunnel := range pool {
			if tunnel.Front == "" {
				continue
			}
			fmt.Fprintf(&b, "  - name: %s\n", RegPickGroupFor(tunnel.Index))
			b.WriteString("    type: select\n")
			if withSubscription {
				provider := SubscriptionProvider
				if spec.Sharded() {
					if shard := spec.ShardIndexFor(tunnel.ChainShard); shard >= 1 {
						provider = FrontProviderForShard(shard)
					}
				}
				fmt.Fprintf(&b, "    use: [%s]\n", provider)
				if filter := tunnelFilter(tunnel); filter != "" {
					fmt.Fprintf(&b, "    filter: '%s'\n", escapeSingleQuoted(filter))
				}
			}
			b.WriteString(front.groupProxies())
		}
	}
	for _, tunnel := range serving {
		fmt.Fprintf(&b, "  - name: out-%d\n", tunnel.Index)
		b.WriteString("    type: select\n")
		fmt.Fprintf(&b, "    use: [%s]\n", tunnel.Provider)
	}
	b.WriteString("listeners:\n")
	for _, tunnel := range serving {
		fmt.Fprintf(&b, "  - name: tunnel-%d\n", tunnel.Index)
		b.WriteString("    type: mixed\n")
		fmt.Fprintf(&b, "    listen: %s\n", strings.Split(tunnel.Listener, ":")[0])
		fmt.Fprintf(&b, "    port: %s\n", strings.Split(tunnel.Listener, ":")[1])
		fmt.Fprintf(&b, "    proxy: out-%d\n", tunnel.Index)
	}
	// Every tunnel keeps a front-only listener too: a mid-flight rotation
	// registers its replacement device through it, so the new account leaves
	// from the same region as the one it replaces. Without a subscription and
	// without hand-written nodes there are no front groups, and a listener
	// pointing at one would make mihomo reject the whole file.
	if withSubscription || front.On() {
		for _, tunnel := range pool {
			if tunnel.Front == "" {
				continue
			}
			host, port, ok := strings.Cut(tunnel.regListener(), ":")
			if !ok {
				continue
			}
			fmt.Fprintf(&b, "  - name: %s\n", regListenerName(tunnel.Index))
			b.WriteString("    type: mixed\n")
			fmt.Fprintf(&b, "    listen: %s\n", host)
			fmt.Fprintf(&b, "    port: %s\n", port)
			fmt.Fprintf(&b, "    proxy: %s\n", RegPickGroupFor(tunnel.Index))
		}
	}
	b.WriteString("rules:\n")
	b.WriteString("  - MATCH,DIRECT\n")
	return []byte(b.String())
}

// FrontSpec carries the hand-written front nodes into the renderer. ProxiesOnly
// means the pool has no subscription, so no provider file or use: row may be
// emitted for it.
type FrontSpec struct {
	Proxies []ChainProxy
}

// On reports whether any hand-written front node is configured.
func (f FrontSpec) On() bool { return len(f.Proxies) > 0 }

// groupProxies is the proxies: row a front group needs to see them. The
// subscription's nodes arrive through use:, these through the top level.
func (f FrontSpec) groupProxies() string {
	if len(f.Proxies) == 0 {
		return ""
	}
	names := make([]string, 0, len(f.Proxies))
	for _, proxy := range f.Proxies {
		names = append(names, quoteYAML(proxy.Name))
	}
	return "    proxies: [" + strings.Join(names, ", ") + "]\n"
}

// uniqueTunnels keeps the first tunnel per index, which is all the render
// needs: groups, listeners and the out-* selectors are all keyed by index.
func uniqueTunnels(tunnels []Tunnel) []Tunnel {
	if len(tunnels) < 2 {
		return tunnels
	}
	seen := make(map[int]struct{}, len(tunnels))
	out := make([]Tunnel, 0, len(tunnels))
	for _, tunnel := range tunnels {
		if _, duplicate := seen[tunnel.Index]; duplicate {
			continue
		}
		seen[tunnel.Index] = struct{}{}
		out = append(out, tunnel)
	}
	return out
}

// cpuLightYAML is the part of the config that keeps mihomo affordable on a small
// host. find-process-mode off skips a /proc lookup for every connection the
// process opens, which no rule here needs. store-selected off stops mihomo
// writing its selector state to disk on every pin: the supervisor re-pins the
// pick groups from its own state on startup, so nothing is lost, and a rotating
// pool stops paying one cache write per switch.
const cpuLightYAML = "find-process-mode: off\nprofile:\n  store-selected: false\n"

// frontGroupInterval is the url-test cadence of one tunnel's front group. A
// standby group sits on no data path until it is promoted, and testing a lazy
// group dials every node of its region, so its cadence is stretched the same way
// its exit probes are: the request pool that pays for it stays idle otherwise.
func frontGroupInterval(tunnel Tunnel, base int) int {
	interval := frontHealthIntervalFor(tunnel.Index, base)
	if !tunnel.Active {
		interval *= standbyProbeFactor
	}
	return interval
}

// frontHealthInterval spreads the per-tunnel url-test cadence instead of
// letting every group fire on the same tick. Each group health-check dials
// every node in its region, so synchronised groups multiply the peak; a small
// per-tunnel offset keeps the checks flowing without the pile-up.
func frontHealthInterval(index int) int {
	return frontHealthIntervalFor(index, DefaultProbeIntervalSeconds)
}

// frontHealthIntervalFor spreads the per-tunnel url-test cadence around a base
// interval, so every group does not fire on the same tick.
func frontHealthIntervalFor(index, base int) int {
	if index < 1 {
		index = 1
	}
	if base <= 0 {
		base = DefaultProbeIntervalSeconds
	}
	return base + (index-1)*17
}

// registrationDNSYAML renders the resolver block for the registration runtime:
// the WARP API hostname is resolved through the front nodes, so a host whose own
// resolver cannot reach the DoH endpoints still registers exactly like a host
// with clean DNS. Every front group is listed, and mihomo falls through them in
// order when one node cannot answer.
func registrationDNSYAML(tunnels []Tunnel) string {
	var b strings.Builder
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  ipv6: true\n")
	b.WriteString("  enhanced-mode: normal\n")
	// Domestic resolvers first: a DoH-only list is unreachable from a Chinese
	// line, so every node whose server is a domain would fail to resolve.
	// Foreign resolvers stay last, where they cost nothing when reachable.
	b.WriteString("  proxy-server-nameserver:\n")
	b.WriteString("    - 223.5.5.5\n")
	b.WriteString("    - 119.29.29.29\n")
	b.WriteString("    - https://dns.alidns.com/dns-query\n")
	b.WriteString("  nameserver:\n")
	b.WriteString("    - 223.5.5.5\n")
	b.WriteString("    - 119.29.29.29\n")
	b.WriteString("    - https://dns.alidns.com/dns-query\n")
	b.WriteString("    - https://doh.pub/dns-query\n")
	b.WriteString("    - https://1.1.1.1/dns-query\n")
	b.WriteString("    - tls://8.8.8.8\n")
	var fronts []string
	for _, tunnel := range tunnels {
		if tunnel.Front != "" {
			fronts = append(fronts, tunnel.Front)
		}
	}
	if len(fronts) == 0 {
		return b.String()
	}
	b.WriteString("  nameserver-policy:\n")
	b.WriteString("    \"+.cloudflareclient.com\":\n")
	for _, front := range fronts {
		fmt.Fprintf(&b, "      - \"https://1.1.1.1/dns-query#%s\"\n", front)
	}
	return b.String()
}

// RegistrationConfigYAML renders the bootstrap configuration: the front pool and
// the registration listeners, nothing else. The WARP devices have to exist
// before a tunnel can be rendered, while each registration should already leave
// from a front node's address, so mihomo runs on this file just long enough to
// register and the real config replaces it right after.
func RegistrationConfigYAML(controller string, tunnels []Tunnel, dnsFallback bool, chain ...ChainSpec) []byte {
	return RegistrationConfigYAMLWith(controller, tunnels, dnsFallback, true, FrontSpec{}, chainSpecOf(chain))
}

// RegistrationConfigYAMLWith renders the bootstrap config for the pool the
// operator actually configured: a subscription, hand-written front nodes, or
// both.
func RegistrationConfigYAMLWith(controller string, tunnels []Tunnel, dnsFallback, withSubscription bool, front FrontSpec, spec ChainSpec) []byte {
	// dnsFallback is kept for the callers that decide it (the dependency check
	// and the resolver probe); the registration runtime always carries its own
	// resolver now, which is a superset of the fallback block.
	_ = dnsFallback
	var b strings.Builder
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: warning\n")
	b.WriteString("ipv6: true\n")
	// The registration request is proxied through a front node, so its hostname
	// has to be resolved by that node as well. Resolving it here instead made
	// registration depend on this host's DNS path: a blocked DoH endpoint (or a
	// poisoned answer) failed every front with EOF even though the nodes were
	// healthy. Pinning the DoH server to the front groups keeps the outcome
	// decided by the nodes alone. proxy-server-nameserver stays on the direct
	// path because the node hostnames must resolve before any node can be used.
	b.WriteString(registrationDNSYAML(tunnels))
	controller = strings.TrimPrefix(strings.TrimPrefix(controller, "http://"), "https://")
	// Keep the process cheap and quiet about state it does not own; see cpuLightYAML.
	b.WriteString(cpuLightYAML)
	fmt.Fprintf(&b, "external-controller: %s\n", orDefault(controller, DefaultControllerAddr))
	b.WriteString(proxiesBlockYAML(front.Proxies, spec.Proxies))
	b.WriteString("proxy-providers:\n")
	if withSubscription {
		fmt.Fprintf(&b, "  %s:\n", SubscriptionProvider)
		b.WriteString("    type: file\n")
		b.WriteString("    path: ./front.yaml\n")
		if spec.Enabled {
			b.WriteString("    override:\n")
			fmt.Fprintf(&b, "      dialer-proxy: %s\n", spec.GroupName())
		}
	}
	if spec.Enabled && !spec.ProxiesOnly {
		fmt.Fprintf(&b, "  %s:\n", spec.ProviderName())
		b.WriteString("    type: file\n")
		b.WriteString("    path: ./chain.yaml\n")
	}
	b.WriteString("proxy-groups:\n")
	if spec.Enabled {
		fmt.Fprintf(&b, "  - name: %s\n", spec.GroupName())
		b.WriteString("    type: url-test\n")
		b.WriteString(chainGroupUse(spec))
		b.WriteString(chainGroupProxies(spec))
		fmt.Fprintf(&b, "    url: %s\n", spec.TargetURL())
		b.WriteString("    interval: 600\n")
		b.WriteString("    tolerance: 100\n")
		b.WriteString("    lazy: true\n")
	}
	if withSubscription || front.On() {
		for _, tunnel := range tunnels {
			if tunnel.Front == "" {
				continue
			}
			fmt.Fprintf(&b, "  - name: %s\n", tunnel.Front)
			b.WriteString("    type: url-test\n")
			if withSubscription {
				fmt.Fprintf(&b, "    use: [%s]\n", SubscriptionProvider)
				if filter := tunnelFilter(tunnel); filter != "" {
					fmt.Fprintf(&b, "    filter: '%s'\n", escapeSingleQuoted(filter))
				}
			}
			b.WriteString(front.groupProxies())
			fmt.Fprintf(&b, "    url: %s\n", FrontHealthURL)
			fmt.Fprintf(&b, "    interval: %d\n", frontGroupInterval(tunnel, DefaultProbeIntervalSeconds))
			b.WriteString("    tolerance: 50\n")
			b.WriteString("    lazy: true\n")
		}
		// Same members as the front group above, but a selector the supervisor
		// moves before every registration, so the bootstrap runtime walks the
		// pool too instead of always dialing one node.
		for _, tunnel := range tunnels {
			if tunnel.Front == "" {
				continue
			}
			fmt.Fprintf(&b, "  - name: %s\n", RegPickGroupFor(tunnel.Index))
			b.WriteString("    type: select\n")
			if withSubscription {
				fmt.Fprintf(&b, "    use: [%s]\n", SubscriptionProvider)
				if filter := tunnelFilter(tunnel); filter != "" {
					fmt.Fprintf(&b, "    filter: '%s'\n", escapeSingleQuoted(filter))
				}
			}
			b.WriteString(front.groupProxies())
		}
	}
	b.WriteString("listeners:\n")
	for _, tunnel := range tunnels {
		if tunnel.Front == "" || (!withSubscription && !front.On()) {
			continue
		}
		host, port, ok := strings.Cut(tunnel.regListener(), ":")
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "  - name: %s\n", regListenerName(tunnel.Index))
		b.WriteString("    type: mixed\n")
		fmt.Fprintf(&b, "    listen: %s\n", host)
		fmt.Fprintf(&b, "    port: %s\n", port)
		fmt.Fprintf(&b, "    proxy: %s\n", RegPickGroupFor(tunnel.Index))
	}
	b.WriteString("rules:\n")
	b.WriteString("  - MATCH,DIRECT\n")
	return []byte(b.String())
}

// FallbackConfigYAML renders the degraded configuration mihomo runs when the
// real one cannot be loaded: the same listeners, but every one of them pointed
// at DIRECT. The gateway keeps serving (from this host's address, without WARP)
// instead of losing every tunnel because one rendered file was rejected.
func FallbackConfigYAML(controller string, tunnels []Tunnel) []byte {
	var b strings.Builder
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: warning\n")
	b.WriteString("ipv6: true\n")
	controller = strings.TrimPrefix(strings.TrimPrefix(controller, "http://"), "https://")
	// Keep the process cheap and quiet about state it does not own; see cpuLightYAML.
	b.WriteString(cpuLightYAML)
	fmt.Fprintf(&b, "external-controller: %s\n", orDefault(controller, DefaultControllerAddr))
	b.WriteString("listeners:\n")
	for _, tunnel := range tunnels {
		host, port, ok := strings.Cut(tunnel.Listener, ":")
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "  - name: tunnel-%d\n", tunnel.Index)
		b.WriteString("    type: mixed\n")
		fmt.Fprintf(&b, "    listen: %s\n", host)
		fmt.Fprintf(&b, "    port: %s\n", port)
		b.WriteString("    proxy: DIRECT\n")
	}
	b.WriteString("rules:\n")
	b.WriteString("  - MATCH,DIRECT\n")
	return []byte(b.String())
}

// stripPEM removes PEM armour lines: mihomo wants the bare base64 key material.
func stripPEM(value string) string {
	lines := strings.Split(value, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(line, "-----") {
			continue
		}
		kept = append(kept, strings.TrimSpace(line))
	}
	return strings.TrimSpace(strings.Join(kept, ""))
}

// tunnelFilter is the regex a tunnel's front group uses: the allocator's filter
// when it placed the tunnel, otherwise the plain region filter.
func tunnelFilter(tunnel Tunnel) string {
	if strings.TrimSpace(tunnel.Filter) != "" {
		return tunnel.Filter
	}
	return RegionFilter(tunnel.Region)
}

// escapeSingleQuoted makes a value safe inside a single-quoted YAML scalar: in
// YAML, a literal quote inside such a scalar is written twice.
func escapeSingleQuoted(value string) string {
	return strings.ReplaceAll(value, "'", "''")
}

// quoteYAML double-quotes one scalar. A server address may carry a colon, a
// password may carry a hash and a name may carry a comma, and any of those
// breaks the unquoted form.
func quoteYAML(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + replacer.Replace(value) + `"`
}

// chainProxiesYAML renders the hand-written first hops as top-level static
// proxies. mihomo keeps them in the same namespace as a provider's nodes, so a
// url-test group can list them in proxies: while the subscription's nodes
// arrive through use: — the group's filter only ever applies to those nodes.
func chainProxiesYAML(proxies []ChainProxy) string {
	return proxiesBlockYAML(proxies)
}

// proxiesBlockYAML renders the top-level proxies: section for every hand-written
// entry. Chain first hops and front nodes share that namespace, so they have to
// be merged into one block: a second "proxies:" key would replace the first and
// silently drop half of them.
func proxiesBlockYAML(lists ...[]ChainProxy) string {
	var proxies []ChainProxy
	for _, list := range lists {
		proxies = append(proxies, list...)
	}
	if len(proxies) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("proxies:\n")
	for _, proxy := range proxies {
		fmt.Fprintf(&b, "  - name: %s\n", quoteYAML(proxy.Name))
		fmt.Fprintf(&b, "    type: %s\n", orDefault(proxy.Type, "socks5"))
		fmt.Fprintf(&b, "    server: %s\n", quoteYAML(proxy.Server))
		fmt.Fprintf(&b, "    port: %d\n", proxy.Port)
		if proxy.Username != "" || proxy.Password != "" {
			fmt.Fprintf(&b, "    username: %s\n", quoteYAML(proxy.Username))
			fmt.Fprintf(&b, "    password: %s\n", quoteYAML(proxy.Password))
		}
		if proxy.TLS {
			b.WriteString("    tls: true\n")
		}
	}
	return b.String()
}

// chainGroupProxies is the proxies: line of one chain group, empty when the
// chain carries no hand-written member.
func chainGroupProxies(spec ChainSpec) string {
	if len(spec.Proxies) == 0 {
		return ""
	}
	names := make([]string, 0, len(spec.Proxies))
	for _, proxy := range spec.Proxies {
		names = append(names, quoteYAML(proxy.Name))
	}
	return "    proxies: [" + strings.Join(names, ", ") + "]\n"
}

// chainGroupUse is the use: line of one chain group, empty when the chain has
// no subscription to point at.
func chainGroupUse(spec ChainSpec) string {
	if spec.ProxiesOnly {
		return ""
	}
	return fmt.Sprintf("    use: [%s]\n", spec.ProviderName())
}

func orDefault(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
