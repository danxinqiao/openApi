package mihomo

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"opencode2api/internal/bootstrap"
)

// Supervisor owns everything mihomo-related so the operator never edits a
// mihomo file: it registers the WARP devices, renders a config, runs the
// process, keeps the subscription provider fed and reports each tunnel's
// public egress address.
type Supervisor struct {
	opts   Options
	logger *slog.Logger

	reg   *Registrar
	store *accountStore
	http  *http.Client
	// api talks to the mihomo controller; the egress loop uses it to re-test a
	// front group whose node went dark.
	api *Client
	// speed is how much slower this host is than the reference core; probe
	// deadlines and the rebuild threshold grow with it, so a weak NAS CPU is
	// not punished for answering slowly.
	speed float64

	mu sync.Mutex
	// bootMu serialises boot: it is reachable from the watchdog, the runtime
	// controls and the gateway retry loop, and concurrent boots reap each
	// other's freshly spawned child.
	bootMu  sync.Mutex
	cmd     *exec.Cmd
	tunnels []Tunnel
	egress  map[string]Egress
	// status is the identifier the request pool is scanned on, and the reason it
	// was set. A slot with no entry falls back to what the egress table says, so
	// the pool works from the first second of a boot.
	status map[string]slotState
	// roleObserver is told about every role change so the gateway can switch that
	// listener in or out of its route table without rebuilding anything.
	roleObserver func(provider string, request bool)
	// repairing marks the standby slots a repair pass is walking right now, and
	// repairedAt is when the last one started: a repair spends a front walk and
	// sometimes an enrolment, so two passes must not run on one slot.
	repairing  map[string]bool
	repairedAt map[string]time.Time
	// repairBackoff is when a slot's repair last failed, which holds it for the
	// longer failure window instead of the per-scan one.
	repairBackoff map[string]time.Time
	// starved is the last request-pool shortfall that was logged, so the warning
	// fires once per new shortfall instead of every scan.
	starved int
	// probeAsync measures one tunnel in the background after it changed pools.
	// Production leaves it nil and the supervisor probes through the tunnel's
	// listener; tests replace it so a role change costs no dial.
	probeAsync func(ctx context.Context, tunnel Tunnel)
	// sessionTestHook and walkFrontsHook are the test seams for the standby
	// rebuild ladder: production talks to the upstream and to the controller.
	sessionTestHook  func(ctx context.Context, tunnel Tunnel) SlotStatus
	sessionTestSlots chan struct{}
	walkFrontsHook   func(ctx context.Context, tunnel Tunnel, oldIP string, budget int) bool
	// exitPool remembers today's exit addresses and the ones already retired, so
	// a rebuild that lands on a condemned address is rebuilt again at its first
	// answer instead of serving traffic from a dead exit until the probes fail.
	exitPool *exitPool
	// exitReplayInflight keeps one retired-exit rebuild per tunnel in flight; the
	// probe loop can observe the same bad address on several rounds.
	exitReplayInflight map[string]bool
	// frontPickMu guards frontCursor, which walks each registration selector one
	// node per registration. Held apart from mu because the picker also talks to
	// the controller, and the probe loop must not wait behind an HTTP call.
	frontPickMu sync.Mutex
	frontCursor map[string]int
	// frontTurn holds the smooth weighted-round-robin credit of each group
	// member: a rotation adds every member's weight and spends the winner's
	// credit, so a fast node takes more turns and a slow one still gets its own.
	// frontBans records when a node answered a rate limit, which decays its
	// weight so a node that just failed waits behind the others.
	frontTurn map[string]map[string]float64
	frontBans map[string][]time.Time
	// exitPrefixAttempts counts, per provider, the rebuilds spent on blocked
	// /64s since the device last came up on a clean address. It is what turns
	// "this range keeps coming back" into "move the tunnel elsewhere".
	exitPrefixAttempts map[string]int
	// prefixBlock, prefixRetry and regionSpread are the Options knobs resolved
	// once at construction: the probe loop reads them for every answer, and
	// re-reading the config there would put a field lookup on the hot path.
	prefixBlock  bool
	prefixRetry  int
	regionSpread bool
	// exitRotateMu guards exitRotateCursor, which walks the request pool when
	// the optional exit cycling is on so every tunnel takes its turn at a fresh
	// node of its own region.
	exitRotateMu     sync.Mutex
	exitRotateCursor int
	// exitRotatedAt remembers when each provider last took its exit-rotation
	// turn: the weighted picker serves whoever has waited longest, so the pool
	// cycles at its own pace instead of following one global cursor.
	exitRotatedAt map[string]time.Time
	// egressFailures counts consecutive failed probes per provider: it drives
	// the retry backoff and, once the count crosses egressRebuildAfter, a
	// replacement WARP device.
	egressFailures map[string]int
	// probeRound and probeRoundAt drive the chained warm-up ramp: round counts
	// the scheduled sweeps since startup or the last subscription refresh.
	probeRound   int
	probeRoundAt time.Time
	// groupProbeAt bounds whole-group health checks per front group.
	groupProbeAt map[string]time.Time
	// regionDelays is the measured round-trip per region code, kept from the
	// exit probes. It only ever breaks ties between pools of similar size: the
	// allocation weights regions by node count, and latency discounts that by at
	// most half.
	regionDelays map[string]time.Duration
	sub          *Subscriber
	// chainSub feeds the first hop the front nodes dial through; nil when the
	// chain is off.
	chainSub *Subscriber
	running  bool
	// exited wakes the watchdog when the child dies on its own; an intentional
	// stop clears cmd first and stays silent.
	exited chan struct{}
	// stopped records an operator stop, restarts counts recoveries, and the
	// remaining fields are what the UI shows when tunnels misbehave.
	stopped   bool
	restarts  int
	lastExit  string
	lastError string
	configOK  bool
	degraded  bool
	startedAt time.Time
	// regionStats caches the per-region node statistics the UI shows; the
	// monitor poll would otherwise re-read the node list and query the
	// controller every few seconds.
	regionStats   []RegionStat
	regionStatsAt time.Time
	// regionAlive is the last successful per-region alive count from the
	// controller. The monitor shows it again when a poll times out, so a busy
	// mihomo does not make the whole table flash to zero.
	regionAlive map[string]int
	// deprecated records the front nodes retired for failing real traffic. It
	// is the "already dropped, do not drop again" ledger, and its timestamps
	// bound how many nodes one hour may retire.
	deprecateMu sync.Mutex
	deprecated  map[string]time.Time
	// dnsFallback records whether the generated config carries mihomo's own
	// resolver. It flips once, from the fallback path, and stays on: the host
	// resolver does not start answering AAAA later in the same run.
	dnsFallback bool
	// frontHosts maps a tunnel provider to the host (an IP or a domain) of the
	// front node its group currently dials, and frontHostsAt when that map was
	// last read. It has its own lock because filling it calls the controller
	// while the snapshot below only ever reads it.
	pendingAnnounce map[string]pendingAnnounce
	// exitLimitMu guards exitLimitStrikes: how often each exit address met an
	// upstream rate limit inside exitLimitWindow. Two hits condemn the address.
	exitLimitMu      sync.Mutex
	exitLimitStrikes map[string]exitLimitStrike
	// fastFrontTurn walks the quickest few nodes of a front group in turn. The
	// short-pool path used to pin the single lowest-latency node for every
	// enrolment, and one node keeps handing back the same /64.
	fastFrontTurn map[string]int
	// rebuildMu guards rebuilding: the providers whose device is being replaced
	// right now. It has its own lock because the exit snapshot reads the map
	// while holding s.mu, and the replacement itself runs outside it.
	rebuildMu  sync.Mutex
	rebuilding map[string]time.Time
	// standbyEnrol registers the device a spent standby slot restarts its walk
	// on. Production leaves it nil and the slot enrols through the front pool;
	// the tests set it so the recovery loop runs without a Cloudflare account.
	standbyEnrol func(ctx context.Context, tunnels []Tunnel, index int) (Account, error)
	// standbyProbes records when a standby device was last verified live in
	// order to be promoted. A spare that has no verdict yet is checked on the
	// spot instead of being skipped, and this map keeps one pass from doing it
	// over and over while the slot is still being created.
	standbyProbes map[string]time.Time
	// standbyVerify is the test hook for that live check; production probes the
	// tunnel through its own listener.
	standbyVerify func(ctx context.Context, tunnel Tunnel) Egress
	// standbyRecover is the test hook for the slot that hands its device over.
	// Production parks the dropped device and walks fronts in the background;
	// tests run it in place so nothing keeps writing once they return.
	standbyRecover func(ctx context.Context, provider string, retired Account, haveRetired bool)
	// promoting holds the request slots with a promotion in flight, so two
	// callers cannot swap the same pair of devices twice in one millisecond.
	promoting map[string]bool
	// promotedAt records when a spare last landed in a request slot; a slot that
	// fails again inside promotionGrace is left to the front ladder instead of
	// being handed another device.
	promotedAt map[string]time.Time
	// replayAt records when a slot last replaced its device for a blocked exit,
	// so one bad draw cannot turn into a rebuild per second.
	replayAt     map[string]time.Time
	frontHostMu  sync.Mutex
	frontHosts   map[string]string
	frontHostsAt time.Time
}

// Options is the handful of values the UI actually sets; everything else is
// derived inside the supervisor.
type Options struct {
	// DataDir holds the generated config, providers and registered accounts.
	DataDir string
	// Controller is the mihomo API address the gateway talks to.
	Controller string
	// Secret authenticates the API, empty when mihomo runs on loopback only.
	Secret string
	// TunnelCount is how many WARP tunnels to run, request pool and standby.
	TunnelCount int
	// RequestCount is how many of them serve gateway traffic. The remainder is
	// the standby pool: it is registered, dialled and probed like the others,
	// but never receives load balancing, so the request pool always stays at
	// the configured size. Zero means every tunnel serves requests.
	RequestCount int
	// MemoryLimitMB, when positive, sets the mihomo child's GOMEMLIMIT in MiB
	// instead of letting it inherit the gateway's value. The gateway and mihomo
	// share one cgroup, so each process needs its own heap target.
	MemoryLimitMB int
	// SessionTestURL is where a retired tunnel is tested before it is rebuilt.
	// It has to be the upstream the free tier rate limits by exit address, not a
	// trace endpoint: only that answer can tell a 429 from a working exit.
	SessionTestURL string
	// SessionTestModel is the model that test asks for. It is the first model the
	// deployment rotates through, so the test measures the same lane as traffic.
	SessionTestModel string
	// SessionTest runs one real session request through a tunnel and reports
	// whether its exit still works. The gateway installs it because only the
	// gateway knows how to shape a request the metered lane accepts; the
	// supervisor's own bare request is only a fallback.
	SessionTest func(ctx context.Context, tunnel Tunnel) SlotStatus
	// RoleObserver is told when a tunnel changes pools. The gateway uses it to
	// switch that listener in or out of its route table; the listener, the
	// device and the front group of the tunnel itself are never touched.
	RoleObserver func(provider string, request bool)
	// SubscriptionURL supplies the front nodes; empty registers and dials from
	// this host.
	SubscriptionURL string
	// SubscriptionProxy is prepended to a GitHub-hosted subscription URL when
	// the host cannot reach GitHub; the direct URL remains the fallback.
	SubscriptionProxy string
	// ChainSubscriptionURL is the optional first hop: every front node is
	// dialled through it. Empty dials the front nodes from this host, which is
	// what a domestic line cannot do for most public nodes.
	ChainSubscriptionURL string
	// ChainProvider names the provider the chain download feeds; empty uses
	// the default (chain).
	ChainProvider string
	// FrontProxies are hand-written front nodes: socks5 or http relays that the
	// subscription's node list cannot supply. They join every front group, and a
	// pool built only from them needs no subscription at all.
	FrontProxies []ChainProxy
	// ChainProxies are the first hops the operator typed by hand (socks5 or
	// http, optionally authenticated). They join the chain groups next to the
	// subscription's nodes and are enough on their own: a chain built only
	// from these carries no subscription and no provider file.
	ChainProxies []ChainProxy
	// Binary overrides mihomo discovery, mainly for tests.
	Binary string
	// BasePort is the first derived SOCKS listener port; zero uses the default.
	BasePort int
	// HealthTarget is what provider health checks measure.
	HealthTarget string
	// DNSFallback lets the supervisor fall back to mihomo's own resolver when
	// the host's resolver cannot answer AAAA, which is what an IPv6-only masque
	// exit needs for every domain target. The fallback is tried once at bring-up
	// (by asking the host resolver for AAAA) and once more if every tunnel's
	// exit probe fails while the host resolver is still in use. Zero value keeps
	// the generated config untouched, so a deployment that already manages
	// mihomo's resolver stays as it is.
	DNSFallback bool
	// DNSFallbackAlways renders the fallback resolver even when the host
	// resolver does answer AAAA (config: dns_fallback "always"). A host with no
	// working IPv6 egress needs it: the AAAA it returns is unreachable through
	// the IPv6-only masque exit, so every domain target fails at dial time.
	DNSFallbackAlways bool
	// BringUpInterval spaces out the memory-heavy steps (device registration,
	// mihomo config swaps). Zero uses defaultBringUpInterval and a negative
	// value disables the spacing, which the tests use to stay fast.
	BringUpInterval time.Duration
	// ExitPrefixBlock compares a fresh exit with the /64s the pool condemned, so
	// a neighbour of a limited address is rejected before it serves traffic.
	// The upstream rate limit is counted per /64; the exact-address check the
	// pool always did is kept either way.
	ExitPrefixBlock bool
	// ExitPrefixRetry caps the rebuilds one tunnel spends on blocked /64s
	// before it is moved to another front node and region. Zero uses
	// defaultExitPrefixRetry.
	ExitPrefixRetry int
	// ProbeTimeout is the budget of one exit probe attempt. Zero keeps the
	// built-in default; slow hosts scale it up, never below the configured value.
	ProbeTimeout time.Duration
	// FrontRetry is how many front nodes a tunnel rotates through — dropping its
	// connection each time — before its WARP device is replaced. The exit is
	// drawn per connection, so a reconnect through another node usually lands on
	// a different /64, which is much cheaper than a device registration. Zero
	// uses defaultFrontRetry, a negative value leaves the device alone.
	FrontRetry int
	// FrontRegisterAttempts is how many front nodes one device enrolment may
	// try. Getting an exit address back is the proof the node is alive, so a
	// node that times out is dropped immediately and the next one takes the
	// attempt. Zero uses defaultFrontRegisterAttempts.
	FrontRegisterAttempts int
	// ExitRotateInterval re-registers one tunnel at a time on a fresh node of
	// its own region, so a tunnel cycles through that region's address bucket
	// instead of staying on the exit it drew first. Zero leaves them alone.
	ExitRotateInterval time.Duration
	// RegisterRegionSpread makes registration pick front nodes inside the
	// tunnel's own region bucket before it falls back to the whole pool.
	RegisterRegionSpread bool
}

// traceHostIPv6 is Cloudflare's IPv6 trace endpoint: WARP exits are IPv6-only
// here, so both the egress check and the reported address stay on that family.
const (
	traceHostIPv6   = "2606:4700:4700::1111"
	traceServerName = "one.one.one.one"
)

// Egress probing cadence. A tunnel that answered is only useful as a reference,
// so it is re-read slowly; a tunnel that failed is retried sooner because the
// first probe often races the MASQUE handshake.
const (
	egressHealthyInterval = 90 * time.Second
	// egressFailedInterval keeps a failing exit on a short leash: three failed
	// probes have to elapse before a device is replaced, and a dead tunnel that
	// waits a minute between probes leaves the pool short for minutes.
	egressFailedInterval = 20 * time.Second
	// egressProbeWorkers caps concurrent exit probes, which is what bounds how
	// many front-region health checks mihomo runs at once.
	egressProbeWorkers = 2
	// groupProbeInterval is the shortest gap between two whole-group health
	// checks on one front group. Each sweep probes every node of that region.
	groupProbeInterval = 2 * time.Minute
	// egressChainedInterval replaces both probe cadences when the chain is on:
	// every probe travels through the first hop, and the Cloudflare accounts
	// behind it are rate limited per day, so a 90s sweep of the whole pool would
	// burn that allowance on measurements alone.
	egressChainedInterval = 30 * time.Minute
	// chainedProbeWarmup* are the tighter early rounds: right after startup or a
	// subscription refresh the pool is unproven, and a stale exit table costs
	// more than the requests it saves.
	chainedProbeWarmup1 = 5 * time.Minute
	chainedProbeWarmup2 = 10 * time.Minute
	chainedProbeWarmup3 = 20 * time.Minute
	egressTick          = 15 * time.Second
	// standbyProbeFactor is how much rarer a standby slot is measured than a
	// request tunnel. A probe is a full MASQUE handshake through mihomo, and two
	// thirds of a 3x pool is standby: on a single core those probes are the
	// largest CPU cost the pool pays for a verdict nobody reads, until the slot is
	// promoted and the promotion re-checks it anyway.
	standbyProbeFactor = 4
	// standbyMaxAge is the floor for how old a standby verdict may be and still be worth
	// re-checking instead of ignoring: past it the slot is treated as unmeasured
	// and another candidate is preferred.
	standbyMaxAge = 20 * time.Minute
	// standbyProbeCooldown keeps one unmeasured spare from being probed on every
	// pass while it is still being created.
	standbyProbeCooldown = 45 * time.Second
	// replayCooldown keeps one slot from replacing its device twice in a row.
	// A replacement that lands on a retired block was rebuilt again within the
	// same second, which burned the day's registrations in minute-long bursts
	// while the row still read "creating".
	replayCooldown = 60 * time.Second
	// promotionProbeTimeout caps the probe a promotion runs on a stale standby
	// verdict. The pool keeps serving from other slots meanwhile, so a slow answer
	// is not worth the whole probe budget.
	promotionProbeTimeout = 10 * time.Second
	// egressRebuildAfter is how many consecutive failed probes make an exit
	// count as dead rather than cold: at that point the tunnel is repointed at
	// another front group and, only if that fails too, given a new device.
	// Slow hosts get more strikes, see Supervisor.rebuildAfter.
	egressRebuildAfter = 2
	// defaultFrontRetry is how many front nodes one exit acquisition walks before
	// the device is re-registered: the same five the gateway walks for a rate
	// limit. A standby slot spends them from the side of the pool that carries no
	// requests, so the walk is invisible to clients.
	defaultFrontRetry = 5
	// defaultFrontRegisterAttempts is how many front nodes one enrolment may
	// try before the pool counts as exhausted. Walking a dead pool costs one
	// short timeout per node, so the walks are bounded while still covering
	// more nodes than the historical three.
	defaultFrontRegisterAttempts = 6
	// defaultExitPrefixRetry is how many rebuilds one tunnel spends on blocked
	// /64s before the range is treated as exhausted for that route and the
	// tunnel is moved to another front node and region. Two rebuilds can land in
	// the same /64 by chance; a third one means the range, not the device, is
	// what the pool keeps handing back.
	defaultExitPrefixRetry = 3
	// egressProbeTimeout is the deadline for one exit probe round on the
	// reference core; slow hosts get it scaled by their measured speed.
	egressProbeTimeout = 20 * time.Second
	// maxFrontRepinAttempts bounds how many other front groups a dead tunnel
	// tries before its WARP device is blamed.
	maxFrontRepinAttempts = 3
	// egressUnhealthyInterval is the longest a condemned tunnel may wait for its
	// next probe. The gauge is what the operator reads and what the recovery
	// logic acts on, so a tunnel that answers again must not stay marked dead for
	// the backoff ladder's ten minutes.
	egressUnhealthyInterval = time.Minute
	// egressMaxBackoff caps the retry delay of a tunnel that keeps failing, so a
	// dead exit is not dialled dozens of times a minute while it waits.
	egressMaxBackoff = 10 * time.Minute
)

// traceTarget is one way to ask Cloudflare what address it sees for a tunnel.
type traceTarget struct {
	// Addr is dialled through the tunnel, so the name is resolved inside it
	// and the request travels the same family the exit carries.
	Addr string
	// ServerName is the TLS name and the Host header of the request.
	ServerName string
	// Path is the trace path on that host.
	Path string
}

// traceRootCAs lets tests trust a local trace server. Production leaves it nil
// and the system roots are used.
var traceRootCAs *x509.CertPool

// traceTargets is the ordered list an exit is verified against, one per
// attempt. Every entry reports the WARP address in ip=, but the 1.1.1.1-style
// IPv6 trace address is routinely closed mid-handshake on free WARP devices and
// comes back as EOF. That EOF used to condemn healthy tunnels, which sent them
// into a repin/rebuild loop; it is now only the last resort, after the ordinary
// Cloudflare hostnames that answer reliably through the same tunnels.
var traceTargets = []traceTarget{
	{Addr: "www.cloudflare.com:443", ServerName: "www.cloudflare.com", Path: "/cdn-cgi/trace"},
	{Addr: "cloudflare.com:443", ServerName: "cloudflare.com", Path: "/cdn-cgi/trace"},
	{Addr: net.JoinHostPort(traceHostIPv6, "443"), ServerName: traceServerName, Path: "/cdn-cgi/trace"},
}

// chainedProbeInterval ramps a chained host from a quick warm-up to its steady
// cadence: one round right after startup, then one after 5 minutes, two after
// 10, three after 20, and half-hourly from then on. A subscription refresh
// restarts the ramp.
func chainedProbeInterval(round int) time.Duration {
	switch {
	case round <= 1:
		return chainedProbeWarmup1
	case round <= 3:
		return chainedProbeWarmup2
	case round <= 6:
		return chainedProbeWarmup3
	default:
		return egressChainedInterval
	}
}

// Egress is one tunnel's observed public exit.
type Egress struct {
	Provider string `json:"provider"`
	Listener string `json:"listener"`
	// IPv6 is the address WARP assigned this tunnel at registration. It is known
	// as soon as the device exists, before the first probe, so the overview can
	// show the address the tunnel was created with.
	IPv6      string    `json:"ipv6,omitempty"`
	IP        string    `json:"ip,omitempty"`
	COLO      string    `json:"colo,omitempty"`
	Warp      bool      `json:"warp,omitempty"`
	LatencyMS int64     `json:"latency_ms,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitempty"`
	Error     string    `json:"error,omitempty"`
	// Prefix is the /64 the exit address belongs to: the block the upstream
	// counts rate limits against, and the only unit the pool condems.
	Prefix string `json:"prefix,omitempty"`
	// Blocked carries the pool's reason when the address or its /64 is retired,
	// so the overview marks a row that is already being replaced.
	Blocked string `json:"blocked,omitempty"`
	// LimitStrikes is how many rate limits this exit address has met inside the
	// window: the countdown to the pool condemning it. It is shown so an
	// operator can see a tunnel one hit away from being replaced.
	LimitStrikes int `json:"limit_strikes,omitempty"`
	// Rebuilding says the device behind this tunnel is being replaced right
	// now, which is why the tunnel has no route at this moment.
	Rebuilding bool `json:"rebuilding,omitempty"`
	// Front is the host (an IP or a domain) of the front node this tunnel is
	// currently dialled through, read from the pool in use. The device address
	// above only says what WARP assigned the tunnel; this says which node
	// actually carries it, which is what an operator needs to see.
	Front string `json:"front,omitempty"`
	// Standby marks a slot that is not carrying traffic right now: it holds a
	// warm device so a rate-limited request slot can be replaced in a second.
	// The overview has to tell the two roles apart, otherwise a full standby
	// pool reads as idle tunnels that do nothing.
	Standby bool `json:"standby,omitempty"`
	// Stale marks a standby verdict that is older than the cadence refreshing it.
	// Standby slots are measured a quarter as often as request tunnels, so this
	// is the normal case rather than a fault -- but the console must not read a
	// half-hour-old address as "ready to hand over", which is what made the
	// request pool's gaps look like the spare pool's fault. The promotion path
	// re-probes the device before it is used either way.
	Stale bool `json:"stale,omitempty"`
	// Role and Status are the identifiers the pool is scanned on. Role says
	// whether the tunnel is in the request pool or waiting in the standby pool;
	// Status says whether it may carry traffic (ready) and, when it may not,
	// why. Every other field above is a measurement behind that verdict.
	Role   string `json:"role,omitempty"`
	Status string `json:"status,omitempty"`
}

// NewSupervisor validates options and prepares the controller client. It does
// not start anything; Start does the work.
func NewSupervisor(opts Options, logger *slog.Logger) (*Supervisor, error) {
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, errors.New("mihomo supervisor needs a data directory")
	}
	if opts.TunnelCount <= 0 {
		opts.TunnelCount = DefaultTunnelCount
	}
	if opts.TunnelCount > MaxTunnelCount {
		opts.TunnelCount = MaxTunnelCount
	}
	if opts.RequestCount <= 0 || opts.RequestCount > opts.TunnelCount {
		opts.RequestCount = opts.TunnelCount
	}
	if strings.TrimSpace(opts.Controller) == "" {
		opts.Controller = DefaultControllerAddr
	}
	if strings.TrimSpace(opts.HealthTarget) == "" {
		opts.HealthTarget = SubscriptionHealthURL
	}
	if opts.ExitPrefixRetry <= 0 {
		opts.ExitPrefixRetry = defaultExitPrefixRetry
	}
	if logger == nil {
		logger = slog.Default()
	}
	// Every generated file lives under DataDir, and the store and subscriber
	// paths are derived from it below, so it is settled before they are built.
	opts.DataDir = resolveDataDir(opts.DataDir, logger)
	controller := opts.Controller
	if !strings.Contains(controller, "://") {
		controller = "http://" + controller
	}
	client, err := New(controller, opts.Secret, 5*time.Second)
	if err != nil {
		return nil, err
	}
	s := &Supervisor{
		opts:               opts,
		logger:             logger,
		reg:                NewRegistrar(nil),
		store:              &accountStore{dir: filepath.Join(opts.DataDir, "accounts")},
		http:               &http.Client{Timeout: 20 * time.Second},
		api:                client,
		speed:              hostSpeedFactor(),
		sessionTestSlots:   make(chan struct{}, sessionTestConcurrency),
		egress:             map[string]Egress{},
		frontCursor:        map[string]int{},
		frontTurn:          map[string]map[string]float64{},
		frontBans:          map[string][]time.Time{},
		exitPrefixAttempts: map[string]int{},
		prefixBlock:        opts.ExitPrefixBlock,
		prefixRetry:        opts.ExitPrefixRetry,
		regionSpread:       opts.RegisterRegionSpread,
		egressFailures:     map[string]int{},
		frontHosts:         map[string]string{},
		pendingAnnounce:    map[string]pendingAnnounce{},
		deprecated:         map[string]time.Time{},
		exited:             make(chan struct{}, 1),
		configOK:           true,
		status:             map[string]slotState{},
		roleObserver:       opts.RoleObserver,
		repairing:          map[string]bool{},
		repairedAt:         map[string]time.Time{},
		tunnels:            make([]Tunnel, 0, opts.TunnelCount),
	}
	if strings.TrimSpace(opts.SubscriptionURL) != "" {
		sub, err := NewSubscriber(SubscriptionSpec{
			URL:            opts.SubscriptionURL,
			Provider:       SubscriptionProvider,
			Path:           filepath.Join(opts.DataDir, "front.yaml"),
			Refresh:        3 * time.Hour,
			HealthInterval: 10 * time.Minute,
			ProbeTimeout:   10 * time.Second,
			Target:         opts.HealthTarget,
			ProxyPrefix:    opts.SubscriptionProxy,
			// The pool is served by front on a plain render and by frontsrc-1..N
			// when chained, so a refresh has to publish through all of them.
			Sync: s.reloadFrontPool,
		}, client)
		if err != nil {
			return nil, err
		}
		sub.SetLogger(logger)
		// A pruned node must leave the published statistics at once; the
		// per-region view is cached, so it is invalidated from here.
		sub.onPrune = s.invalidateRegionStats
		s.sub = sub
	}
	if strings.TrimSpace(opts.ChainSubscriptionURL) != "" {
		provider := opts.ChainProvider
		if strings.TrimSpace(provider) == "" {
			provider = DefaultChainProvider
		}
		chainSub, err := NewSubscriber(SubscriptionSpec{
			URL:      opts.ChainSubscriptionURL,
			Provider: provider,
			Path:     filepath.Join(opts.DataDir, "chain.yaml"),
			// The first hop changes far less often than the front pool, and a
			// refresh re-dials every tunnel behind it, so it moves slower.
			Refresh:        6 * time.Hour,
			HealthInterval: 15 * time.Minute,
			ProbeTimeout:   10 * time.Second,
			Target:         opts.HealthTarget,
			ProxyPrefix:    opts.SubscriptionProxy,
		}, client)
		if err != nil {
			return nil, err
		}
		chainSub.SetLogger(logger)
		s.chainSub = chainSub
	}
	// Built last so a subscriber error above cannot leave its writer goroutine
	// running, and so an early failure can never overwrite the pool on disk.
	s.exitPool = newExitPool(filepath.Join(opts.DataDir, exitPoolFileName), logger)
	return s, nil
}

// chainSpec reports the chain block for the renderer: enabled only when a
// second subscription actually feeds it.
// resolverNeeded reports whether mihomo should resolve through its own block
// instead of the host resolver. A chain implies a line that cannot reach the
// usual foreign resolvers, and every subscription node is named by domain, so
// the chain path carries the block even when the host resolver looks healthy.
func (s *Supervisor) resolverNeeded() bool {
	return s.dnsFallbackActive() || s.chainOn()
}

// chainOn reports whether traffic enters a first hop at all, subscription or
// hand-written proxy. The cadence and DNS decisions below treat both the same:
// either way every front dial leaves through a relay.
func (s *Supervisor) chainOn() bool {
	if s == nil {
		return false
	}
	return s.chainSub != nil || len(s.opts.ChainProxies) > 0
}

// frontSpec is the hand-written side of the front pool.
func (s *Supervisor) frontSpec() FrontSpec {
	if s == nil {
		return FrontSpec{}
	}
	return FrontSpec{Proxies: s.opts.FrontProxies}
}

// assignHandWrittenFronts gives every tunnel a front group when the operator
// configured hand-written front nodes. They carry no region, so the group is
// left unfiltered: filtering only ever applies to a provider's nodes.
func (s *Supervisor) assignHandWrittenFronts(tunnels []Tunnel) {
	if len(s.opts.FrontProxies) == 0 {
		return
	}
	assigned := 0
	for i := range tunnels {
		if tunnels[i].Front != "" {
			continue
		}
		tunnels[i].Front = FrontGroupFor(tunnels[i].Index)
		tunnels[i].Filter = ""
		tunnels[i].Exclude = ""
		assigned++
	}
	if assigned > 0 {
		s.logger.Info("hand-written front nodes assigned to the pool",
			"component", "mihomo", "tunnels", assigned, "proxies", len(s.opts.FrontProxies))
	}
}

func (s *Supervisor) chainSpec() ChainSpec {
	if s == nil || (!s.chainOn() && len(s.opts.ChainProxies) == 0) {
		return ChainSpec{}
	}
	return ChainSpec{
		Enabled:     true,
		Provider:    s.opts.ChainProvider,
		HealthURL:   s.opts.HealthTarget,
		Proxies:     s.opts.ChainProxies,
		ProxiesOnly: s.chainSub == nil,
	}
}

// chainShardCount is how many first-hop subgroups the pool is split into: one
// per four chain nodes, at least two so the split is real, at most six so no
// subgroup ends up with a single node, and never more than there are tunnels.
func (s *Supervisor) chainShardCount(tunnels int) int {
	names := s.chainNodeNames()
	if len(names) == 0 || tunnels <= 0 {
		return 0
	}
	count := len(names) / 4
	if count < 2 {
		count = 2
	}
	if count > 6 {
		count = 6
	}
	if count > tunnels {
		count = tunnels
	}
	return count
}

// chainNodeNames reads the first-hop node names from the provider file.
func (s *Supervisor) chainNodeNames() []string {
	body, err := os.ReadFile(filepath.Join(s.opts.DataDir, "chain.yaml"))
	if err != nil {
		return nil
	}
	return ParseNodeNames(body)
}

// chainSpecFor renders the first-hop spec, split into per-tunnel subgroups when
// the chain is on: a single shared url-test group funnels every front dial
// through one Cloudflare node, which both concentrates the load and turns that
// node into a single point of failure.
func (s *Supervisor) chainSpecFor(tunnels int) ChainSpec {
	spec := s.chainSpec()
	if !spec.Enabled {
		return spec
	}
	count := s.chainShardCount(tunnels)
	names := s.chainNodeNames()
	if count < 2 || len(names) < count {
		return spec
	}
	shards := make([][]string, count)
	for i, name := range names {
		shards[i%count] = append(shards[i%count], name)
	}
	spec.Shards = make([]ChainShard, 0, count)
	for i := 1; i <= count; i++ {
		filter := NamesFilter(shards[i-1])
		if filter == "" {
			return s.chainSpec()
		}
		spec.Shards = append(spec.Shards, ChainShard{Index: i, Filter: filter})
	}
	return spec
}

// ensureFrontShardProviders gives every first-hop subgroup its own copy of the
// front list: mihomo refuses dialer-proxy on a group, so the split has to be a
// provider per subgroup. A hard link keeps the copy in sync with the downloaded
// file without duplicating it on every refresh.
func (s *Supervisor) ensureFrontShardProviders(spec ChainSpec) error {
	if !spec.Sharded() {
		return nil
	}
	source := filepath.Join(s.opts.DataDir, "front.yaml")
	for _, shard := range spec.Shards {
		target := filepath.Join(s.opts.DataDir, FrontProviderForShard(shard.Index)+".yaml")
		if err := linkOrCopyFile(source, target); err != nil {
			return fmt.Errorf("write front shard %s: %w", target, err)
		}
	}
	return nil
}

// linkOrCopyFile prefers a hard link so the copy mirrors the source in place,
// and falls back to a plain copy on filesystems that refuse links.
func linkOrCopyFile(source, target string) error {
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Removing is best effort: a failed link below reports the real error.
		_ = err
	}
	if err := os.Link(source, target); err == nil {
		return nil
	}
	body, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	return os.WriteFile(target, body, 0o600)
}

// frontProviderNames lists the providers that serve the front pool in the
// running render: front on a plain render, frontsrc-1..N when the chain splits
// the pool into per-shard copies.
func (s *Supervisor) frontProviderNames(ctx context.Context) []string {
	names, err := s.api.ProviderNames(ctx)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if name == SubscriptionProvider || strings.HasPrefix(name, frontProviderPrefix) {
			out = append(out, name)
		}
	}
	return out
}

// reloadFrontPool publishes a rewritten pool file to every provider that serves
// it. The atomic write swaps the file for a new inode, which drops the hard
// links the sharded render made for its copies, so those are re-linked first;
// then each provider is reloaded. Reloading only front, as the plain path does,
// either 404s or leaves the tunnels dialling the previous list, which is how a
// manual subscription refresh kept the old pool. It reports whether the render
// still matches the file: a changed first hop needs a whole new configuration
// because providers and groups are created at render time.
func (s *Supervisor) reloadFrontPool(ctx context.Context) error {
	staleRender, err := s.relinkFrontShards()
	if err != nil {
		return err
	}
	names := s.frontProviderNames(ctx)
	if len(names) == 0 {
		names = []string{SubscriptionProvider}
	}
	reloaded := 0
	var firstErr error
	for _, name := range names {
		if err := s.api.RotateProvider(ctx, name); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		reloaded++
	}
	if reloaded == 0 && firstErr != nil {
		return firstErr
	}
	if staleRender {
		s.mu.Lock()
		tunnels := append([]Tunnel(nil), s.tunnels...)
		s.mu.Unlock()
		if err := s.render(ctx, tunnels); err != nil {
			s.logger.Warn("front pool render after refresh failed", "component", "mihomo",
				"event", "front_pool_render_failed", "error", err)
		}
	}
	return nil
}

// relinkFrontShards re-establishes the hard links between the pool file and its
// per-shard copies. It reports whether the existing copy count no longer matches
// what the current first hop calls for.
func (s *Supervisor) relinkFrontShards() (bool, error) {
	entries, err := os.ReadDir(s.opts.DataDir)
	if err != nil {
		return false, err
	}
	source := filepath.Join(s.opts.DataDir, "front.yaml")
	existing := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, frontProviderPrefix) || !strings.HasSuffix(name, ".yaml") {
			continue
		}
		existing++
		if err := linkOrCopyFile(source, filepath.Join(s.opts.DataDir, name)); err != nil {
			return false, fmt.Errorf("refresh front shard %s: %w", name, err)
		}
	}
	if existing == 0 {
		return false, nil
	}
	s.mu.Lock()
	tunnels := len(s.tunnels)
	s.mu.Unlock()
	return existing != s.chainShardCount(tunnels), nil
}

// resolveDataDir returns a writable home for the mihomo state and the generated
// configuration. Two deployments would otherwise lose the whole tunnel stack on
// a path problem: one whose data directory is occupied by a regular file (a host
// that names the mihomo binary after its data directory gets "mkdir mihomo: not
// a directory"), and one whose working tree the platform mounts read-only. The
// fallbacks are a sibling directory, then the temp dir; the requested path is
// reported so the operator can fix it in the config file.
func resolveDataDir(dir string, logger *slog.Logger) string {
	candidates := []string{dir, dir + "-data", filepath.Join(os.TempDir(), "mcode-mihomo")}
	var firstErr error
	for index, candidate := range candidates {
		err := os.MkdirAll(filepath.Join(candidate, "providers"), 0o755)
		if err == nil {
			// mihomo resolves config paths itself and refuses a relative one
			// on its /configs reload ("path is not a absolute path"), which is
			// what silently kept a rebalanced tunnel map from ever going live.
			if absolute, absErr := filepath.Abs(candidate); absErr == nil {
				candidate = absolute
			}
			if index > 0 {
				logger.Warn("mihomo data directory relocated", "component", "mihomo",
					"event", "data_dir_fallback", "requested", dir, "using", candidate,
					"error", firstErr)
			}
			return candidate
		}
		if index == 0 {
			firstErr = err
		}
	}
	// Nothing is writable: return the requested path so the failure surfaces at
	// start with the operator's own value in the message.
	if absolute, absErr := filepath.Abs(dir); absErr == nil {
		return absolute
	}
	return dir
}

// requestCount is the size of the request pool: the tunnels the gateway
// balances traffic over. Everything else in the pool is standby.
func (s *Supervisor) requestCount() int {
	n := s.opts.RequestCount
	if n <= 0 || n > s.opts.TunnelCount {
		return s.opts.TunnelCount
	}
	return n
}

// invalidateRegionStats drops the cached per-region counters so the next poll
// rebuilds them from the provider file.
func (s *Supervisor) invalidateRegionStats() {
	s.mu.Lock()
	s.regionStats = nil
	s.regionStatsAt = time.Time{}
	s.mu.Unlock()
}

// ControllerClient returns the client for the mihomo API this supervisor runs.
func (s *Supervisor) ControllerClient() *Client {
	controller := s.opts.Controller
	if !strings.Contains(controller, "://") {
		controller = "http://" + controller
	}
	client, err := New(controller, s.opts.Secret, 5*time.Second)
	if err != nil {
		return nil
	}
	return client
}

// Listeners returns the loopback SOCKS addresses of the derived tunnels.
func (s *Supervisor) Listeners() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	addresses := make([]string, 0, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		addresses = append(addresses, tunnel.Listener)
	}
	return addresses
}

// Providers maps each listener to its provider so the gateway can rebind a
// route to the tunnel behind it.
func (s *Supervisor) Providers() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	bindings := make(map[string]string, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		bindings["socks5h://"+tunnel.Listener] = tunnel.Provider
	}
	return bindings
}

// EgressSnapshot returns the last observed exit address of every request
// tunnel.
func (s *Supervisor) EgressSnapshot() []Egress {
	return s.egressSnapshot(false)
}

// PoolSnapshot returns every tunnel in the pool, request and standby alike, each
// marked with its role. The gateway balances only over the request slots, so this
// is the view for an operator rather than for routing: the standby slots are the
// reason a rate-limited slot recovers in a second, and they are invisible in
// EgressSnapshot.
func (s *Supervisor) PoolSnapshot() []Egress {
	return s.egressSnapshot(true)
}

// egressSnapshot builds the exit table, optionally including the standby pool.
func (s *Supervisor) egressSnapshot(withStandby bool) []Egress {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := make([]Egress, 0, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		if !tunnel.Active && !withStandby {
			// The standby pool has no listener the gateway balances over, so it
			// has no place in the routing exit table.
			continue
		}
		if egress, ok := s.egress[tunnel.Provider]; ok {
			if egress.IPv6 == "" {
				egress.IPv6 = strings.TrimSuffix(tunnel.Account.IPv6, "/128")
			}
			egress.Front = s.frontHostFor(tunnel.Provider)
			egress.Standby = !tunnel.Active
			s.decorateEgress(&egress)
			list = append(list, egress)
			continue
		}
		egress := Egress{
			Provider: tunnel.Provider,
			Listener: tunnel.Listener,
			IPv6:     strings.TrimSuffix(tunnel.Account.IPv6, "/128"),
			Front:    s.frontHostFor(tunnel.Provider),
			Standby:  !tunnel.Active,
		}
		s.decorateEgress(&egress)
		list = append(list, egress)
	}
	return list
}

// exitLimitStrike is how many rate limits one exit address met inside the window.
type exitLimitStrike struct {
	count int
	at    time.Time
}

const (
	// exitLimitWindow forgets hits that are too old to describe the address
	// serving now.
	exitLimitWindow = 10 * time.Minute
	// exitLimitRetireAfter is the number of hits that condemns an address. One
	// hit is a request the upstream disliked; two on the same address is a
	// verdict on the address.
	exitLimitRetireAfter = 2
	// fastFrontCandidates is how many of the quickest nodes the short-pool path
	// walks before it repeats one.
	fastFrontCandidates = 3
)

// NoteRateLimited counts a rate limit against the exit address a tunnel is seen
// from and reports whether that count retired the address. Two hits on one
// address are a verdict on the address, not on the request, so the address and
// its whole /64 go into the pool as retired at once: the replacement device is
// then refused a sibling address from the same block instead of being handed one
// and burning another five 429s to find out.
func (s *Supervisor) NoteRateLimited(_ context.Context, provider, reason string) bool {
	if s == nil || provider == "" {
		return false
	}
	if reason == "" {
		reason = "http_429"
	}
	// The status identifier is what the request pool acts on: the scan retires
	// the slot within requestScanInterval, and the standby pool supplies the
	// replacement. Nothing here rotates a front or rebuilds a device. It is
	// recorded before the address bookkeeping below, because a slot whose exit
	// has not been observed yet still met the limit and still has to leave.
	s.setStatus(provider, StatusRateLimited, reason)
	if s.exitPool == nil {
		return false
	}
	ip := s.exitIPv6(provider)
	if ip == "" {
		return false
	}
	now := time.Now()
	s.exitLimitMu.Lock()
	if s.exitLimitStrikes == nil {
		s.exitLimitStrikes = map[string]exitLimitStrike{}
	}
	strike, seen := s.exitLimitStrikes[ip]
	if !seen || now.Sub(strike.at) > exitLimitWindow {
		strike = exitLimitStrike{}
	}
	strike.count++
	strike.at = now
	s.exitLimitStrikes[ip] = strike
	hits := strike.count
	if hits < exitLimitRetireAfter {
		s.exitLimitMu.Unlock()
		s.logger.Warn("exit address met a rate limit", "component", "mihomo",
			"event", "exit_limit_strike", "provider", provider, "ipv6", ip,
			"prefix", exitPrefixOf(ip), "hits", hits, "retire_at", exitLimitRetireAfter,
			"reason", reason)
		return false
	}
	delete(s.exitLimitStrikes, ip)
	s.exitLimitMu.Unlock()
	// retire marks the address and, because this reason is a rate limit, its /64.
	marked := s.exitPool.retire(ip, reason)
	s.logger.Warn("exit address retired after repeated rate limits", "component", "mihomo",
		"event", "exit_retired_after_repeat_limit", "provider", provider, "ipv6", ip,
		"prefix", exitPrefixOf(ip), "hits", hits, "reason", reason, "new", marked)
	return true
}

// decorateEgress fills in the /64 an exit belongs to and, when the pool has
// already condemned that address or block, the reason. The overview reads both
// on every poll, so a retirement shows up without waiting for the next rebuild.
func (s *Supervisor) decorateEgress(egress *Egress) {
	address := egress.IP
	if address == "" {
		address = egress.IPv6
	}
	egress.Prefix = exitPrefixOf(address)
	// These two are filled before the pool verdict can short-circuit below: a
	// tunnel being torn down has no usable address left, and that is exactly
	// when the console has to say so.
	egress.LimitStrikes = s.limitStrikesFor(address)
	egress.Rebuilding = s.isRebuilding(egress.Provider)
	status, _ := s.statusOfLocked(egress.Provider)
	// A slot without a public exit address has not been measured yet, so the
	// console reads it as "awaiting probe". The identifier has to say the same
	// thing: a ready label on that row would promise a route no request can
	// take. The device address does not count, which is the same rule
	// recordEgress applies before it calls a slot ready.
	if egress.IP == "" {
		status = StatusCreating
	}
	egress.Status = string(status)
	if egress.Standby {
		egress.Role = "standby"
	} else {
		egress.Role = "request"
	}
	// A standby verdict is only as good as its age. The slot is measured on the
	// stretched cadence, so a spare parked for longer than that is reported as
	// awaiting a fresh check instead of as ready: a ready label has to mean the
	// pool can act on it now, not that it once answered.
	if egress.Standby && !egress.CheckedAt.IsZero() && time.Since(egress.CheckedAt) > s.standbyVerdictCadence() {
		egress.Stale = true
	}
	if s.exitPool == nil || address == "" {
		return
	}
	// Report the mark the gateway itself acts on, so the table never disagrees
	// with the routing decision.
	if reason, blocked := s.exitPool.blocked(address, s.prefixBlock); blocked {
		egress.Blocked = reason
	}
}

// limitStrikesFor reports how many rate limits one exit address met inside the
// window, which is how close it is to being condemned.
func (s *Supervisor) limitStrikesFor(address string) int {
	if s == nil || address == "" {
		return 0
	}
	s.exitLimitMu.Lock()
	defer s.exitLimitMu.Unlock()
	strike, ok := s.exitLimitStrikes[address]
	if !ok || time.Since(strike.at) > exitLimitWindow {
		return 0
	}
	return strike.count
}

// rebuildMarkTTL bounds how long a replacement may stay marked as running. A
// rebuild that dies without unwinding (a panic in a goroutine) must not paint
// the row as forever being torn down.
const rebuildMarkTTL = 5 * time.Minute

// markRebuilding records that a provider's device is being replaced right now,
// or that the replacement finished.
func (s *Supervisor) markRebuilding(provider string, active bool) {
	if s == nil || provider == "" {
		return
	}
	s.rebuildMu.Lock()
	defer s.rebuildMu.Unlock()
	if !active {
		delete(s.rebuilding, provider)
		return
	}
	if s.rebuilding == nil {
		s.rebuilding = map[string]time.Time{}
	}
	s.rebuilding[provider] = time.Now()
}

// isRebuilding reports whether a device replacement is in flight for provider.
func (s *Supervisor) isRebuilding(provider string) bool {
	if s == nil || provider == "" {
		return false
	}
	s.rebuildMu.Lock()
	defer s.rebuildMu.Unlock()
	at, ok := s.rebuilding[provider]
	return ok && time.Since(at) < rebuildMarkTTL
}

// exitIPv6FromEgress reports the address a probe saw at the far end. WARP exits
// are IPv6, so a trace answer with a colon is the exit; anything else (a v4
// fallback) says nothing useful for the tunnel list.
func exitIPv6FromEgress(egress Egress) string {
	ip := strings.TrimSpace(egress.IP)
	if strings.Contains(ip, ":") {
		return ip
	}
	return ""
}

// exitIPv6 is the last observed exit address of a tunnel. The address WARP
// assigned the device is an internal detail: it never appears at the far end, so
// the console only ever shows where traffic actually comes from.
func (s *Supervisor) exitIPv6(provider string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	egress, ok := s.egress[provider]
	if !ok {
		return ""
	}
	return exitIPv6FromEgress(egress)
}

// announceWindow bounds how late an "online" headline may appear. A device that
// only starts answering five minutes after registration is news nobody needs:
// the console already shows the exit table, and a stale headline reads as
// current progress.
const announceWindow = 5 * time.Minute

// pendingAnnounce is a tunnel waiting for its first successful probe, so its
// headline names the address it is seen from instead of the device address WARP
// assigned, which never appears at the far end.
type pendingAnnounce struct {
	index int
	at    time.Time
}

// markTunnelAnnounce defers a tunnel's "online" headline until the exit is known.
func (s *Supervisor) markTunnelAnnounce(index int, provider string) {
	if index <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pendingAnnounce[provider] = pendingAnnounce{index: index, at: time.Now()}
}

// takeTunnelAnnounce returns the waiting headline for a provider, dropping it
// once it has aged past the window. Called with the lock held.
func (s *Supervisor) takeTunnelAnnounce(provider string, now time.Time) (int, bool) {
	pending, ok := s.pendingAnnounce[provider]
	if !ok {
		return 0, false
	}
	delete(s.pendingAnnounce, provider)
	if now.Sub(pending.at) > announceWindow {
		return 0, false
	}
	return pending.index, true
}

// frontHostTick bounds how often the front-node hosts are re-read. The node a
// group dials changes with its url-test interval (ten to thirty minutes) and
// with a repin, so a minute is comfortably fresh and still cheap: one
// controller call per active tunnel per pass.
const frontHostTick = time.Minute

// frontHostFor is the host of the front node a tunnel's group currently dials,
// as last read by frontHostLoop. Empty when the tunnel has no front group or
// the controller has not answered yet.
func (s *Supervisor) frontHostFor(provider string) string {
	s.frontHostMu.Lock()
	defer s.frontHostMu.Unlock()
	return s.frontHosts[provider]
}

// frontHostLoop keeps frontHosts current, which is what the overview shows in
// place of the tunnel's own device address: the assigned address says nothing
// about the route, the node does.
func (s *Supervisor) frontHostLoop(ctx context.Context) {
	s.refreshFrontHosts(ctx)
	ticker := time.NewTicker(frontHostTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.refreshFrontHosts(ctx)
		}
	}
}

// refreshFrontHosts records which node every active tunnel dials and where that
// node lives. The controller reports only the node name, so the host is read
// from the pool file the node was defined in. A group that does not answer
// keeps its last known host rather than blinking to an empty cell.
func (s *Supervisor) refreshFrontHosts(ctx context.Context) {
	if s.api == nil {
		return
	}
	s.mu.Lock()
	due := make([]Tunnel, 0, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		if tunnel.Active && tunnel.Front != "" {
			due = append(due, tunnel)
		}
	}
	s.mu.Unlock()
	if len(due) == 0 {
		return
	}
	hosts := s.frontNodeHosts()
	if len(hosts) == 0 {
		return
	}
	next := make(map[string]string, len(due))
	for _, tunnel := range due {
		callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		node, err := s.api.GroupNow(callCtx, tunnel.Front)
		cancel()
		if err != nil || node == "" {
			continue
		}
		host := hosts[node]
		if host == "" {
			// The pool moved on or the node is not in the file; its name still
			// tells the operator more than an empty cell does.
			host = node
		}
		next[tunnel.Provider] = host
	}
	if len(next) == 0 {
		return
	}
	s.frontHostMu.Lock()
	for provider, host := range next {
		s.frontHosts[provider] = host
	}
	s.frontHostsAt = time.Now()
	s.frontHostMu.Unlock()
}

// frontNodeHosts reads the name-to-host map from the front pool file.
func (s *Supervisor) frontNodeHosts() map[string]string {
	body, err := os.ReadFile(filepath.Join(s.opts.DataDir, "front.yaml"))
	if err != nil {
		return nil
	}
	return ParseNodeHosts(body)
}

// RefreshSubscription forces an immediate download and provider reload. It
// waits briefly for the process to come up, because config edits rebuild the
// runtime and the button can be pressed while the new supervisor is starting.
func (s *Supervisor) RefreshSubscription(ctx context.Context) error {
	if s.sub == nil {
		return errors.New("mihomo: no subscription configured")
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		s.mu.Lock()
		running := s.running
		s.mu.Unlock()
		if running {
			// A fresh subscription means a fresh pool: restart the probe ramp
			// so the new nodes are verified on the short warm-up cadence again.
			s.resetProbeRamp()
			if err := s.sub.Refresh(ctx); err != nil {
				return err
			}
			s.rebalance(ctx)
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("mihomo: tunnels did not start; check the log")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// UpdateSubscriptions re-points the pool downloads and refreshes them in place.
// Changing the address used to go through a whole runtime rebuild, which stopped
// mihomo and reset every tunnel; re-pointing keeps the listeners and their
// sockets alive. It reports whether anything actually changed.
func (s *Supervisor) UpdateSubscriptions(ctx context.Context, frontURL, chainURL string) (bool, error) {
	changed := false
	front := strings.TrimSpace(frontURL)
	// A runtime built without a front link has no downloader to re-point, so the
	// save would answer "applied" while nothing is ever downloaded: report it and
	// let the caller rebuild, which is the only way a downloader gets created.
	if front != "" && s.sub == nil {
		return changed, errors.New("front subscription has no downloader on this runtime")
	}
	if s.sub != nil {
		if front != "" && front != s.sub.URL() {
			s.sub.SetURL(front)
			changed = true
			if err := s.RefreshSubscription(ctx); err != nil {
				return changed, err
			}
		}
	}
	chain := strings.TrimSpace(chainURL)
	if chain != "" && s.chainSub == nil {
		return changed, errors.New("chain subscription has no downloader on this runtime")
	}
	if s.chainSub != nil {
		if url := chain; url != "" && url != s.chainSub.URL() {
			s.chainSub.SetURL(url)
			changed = true
			if err := s.chainSub.Refresh(ctx); err != nil {
				return changed, err
			}
			// A new first hop changes how many shards the render needs, and
			// groups are created at render time.
			s.mu.Lock()
			tunnels := append([]Tunnel(nil), s.tunnels...)
			s.mu.Unlock()
			if err := s.render(ctx, tunnels); err != nil {
				return changed, err
			}
			if client := s.ControllerClient(); client != nil {
				live := filepath.Join(s.opts.DataDir, configFileName)
				if err := client.Reload(ctx, live); err != nil {
					return changed, err
				}
			}
			s.resetProbeRamp()
		}
	}
	return changed, nil
}

// Ready reports whether the tunnel process was started successfully.
func (s *Supervisor) Ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// SubscriptionStatus reports the subscription loop state, nil when unused.
func (s *Supervisor) SubscriptionStatus() *SubscriptionStatus {
	if s.sub == nil {
		return nil
	}
	status := s.sub.Status()
	status.URL = ""
	return &status
}

// Start registers missing accounts, renders the config and runs mihomo. WARP
// accounts are managed here, the way the original project managed its WARP
// pool: the subscription only supplies the front nodes the tunnels dial
// through, it is not a separately managed proxy layer.
func (s *Supervisor) Start(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Join(s.opts.DataDir, "providers"), 0o755); err != nil {
		return fmt.Errorf("prepare mihomo data dir: %w", err)
	}
	// A release ships with the tunnels on and no pool yet. Those tunnels dial WARP
	// from this host until the operator pastes a subscription, so say it once
	// instead of leaving it as a silent difference.
	if s.sub == nil && len(s.opts.FrontProxies) == 0 && s.opts.TunnelCount > 0 {
		s.logger.Warn("mihomo tunnels start without a front pool", "component", "mihomo",
			"event", "subscription_missing", "tunnels", s.opts.TunnelCount,
			"note", "tunnels dial WARP from this host until a subscription is set")
	}
	if err := os.MkdirAll(s.store.dir, 0o700); err != nil {
		return fmt.Errorf("prepare account dir: %w", err)
	}
	// Accounts persist, but only for the host that registered them. A data
	// directory copied from another deployment must not reuse its WARP devices,
	// or both gateways would share the same IPv6 and the same quota.
	reused, err := s.store.bind(false)
	if err != nil {
		return fmt.Errorf("bind warp accounts: %w", err)
	}
	if reused {
		s.logger.Info("warp accounts reused from an earlier run on this host")
	} else {
		s.logger.Info("first run on this host: registering a fresh WARP device per tunnel")
	}
	tunnels := s.tunnelPlaceholders()
	// A host whose resolver answers only A cannot serve an IPv6-only masque
	// exit: every domain target would resolve to an address the exit cannot
	// reach. Ask once for an AAAA record and render the fallback resolver from
	// the start when the answer never comes, so registration and the tunnels
	// both run on a resolver that works.
	if reason := s.dnsFallbackReason(ctx); reason != "" {
		s.enableDNSFallback(reason)
	}
	// The front pool has to be on disk before registration: every device is
	// created from a front node's address, and the region mapping decides which
	// node that is.
	if s.sub != nil {
		if err := s.prefetchSubscription(ctx); err != nil {
			if !s.subscriptionCached() {
				return fmt.Errorf("mihomo subscription: %w", err)
			}
			s.logger.Warn("mihomo subscription download failed, using the cached copy", "error", err)
		} else {
			s.logger.Info("mihomo subscription downloaded")
		}
		s.assignFronts(tunnels)
	}
	// Hand-written front nodes have no region of their own, but they still carry
	// the registration and the front groups the subscription would have supplied.
	s.assignHandWrittenFronts(tunnels)
	// WARP limits registrations per source address, so with a front pool the
	// bootstrap runtime comes up first and every device is created from its
	// region's node. Without a pool there is nothing to route through and the
	// host registers directly, exactly as before.
	registering := false
	if s.missingAccounts(tunnels) && s.countFronts(tunnels) > 0 {
		if err := s.startRegistrationRuntime(ctx, tunnels); err != nil {
			s.logger.Warn("registration listeners unavailable, registering from this host", "error", err)
		} else {
			registering = true
		}
	}
	if err := s.registerTunnels(ctx, tunnels, registering); err != nil {
		return err
	}
	// The tunnel list is published before the config is applied: boot needs it
	// for the degraded fallback, and the watchdog must never see a half-built
	// mapping.
	s.mu.Lock()
	s.tunnels = tunnels
	s.regionStatsAt = time.Time{}
	s.mu.Unlock()
	renderErr := s.render(ctx, tunnels)
	if renderErr != nil {
		s.logger.Error("mihomo config render failed", "error", renderErr)
	}
	if registering {
		// The bootstrap config is still live; swap in the tunnel listeners. When
		// the real config was rejected, serve the tunnel listeners from this host
		// instead of leaving only registration ports behind.
		s.stopProcess()
		if renderErr != nil {
			if err := s.applyConfig(ctx, FallbackConfigYAML(s.opts.Controller, tunnels)); err != nil {
				s.logger.Error("mihomo fallback config rejected", "error", err)
			}
		}
	}
	if err := s.boot(ctx); err != nil {
		return err
	}
	if renderErr != nil {
		s.setDegraded(true)
	}
	if s.sub != nil {
		s.sub.after = s.rebalance
		s.sub.Start(ctx)
		if s.chainSub != nil {
			// The first hop refreshes on its own schedule; its provider reload
			// leaves the tunnels alone, exactly like the front pool's does.
			s.chainSub.Start(ctx)
		}
	}
	go s.egressLoop(ctx)
	go s.frontHostLoop(ctx)
	go s.watch(ctx)
	go s.exitPool.watchDay(ctx)
	go s.exitRotateLoop(ctx)
	go s.poolScanLoop(ctx)
	// Every device gets its own first hop once the controller answers; until then
	// the selector groups stay on the winner their url-test sibling picked.
	go s.pinDistinctFrontsLoop(ctx)
	binary, _ := s.binaryPath()
	s.logger.Info("mihomo tunnels ready", "tunnels", len(tunnels),
		"subscription", s.sub != nil, "binary", binary, "fronts", s.describeFronts(tunnels),
		"registered_via_fronts", registering)
	return nil
}

// assignFronts pins every tunnel to one region bucket and gives it that
// region's own front group, so the pool spreads over countries instead of every
// tunnel racing for the same fastest node.
func (s *Supervisor) assignFronts(tunnels []Tunnel) {
	body, err := os.ReadFile(filepath.Join(s.opts.DataDir, "front.yaml"))
	if err != nil {
		s.logger.Warn("mihomo front node list unreadable", "error", err)
		return
	}
	nodes := ParseNodeNames(body)
	if len(nodes) == 0 {
		s.logger.Warn("mihomo front node list has no names; tunnels dial directly")
		return
	}
	plan := AllocateFrontsWeighted(nodes, len(tunnels), s.regionDelaySnapshot())
	if len(plan) == 0 {
		s.logger.Warn("mihomo front nodes carry no recognisable region; tunnels dial directly", "nodes", len(nodes))
		return
	}
	shardCount := s.chainShardCount(len(tunnels))
	shards := ShardNodes(nodes, plan)
	for i := range tunnels {
		placement := plan[i%len(plan)]
		tunnels[i].Region = placement.Region
		tunnels[i].Filter = placement.Filter
		tunnels[i].Exclude = placement.Exclude
		if owned := shards[i%len(plan)]; len(owned) > 0 {
			// One disjoint slice per tunnel: two tunnels on the same region used
			// to probe the whole bucket twice, which doubled every sweep.
			tunnels[i].Filter = NamesFilter(owned)
			tunnels[i].Exclude = ""
		}
		tunnels[i].Front = FrontGroupFor(tunnels[i].Index)
		tunnels[i].ChainShard = 0
		if shardCount > 0 {
			tunnels[i].ChainShard = i%shardCount + 1
		}
	}
}

// assignFrontsPreserving applies a refreshed node list without disturbing live
// tunnels: a tunnel keeps its region, filter and front group as long as the new
// pool still serves that region, and only a tunnel whose region vanished is
// re-placed. It reports whether any tunnel moved, which is what decides if the
// config has to be reloaded at all.
func (s *Supervisor) assignFrontsPreserving(tunnels []Tunnel) bool {
	body, err := os.ReadFile(filepath.Join(s.opts.DataDir, "front.yaml"))
	if err != nil {
		s.logger.Warn("mihomo front node list unreadable", "error", err)
		return false
	}
	nodes := ParseNodeNames(body)
	if len(nodes) == 0 {
		s.logger.Warn("mihomo front node list has no names; keeping the current assignment")
		return false
	}
	plan := AllocateFrontsWeighted(nodes, len(tunnels), s.regionDelaySnapshot())
	if len(plan) == 0 {
		s.logger.Warn("mihomo front nodes carry no recognisable region; keeping the current assignment", "nodes", len(nodes))
		return false
	}
	shardCount := s.chainShardCount(len(tunnels))
	inUse := make(map[string]struct{}, len(tunnels))
	orphans := make([]int, 0, len(tunnels))
	for i := range tunnels {
		// Availability is decided by the nodes themselves, not by the new
		// allocation: the allocator folds small regions into a mixed bucket
		// when the pool composition shifts, and a tunnel whose region still has
		// nodes must not be re-pinned just because the bucket got renamed.
		if tunnels[i].Front != "" && groupStillServes(tunnels[i], nodes) {
			inUse[tunnels[i].Region.Code] = struct{}{}
			continue
		}
		orphans = append(orphans, i)
	}
	if len(orphans) == 0 {
		return false
	}
	shards := ShardNodes(nodes, plan)
	cursor := 0
	for _, i := range orphans {
		placement := plan[cursor%len(plan)]
		for offset := 0; offset < len(plan); offset++ {
			candidate := plan[(cursor+offset)%len(plan)]
			if _, taken := inUse[candidate.Region.Code]; taken {
				continue
			}
			if !placementServes(candidate, nodes) {
				continue
			}
			placement = candidate
			cursor += offset
			break
		}
		cursor++
		tunnels[i].Region = placement.Region
		tunnels[i].Filter = placement.Filter
		tunnels[i].Exclude = placement.Exclude
		if owned := shards[i%len(plan)]; len(owned) > 0 {
			tunnels[i].Filter = NamesFilter(owned)
			tunnels[i].Exclude = ""
		}
		tunnels[i].Front = FrontGroupFor(tunnels[i].Index)
		tunnels[i].ChainShard = 0
		if shardCount > 0 {
			tunnels[i].ChainShard = i%shardCount + 1
		}
		inUse[placement.Region.Code] = struct{}{}
	}
	s.logger.Info("front reassignment moved only the tunnels whose region disappeared",
		"component", "mihomo", "event", "mihomo_rebalance_partial",
		"moved", len(orphans), "tunnels", len(tunnels))
	return true
}

// groupStillServes reports whether the refreshed pool still holds a node this
// tunnel's front group can dial.
func groupStillServes(tunnel Tunnel, names []string) bool {
	return countFilterMatches(tunnel.Filter, tunnel.Exclude, names) > 0
}

func placementServes(placement Placement, names []string) bool {
	// The placement already carries its compiled selector, so this avoids
	// recompiling the region pattern for every orphan/candidate pair.
	for _, name := range names {
		if placementSelectsName(placement, name) {
			return true
		}
	}
	return false
}

// countFilterMatches counts the nodes a filter/exclude pair selects. Exclude is
// the unknown bucket's complement filter: those groups take every node no
// region claimed. An unparsable filter is treated as matching, so a config this
// code cannot read never causes a re-pin.
func countFilterMatches(filter, exclude string, names []string) int {
	if exclude != "" {
		pattern, err := regexp.Compile(exclude)
		if err != nil {
			return 1
		}
		matched := 0
		for _, name := range names {
			if !pattern.MatchString(name) {
				matched++
			}
		}
		return matched
	}
	if filter == "" {
		return 0
	}
	pattern, err := regexp.Compile(filter)
	if err != nil {
		return 1
	}
	matched := 0
	for _, name := range names {
		if pattern.MatchString(name) {
			matched++
		}
	}
	return matched
}

// describeFronts summarises the tunnel→region mapping for the log.
func (s *Supervisor) describeFronts(tunnels []Tunnel) string {
	parts := make([]string, 0, len(tunnels))
	for _, tunnel := range tunnels {
		if tunnel.Front == "" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%d=%s", tunnel.Index, tunnel.Region.Code))
	}
	return strings.Join(parts, ",")
}

// rebalance recomputes the region→tunnel mapping after a subscription update.
// A tunnel whose region is still served keeps its assignment: moving it costs a
// live WARP session, and a refresh happens every few hours, so a full
// recomputation would tear the pool down on a schedule. Only tunnels whose
// region disappeared from the refreshed pool are re-placed, and the config is
// reloaded only when that actually moved something.
func (s *Supervisor) rebalance(ctx context.Context) {
	s.mu.Lock()
	tunnels := append([]Tunnel(nil), s.tunnels...)
	s.mu.Unlock()
	if len(tunnels) == 0 {
		return
	}
	before := s.describeFronts(tunnels)
	if !s.assignFrontsPreserving(tunnels) {
		// Node membership changed but no tunnel had to move. The provider
		// rotate already handed mihomo the new list, and a config reload here
		// would reset every live tunnel for nothing.
		s.logger.Info("subscription update left every tunnel in place",
			"component", "mihomo", "event", "mihomo_rebalance_skipped", "fronts", before)
		// The node list moved even though no tunnel did: spread the new members
		// over the devices again instead of leaving them all on the old winner.
		go s.pinDistinctFronts(ctx)
		return
	}
	after := s.describeFronts(tunnels)
	if after == before {
		return
	}
	if err := s.render(ctx, tunnels); err != nil {
		s.logger.Warn("mihomo rebalance render failed", "error", err)
		return
	}
	client := s.ControllerClient()
	if client == nil {
		return
	}
	live := filepath.Join(s.opts.DataDir, configFileName)
	if err := client.Reload(ctx, live); err != nil {
		// mihomo accepted the file in a test but refused it live; put the
		// revision that is still running back on disk so a later restart does
		// not load the same rejected file.
		s.logger.Warn("mihomo rebalance reload failed, rolling back", "error", err)
		if restoreErr := s.restorePreviousConfig(ctx); restoreErr != nil {
			s.logger.Error("mihomo rebalance rollback failed", "error", restoreErr)
			return
		}
		if reloadErr := client.Reload(ctx, live); reloadErr != nil {
			s.logger.Error("mihomo rebalance rollback reload failed", "error", reloadErr)
		}
		return
	}
	s.mu.Lock()
	s.tunnels = tunnels
	s.regionStats = nil
	s.regionStatsAt = time.Time{}
	s.mu.Unlock()
	s.logger.Info("mihomo tunnels rebalanced after subscription update",
		"before", before, "after", after)
}

// launch brings the process up; boot owns the config-revision ladder and the
// readiness checks, so startup and recovery behave identically.
func (s *Supervisor) launch(ctx context.Context) error {
	return s.boot(ctx)
}

// subscriptionCached reports whether an earlier download is still on disk.
func (s *Supervisor) subscriptionCached() bool {
	info, err := os.Stat(filepath.Join(s.opts.DataDir, "front.yaml"))
	return err == nil && info.Size() > 0
}

// Stop terminates the mihomo process for good: the watchdog must not bring it
// back while the runtime that owns it is being torn down.
func (s *Supervisor) Stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.stopProcess()
	if s.exitPool != nil {
		s.exitPool.Close()
	}
}

// RotateAccount replaces one tunnel's WARP device, which changes its egress
// address without touching the other tunnels.
func (s *Supervisor) RotateAccount(ctx context.Context, provider string) error {
	return s.rotateAccount(ctx, provider, true)
}

// RotateAccountSameRegion replaces the device behind provider while keeping the
// tunnel on its own region, and picks the next node of that region's bucket. It
// is what a rate limit asks for: the upstream limit is counted per /64, and a
// different node in the same country draws from a different block, so the exit
// changes without leaving the region the tunnel was planned for.
func (s *Supervisor) RotateAccountSameRegion(ctx context.Context, provider string) error {
	return s.rotateAccount(ctx, provider, false)
}

// rotateAccount is the one place a device is replaced. preferElsewhere decides
// which front listener is tried first: another tunnel's when the region itself
// is suspect, the tunnel's own when the region is what should be kept.
func (s *Supervisor) rotateAccount(ctx context.Context, provider string, preferElsewhere bool) error {
	// Everything that replaces a device funnels through here, so this is the one
	// place that can tell the console the tunnel is being torn down: from this
	// moment until the new device answers, the row has no route.
	s.markRebuilding(provider, true)
	defer s.markRebuilding(provider, false)
	// The old exit's verdict does not describe the device that is about to be
	// registered: the row goes back to creating, and the next probe decides.
	s.setStatus(provider, StatusCreating, "device being replaced")
	s.mu.Lock()
	index := 0
	front := ""
	var slot Tunnel
	for _, tunnel := range s.tunnels {
		if tunnel.Provider == provider {
			index = tunnel.Index
			front = tunnel.Front
			slot = tunnel
			break
		}
	}
	s.mu.Unlock()
	if index == 0 {
		return fmt.Errorf("mihomo: no tunnel for provider %q", provider)
	}
	// A request tunnel that has to be replaced takes a warm standby device when
	// one is ready: the listener answers again in about a second instead of
	// waiting for a registration, and the standby slot refills in the
	// background. The standby is never balanced over, so nothing is taken out
	// of the request pool by this swap.
	if slot.Active && s.promoteStandby(ctx, slot) {
		return nil
	}
	// Rotation registers from the tunnel's own region when the front listeners
	// are live, so the replacement device does not spend this host's quota.
	s.mu.Lock()
	snapshot := append([]Tunnel(nil), s.tunnels...)
	s.mu.Unlock()
	if err := s.pauseBringUp(ctx); err != nil {
		return err
	}
	account, err := s.registerDevice(ctx, snapshot, index, front != "", preferElsewhere)
	if err != nil {
		return err
	}
	if !usableAccount(account) {
		return fmt.Errorf("mihomo: registered device for %s is incomplete", provider)
	}
	// The replaced address is gone the moment the new one is stored: both are
	// reported so the pool's addresses stay accounted for in the console.
	previous, hadPrevious := s.store.load(provider)
	if err := s.store.save(provider, account); err != nil {
		return err
	}
	if hadPrevious && previous.IPv6 != "" && previous.IPv6 != account.IPv6 {
		// The stale exit is read before the new device is probed, so the pair of
		// messages names the address that went away and the one that arrived.
		stale := s.exitIPv6(provider)
		s.logger.Info("tunnel device destroyed", "component", "mihomo",
			"event", "tunnel_device_destroyed", "tunnel", index,
			"provider", provider, "ipv6", stale)
		// That address belonged to a device which no longer exists. Marking it is
		// what catches the case this rebuild cannot avoid: the replacement draws
		// the very same address from the pool.
		if s.exitPool != nil && stale != "" {
			s.exitPool.retire(stale, "device replaced")
		}
	}
	s.markTunnelAnnounce(index, provider)
	if err := os.WriteFile(filepath.Join(s.opts.DataDir, "providers", provider+".yaml"),
		ProviderYAML(index, account, DataDialer(index, front)), 0o600); err != nil {
		return fmt.Errorf("write provider %s: %w", provider, err)
	}
	if err := s.rotateProvider(ctx, provider); err != nil {
		return fmt.Errorf("reload provider %s: %w", provider, err)
	}
	s.mu.Lock()
	for i := range s.tunnels {
		if s.tunnels[i].Provider == provider {
			s.tunnels[i].Account = account
		}
	}
	s.mu.Unlock()
	s.logger.Info("mihomo tunnel rotated", "provider", provider, "ipv6", account.IPv6)
	return nil
}

// RefillFromStandby puts a warm standby device into a request slot that just lost
// its exit. It is the fast half of a rate-limit rotation: nothing is registered,
// so the listener answers again in about a second, and the device it displaces is
// parked in the standby pool where the front-node walk happens. A standby slot
// itself has nothing to refill and answers false.
func (s *Supervisor) RefillFromStandby(ctx context.Context, provider string) bool {
	if s == nil || provider == "" {
		return false
	}
	s.mu.Lock()
	var slot Tunnel
	found := false
	for _, tunnel := range s.tunnels {
		if tunnel.Provider == provider {
			slot = tunnel
			found = true
			break
		}
	}
	s.mu.Unlock()
	if !found || !slot.Active {
		return false
	}
	return s.promoteStandby(ctx, slot)
}

// verifyStandby checks a spare before it is promoted. Standby slots are measured
// far less often than request tunnels, so an old verdict is normal and a device
// that has just come up has none at all.
func (s *Supervisor) verifyStandby(ctx context.Context, tunnel Tunnel) Egress {
	if s.standbyVerify != nil {
		return s.standbyVerify(ctx, tunnel)
	}
	return s.probeTunnelWith(ctx, tunnel, s.promotionProbeTimeout(), 1)
}

// standbyVerdictCadence is how often one standby slot is measured: the request
// cadence stretched by standbyProbeFactor, on the chain it is stretched again.
func (s *Supervisor) standbyVerdictCadence() time.Duration {
	if s.chainOn() {
		return scaleDuration(chainedProbeInterval(s.probeRound), standbyProbeFactor)
	}
	return scaleDuration(scaleDuration(egressHealthyInterval, standbyProbeFactor), s.hostSpeed())
}

// standbyVerdictMaxAge is how old a standby verdict may be and still be used to
// pick a spare. It is never shorter than the cadence that refreshes standby
// verdicts: a weak host measures its standby slots every 24 minutes, and a limit
// of 20 would make every spare permanently unusable there -- the request pool
// would then always wait for a registration, which is the delay the standby pool
// exists to remove.
func (s *Supervisor) standbyVerdictMaxAge() time.Duration {
	return max(2*s.standbyVerdictCadence(), standbyMaxAge)
}

// promotionCandidateTries bounds how many spares one promotion may burn. A spare
// that fails its check has to be followed by the next spare, not by a
// registration: registering takes minutes, and the request slot stays empty for
// all of them.
const promotionCandidateTries = 3

// standbyCandidate is one spare that could take a request slot over, ranked by
// how much is known about it.
type standbyCandidate struct {
	provider   string
	verdict    Egress
	fresh      bool
	sameRegion bool
}

// rankStandbyCandidates lists the spares worth trying for one request slot, best
// first: the slot's own region before anywhere else, a confirmed verdict before a
// registered but unmeasured device, and the quicker one first.
//
// A spare whose last verdict is a recent failure is left out: promoting it hands
// the request pool a device the pool has just seen answer nothing. An old verdict
// is not a failure -- standby slots are measured a quarter as often as request
// tunnels, so an old verdict is their normal state, and the promotion re-checks
// it before the device is used.
func (s *Supervisor) rankStandbyCandidates(slot Tunnel, now time.Time) []standbyCandidate {
	if s.store == nil {
		return nil
	}
	ranked := make([]standbyCandidate, 0, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		if tunnel.Active || tunnel.Provider == "" || tunnel.Provider == slot.Provider {
			continue
		}
		if s.isRebuilding(tunnel.Provider) {
			continue
		}
		// The device has to exist before a probe is worth spending on it: a
		// spare whose registration has not landed yet is still being created.
		account, ok := s.store.load(tunnel.Provider)
		if !ok || !usableAccount(account) {
			continue
		}
		verdict, measured := s.egress[tunnel.Provider]
		fresh := false
		if measured && !verdict.CheckedAt.IsZero() {
			age := now.Sub(verdict.CheckedAt)
			if verdict.Error != "" {
				// A failure that is still news condemns the spare; an old one is
				// just another stale verdict and gets re-checked like the rest.
				if age <= s.standbyVerdictMaxAge() {
					continue
				}
			} else {
				// Only a verdict inside egressFreshness needs no probe. Older
				// ones are re-checked before use rather than discarded: on a
				// chained or weak host the standby cadence is longer than that,
				// so discarding them keeps every spare unusable and pushes the
				// request pool into a registration instead.
				fresh = age <= egressFreshness
			}
		}
		// A spare without a confirmed verdict is probed before it is used, so it
		// waits out the cooling window that keeps one dead spare from being
		// re-probed on every pass. A confirmed verdict is not subject to it.
		if !fresh {
			if at, probed := s.standbyProbes[tunnel.Provider]; probed && now.Sub(at) < standbyProbeCooldown {
				continue
			}
		}
		ranked = append(ranked, standbyCandidate{
			provider:   tunnel.Provider,
			verdict:    verdict,
			fresh:      fresh,
			sameRegion: tunnel.Region.Code == slot.Region.Code,
		})
	}
	sort.SliceStable(ranked, func(a, b int) bool {
		left, right := ranked[a], ranked[b]
		if left.sameRegion != right.sameRegion {
			return left.sameRegion
		}
		if left.fresh != right.fresh {
			return left.fresh
		}
		if left.fresh && right.fresh && left.verdict.LatencyMS > 0 && right.verdict.LatencyMS > 0 {
			return left.verdict.LatencyMS < right.verdict.LatencyMS
		}
		return false
	})
	return ranked
}

// promoteStandby moves a working standby device into an active slot. The slot
// keeps its listener and its front group, so the gateway sees the same route
// come back with a new exit; the standby slot then registers a replacement in
// the background and stays out of load balancing while it does.
//
// The rule this exists for: a request slot is never left without a route while a
// spare device is ready. Anything that takes a request slot down (a rate limit, a
// retired exit, a dead probe) calls in here first, and only a pool with no
// promotable spare falls back to registering.
func (s *Supervisor) promoteStandby(ctx context.Context, slot Tunnel) bool {
	if s.requestCount() >= s.opts.TunnelCount {
		return false // no standby pool configured
	}
	if !slot.Active {
		return false
	}
	// A slot that still answers is not replaced: a caller that mistook a slow
	// answer for a dead tunnel must not cost the pool a spare exit.
	if status, _ := s.statusOf(slot.Provider); status == StatusReady || status == StatusProbing {
		return false
	}
	// The whole transition is two role changes. The slot that failed keeps its
	// listener, its device and its front group and becomes a spare; the spare
	// that takes over brings its own, unchanged. Nothing is registered here and
	// nothing is swapped, which is what keeps the request pool's exits stable.
	if !s.setRole(slot.Provider, RoleStandby) {
		return false
	}
	s.logger.Warn("request slot retired to the standby pool", "component", "mihomo",
		"event", "request_slot_retired", "provider", slot.Provider)
	candidate, ok := s.takeReadyStandby()
	if !ok {
		return false
	}
	if !s.setRole(candidate.Provider, RoleRequest) {
		return false
	}
	// The status is inherited: the spare was taken because it was ready, and only
	// a real request that meets a 429 may change that.
	s.logger.Info("standby slot took a request slot", "component", "mihomo",
		"event", "request_pool_refilled", "provider", candidate.Provider, "replaced", slot.Provider)
	// Measure the new route without blocking the request path.
	s.probeSoon(ctx, candidate)
	return true
}

// promotionGrace is how long a request slot is left alone after a spare landed
// in it. One failed probe that soon means the route, not the device, so a second
// swap would only move the same trouble to another spare: on a host whose exits
// are all rate limited that is one wasted device per probe round.
func (s *Supervisor) promotionGrace() time.Duration {
	grace := 90 * time.Second
	if s.chainOn() {
		grace = chainedProbeInterval(s.probeRound) + 30*time.Second
	}
	return scaleDuration(grace, s.hostSpeed())
}

// refreshPromotedVerdict re-measures a slot that has just received a standby
// device, so the overview shows the address it answers from within seconds rather
// than after the next probe round.
func (s *Supervisor) refreshPromotedVerdict(ctx context.Context, slot Tunnel) {
	if s == nil || slot.Provider == "" {
		return
	}
	tunnel, ok := s.tunnelByProvider(slot.Provider)
	if !ok {
		return
	}
	egress := s.probeTunnelWith(ctx, tunnel, s.promotionProbeTimeout(), 1)
	s.mu.Lock()
	s.egress[slot.Provider] = egress
	if egress.Error != "" {
		s.egressFailures[slot.Provider]++
	} else {
		delete(s.egressFailures, slot.Provider)
	}
	s.mu.Unlock()
	if egress.Error != "" {
		s.logger.Warn("promoted device did not answer its first probe", "component", "mihomo",
			"event", "standby_promote_probe_failed", "provider", slot.Provider, "error", egress.Error)
		return
	}
	s.logger.Info("promoted device answered", "component", "mihomo",
		"event", "standby_promote_probed", "provider", slot.Provider,
		"ip", egress.IP, "latency_ms", egress.LatencyMS)
}

// standbyExitBudget bounds one standby slot's hunt for a new exit. The slot
// carries no requests, so it can afford a slow walk, but not an unbounded one: a
// front pool that keeps answering with the same address would otherwise hold the
// slot forever while the spare capacity it represents is counted as ready.
const standbyExitBudget = 8 * time.Minute

// standbyRounds is how many newly registered devices one standby slot may burn
// inside that budget. Two rounds means ten front nodes and two enrolments: past
// that the pool is out of order, not the slot.
const standbyRounds = 2

// enrolStandbyDevice registers the device a standby slot continues on: through
// the front pool in production, through the test hook when one is installed.
func (s *Supervisor) enrolStandbyDevice(ctx context.Context, tunnels []Tunnel, index int) (Account, error) {
	if s.standbyEnrol != nil {
		return s.standbyEnrol(ctx, tunnels, index)
	}
	return s.registerDevice(ctx, tunnels, index, true, false)
}

// recoverStandbySlot puts a slot that gave its device to the request pool back
// into service. The device it receives is the one the request pool dropped, and
// the way back is a front-node walk: redialling through another node draws a new
// exit from the same device, which costs a connection drop instead of an
// enrolment. When the walk is spent — five nodes, the gateway's own budget — the
// device is judged as the problem, a new one is registered, and the walk starts
// over on it.
func (s *Supervisor) recoverStandbySlot(ctx context.Context, provider string, retired Account, haveRetired bool) {
	ctx, cancel := context.WithTimeout(ctx, standbyExitBudget)
	defer cancel()
	tunnel, ok := s.tunnelByProvider(provider)
	if !ok {
		return
	}
	if haveRetired && usableAccount(retired) {
		if err := s.swapDevice(ctx, tunnel, tunnel.Provider, retired); err != nil {
			s.logger.Warn("dropped device could not be parked in the standby slot", "component", "mihomo",
				"event", "standby_park_failed", "provider", provider, "error", err)
			return
		}
		s.logger.Info("dropped device parked in the standby pool", "component", "mihomo",
			"event", "standby_device_parked", "provider", provider, "ipv6", retired.IPv6)
	}
	for round := 0; round <= standbyRounds; round++ {
		if ctx.Err() != nil {
			return
		}
		tunnel, ok = s.tunnelByProvider(provider)
		if !ok {
			return
		}
		if s.walkFrontsForNewExit(ctx, tunnel, s.exitIPv6(provider), s.frontRetryLimit()) {
			s.logger.Info("standby slot found a new exit", "component", "mihomo",
				"event", "standby_exit_found", "provider", provider, "round", round+1)
			return
		}
		if ctx.Err() != nil {
			return
		}
		// Every front node handed back the same address: the device is the
		// problem. A fresh one starts the walk again with a full budget.
		s.mu.Lock()
		tunnels := append([]Tunnel(nil), s.tunnels...)
		s.mu.Unlock()
		account, err := s.enrolStandbyDevice(ctx, tunnels, tunnel.Index)
		if err != nil {
			s.logger.Warn("standby slot could not register a replacement device", "component", "mihomo",
				"event", "standby_requeue_failed", "provider", provider, "error", err)
			return
		}
		if err := s.swapDevice(ctx, tunnel, tunnel.Provider, account); err != nil {
			s.logger.Warn("replacement device could not be mounted in the standby slot", "component", "mihomo",
				"event", "standby_requeue_failed", "provider", provider, "error", err)
			return
		}
		s.logger.Info("standby slot restarted its exit walk on a new device", "component", "mihomo",
			"event", "standby_device_restarted", "provider", provider, "ipv6", account.IPv6, "round", round+1)
	}
}

// swapDevice writes a standby account into an active slot and reloads that
// provider, so the listener comes back on a device that is already working.
func (s *Supervisor) swapDevice(ctx context.Context, slot Tunnel, from string, account Account) error {
	if err := s.store.save(slot.Provider, account); err != nil {
		return fmt.Errorf("save account for %s: %w", slot.Provider, err)
	}
	if err := os.WriteFile(filepath.Join(s.opts.DataDir, "providers", slot.Provider+".yaml"),
		ProviderYAML(slot.Index, account, DataDialer(slot.Index, slot.Front)), 0o600); err != nil {
		return fmt.Errorf("write provider %s: %w", slot.Provider, err)
	}
	if err := s.rotateProvider(ctx, slot.Provider); err != nil {
		return fmt.Errorf("reload provider %s: %w", slot.Provider, err)
	}
	s.mu.Lock()
	for i := range s.tunnels {
		if s.tunnels[i].Provider == slot.Provider {
			s.tunnels[i].Account = account
		}
	}
	delete(s.egress, slot.Provider)
	delete(s.egressFailures, slot.Provider)
	s.mu.Unlock()
	_ = from
	return nil
}

// tunnelPlaceholders builds the per-tunnel identity before any account exists:
// registration needs the listener ports and the region filters, not keys.
func (s *Supervisor) tunnelPlaceholders() []Tunnel {
	tunnels := make([]Tunnel, 0, s.opts.TunnelCount)
	for i := 1; i <= s.opts.TunnelCount; i++ {
		tunnels = append(tunnels, Tunnel{
			Index:       i,
			Provider:    ProviderFor(i),
			Listener:    ListenerForBase(s.opts.BasePort, i),
			RegListener: RegListenerForBase(s.opts.BasePort, i),
			Active:      i <= s.requestCount(),
		})
	}
	return tunnels
}

// missingAccounts reports whether any tunnel still has to register a device,
// which is what decides if the bootstrap runtime is worth starting.
func (s *Supervisor) missingAccounts(tunnels []Tunnel) bool {
	used := make(map[string]string, len(tunnels))
	for _, tunnel := range tunnels {
		account, ok := s.store.load(tunnel.Provider)
		if !ok {
			return true
		}
		// A shared device is not a reason to register: reuse is the intended
		// way to keep the pool inside its budget.
		used[account.ID] = tunnel.Provider
	}
	return false
}

// countFronts reports how many tunnels can register from a front node.
func (s *Supervisor) countFronts(tunnels []Tunnel) int {
	total := 0
	for _, tunnel := range tunnels {
		if tunnel.Front != "" {
			total++
		}
	}
	return total
}

// startRegistrationRuntime brings mihomo up on the bootstrap config, so the
// requests that create the WARP devices leave through the front nodes.
func (s *Supervisor) startRegistrationRuntime(ctx context.Context, tunnels []Tunnel) error {
	binary, err := s.binaryPath()
	if err != nil {
		return err
	}
	if reaped := reapOrphans(s.opts.DataDir, s.logger); reaped > 0 {
		s.logger.Warn("killed leftover mihomo processes before registering", "count", reaped)
	}
	if err := s.pauseBringUp(ctx); err != nil {
		return err
	}
	if err := s.applyConfig(ctx, RegistrationConfigYAMLWith(s.opts.Controller, tunnels, s.resolverNeeded(), s.sub != nil, s.frontSpec(), s.chainSpec())); err != nil {
		return err
	}
	if err := s.trySpawn(ctx, binary); err != nil {
		return err
	}
	// Registration dials the bootstrap listeners immediately after this returns.
	// A process that has spawned but not yet bound them answers "connection
	// refused", which costs the slot its device and, because the live config then
	// leaves that slot's registration listener out, keeps costing it forever.
	if err := s.waitReady(ctx); err != nil {
		return err
	}
	if err := s.waitRegistrationListeners(ctx, tunnels); err != nil {
		return err
	}
	s.setDegraded(false)
	s.logger.Info("registration runtime ready", "fronts", s.countFronts(tunnels))
	return nil
}

// waitRegistrationListeners blocks until the bootstrap registration listener
// accepts a connection. The controller answering /version only proves mihomo
// loaded its config; registration is what needs the port, and a refused dial is
// reported as a failed registration rather than as a not-yet-ready process.
func (s *Supervisor) waitRegistrationListeners(ctx context.Context, tunnels []Tunnel) error {
	addr := ""
	for _, tunnel := range tunnels {
		if tunnel.Front != "" {
			addr = tunnel.regListener()
			break
		}
	}
	if addr == "" {
		return nil
	}
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("registration listener %s did not come up", addr)
}

// registerTunnels attaches a WARP device to every tunnel: the stored device
// when this host already registered one, otherwise a device the pool already
// holds. A new registration only happens when the pool holds nothing to reuse.
func (s *Supervisor) registerTunnels(ctx context.Context, tunnels []Tunnel, viaFronts bool) error {
	used := make(map[string]string, len(tunnels))
	stored := make([]Account, len(tunnels))
	have := make([]bool, len(tunnels))
	// Phase one: everything this host already registered stays with its slot.
	// A device shared by two slots is kept, not replaced: the second slot dials
	// it through its own front node, which is where its exit address comes from.
	for i := range tunnels {
		account, ok := s.store.load(tunnels[i].Provider)
		if !ok {
			continue
		}
		if other, clash := used[account.ID]; clash {
			s.logger.Info("warp account shared between slots",
				"provider", tunnels[i].Provider, "device_of", other)
		}
		used[account.ID] = tunnels[i].Provider
		stored[i], have[i] = account, true
	}
	// Phase three: whatever is still without a device takes one the pool already
	// registered. A WARP exit is picked per connection, so the same device
	// through another front node at another moment lands on a different exit
	// address: reuse is what keeps the account pool inside its budget, and
	// registering one device per slot is what let it grow past it.
	//
	// budget: two devices per slot, a ceiling on Cloudflare registrations per
	// host; crossing it is a sign the front rotation is not being used.
	budget := 2 * len(tunnels)
	type heldDevice struct {
		provider string
		account  Account
	}
	held := make([]heldDevice, 0, len(tunnels))
	uses := make(map[string]int, len(tunnels))
	for i := range tunnels {
		if have[i] {
			held = append(held, heldDevice{tunnels[i].Provider, stored[i]})
			uses[stored[i].ID]++
		}
	}
	standbySlots := 0
	for i := range tunnels {
		if !tunnels[i].Active {
			standbySlots++
		}
	}
	for i := range tunnels {
		provider := tunnels[i].Provider
		if have[i] {
			tunnels[i].Account = stored[i]
			continue
		}
		if len(held) > 0 {
			// The least-shared device wins, so reuse spreads the rate limit
			// instead of piling every empty slot onto one exit.
			pick := held[0]
			for _, candidate := range held[1:] {
				if uses[candidate.account.ID] < uses[pick.account.ID] {
					pick = candidate
				}
			}
			if err := s.store.save(provider, pick.account); err != nil {
				return err
			}
			uses[pick.account.ID]++
			held = append(held, heldDevice{provider, pick.account})
			tunnels[i].Account = pick.account
			s.logger.Info("warp device reused instead of registering another",
				"component", "mihomo", "event", "warp_device_reused",
				"provider", provider, "device_of", pick.provider)
			continue
		}
		if len(uses) >= budget {
			s.logger.Warn("warp device budget reached, slot left empty",
				"component", "mihomo", "event", "warp_device_budget_reached",
				"provider", provider, "devices", len(uses), "budget", budget)
			continue
		}
		// A pool with no spare has no supply to wait for: if the request slots
		// did not register either, the deployment would answer nothing.
		if tunnels[i].Active && standbySlots > 0 {
			s.logger.Warn("request slot has no device and waits for the standby pool",
				"component", "mihomo", "event", "request_slot_starved", "provider", provider)
			continue
		}
		if err := s.pauseBringUp(ctx); err != nil {
			return err
		}
		registered, err := s.registerDevice(ctx, tunnels, tunnels[i].Index, viaFronts, false)
		if err != nil {
			// One tunnel without a device must not take the whole pool down:
			// it stays out of rotation and the recovery loop enrols it on a
			// later round, through the fronts again.
			s.logger.Warn("tunnel left without a warp device for now",
				"component", "mihomo", "event", "tunnel_registration_deferred",
				"provider", provider, "error", err)
			continue
		}
		if err := s.store.save(provider, registered); err != nil {
			return err
		}
		s.markTunnelAnnounce(tunnels[i].Index, provider)
		tunnels[i].Account = registered
	}
	return nil
}

// registerDevice creates one device: through the front pool when the bootstrap
// runtime is up, from this host otherwise.
func (s *Supervisor) registerDevice(ctx context.Context, tunnels []Tunnel, index int, viaFronts, preferElsewhere bool) (Account, error) {
	provider := ProviderFor(index)
	if !viaFronts {
		return s.registerWithRetry(ctx, provider)
	}
	proxies := registrationProxies(tunnels, index, preferElsewhere)
	if len(proxies) == 0 {
		return s.registerWithRetry(ctx, provider)
	}
	var lastErr error
	// The bootstrap runtime answers on the controller a moment before every
	// listener is bound; waiting for the first socket keeps that gap from
	// pushing the whole registration onto the direct fallback.
	s.mu.Lock()
	listenersLive := s.running
	s.mu.Unlock()
	if listenersLive {
		if err := waitListener(ctx, proxies[0]); err != nil {
			s.logger.Warn("registration listener not reachable", "proxy", proxies[0], "error", err)
		}
	}
	// Each attempt gets its own budget: a shared deadline made the first slow
	// node eat it, so every later front failed instantly and the whole rotation
	// dropped to this host's own registration. A chained host travels two hops,
	// so it gets the longer budget.
	perAttempt := 25 * time.Second
	if s.chainOn() {
		perAttempt = 45 * time.Second
	}
	perAttempt = scaleDuration(perAttempt, s.hostSpeed())
	// A front that cannot hand back an exit address inside this shorter budget
	// is unusable rather than merely slow, so it is dropped at once: waiting the
	// full budget for every dead node would turn one enrolment into minutes.
	retryAttempt := max(perAttempt/3, 8*time.Second)
	budget := s.opts.FrontRegisterAttempts
	if budget <= 0 {
		budget = defaultFrontRegisterAttempts
	}
	if len(proxies) < budget {
		budget = len(proxies)
	}
	// A pool that is short cannot afford a timeout per node: enrolment goes to the
	// quickest node and only later, once the pool is full again, do the front
	// nodes take turns.
	fast := s.fastRecovery()
	attempts := 0
	for attempts < budget {
		if err := ctx.Err(); err != nil {
			lastErr = err
			break
		}
		// The listeners take turns so one of them is not asked for every node.
		proxy := proxies[attempts%len(proxies)]
		attempts++
		// The node behind this listener is chosen here instead of by a latency
		// race, and every registration moves the selector one step on, so the
		// whole pool takes turns enrolling devices.
		pickCtx, pickCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		picked := ""
		if fast {
			picked = s.pickFastFrontNodeIn(pickCtx, regPickGroupFor(tunnels, proxy), regPickRegionFor(tunnels, index))
		}
		if picked == "" {
			picked = s.pickRegFrontNodeIn(pickCtx, regPickGroupFor(tunnels, proxy), regPickRegionFor(tunnels, index))
		}
		pickCancel()
		if picked != "" {
			s.logger.Debug("registration front node rotated", "proxy", proxy, "node", picked)
		}
		budgetForAttempt := perAttempt
		if attempts > 1 {
			budgetForAttempt = retryAttempt
		}
		attemptCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budgetForAttempt)
		account, err := s.reg.RegisterVia(attemptCtx, provider, proxy)
		cancel()
		if err == nil {
			// An exit address back is proof the node is alive: any older verdict
			// against it no longer applies.
			s.clearFrontBan(picked)
			s.logger.Info("warp device registered through front",
				"provider", provider, "proxy", proxy, "node", picked,
				"ipv6", account.IPv6, "attempt", attempts)
			return account, nil
		}
		lastErr = err
		// Down-weight the node that just failed so the rotation stops choosing
		// it, then move straight on to the next one.
		s.banFront(picked, time.Now())
		s.logger.Warn("registration through front failed, moving to the next node",
			"proxy", proxy, "node", picked, "attempt", attempts, "budget", budgetForAttempt, "error", err)
	}
	// Every front refused. This host's own address is never used instead: it
	// spends the one address the pool exists to keep out of the tunnels, and the
	// rate limit that follows it is exactly what the walk was trying to leave
	// behind. The failure is reported so the caller leaves the tunnel out of
	// rotation and retries through the fronts later.
	if lastErr == nil {
		lastErr = errors.New("no front listener available")
	}
	s.logger.Error("no front accepted the registration, this host is not used instead",
		"component", "mihomo", "event", "registration_without_front",
		"provider", provider, "attempts", attempts, "error", lastErr)
	return Account{}, fmt.Errorf("register %s through the front pool after %d attempts: %w", provider, attempts, lastErr)
}

// waitListener blocks until addr accepts a connection, so a registration is not
// spent on a listener that is still binding.
func waitListener(ctx context.Context, addr string) error {
	deadline := time.Now().Add(10 * time.Second)
	var lastErr error
	for {
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return lastErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// rotatePick returns the member to use and the cursor for the next call. Walking
// the list is what makes the pool as a whole carry registrations: a latency race
// sends every device through the same handful of nodes and the rest of the pool
// never registers anything at all.
func rotatePick(members []string, cursor int) (string, int) {
	if len(members) == 0 {
		return "", 0
	}
	if cursor < 0 || cursor >= len(members) {
		cursor = 0
	}
	return members[cursor], (cursor + 1) % len(members)
}

// regPickGroupFor maps one registration listener back to the selector group that
// feeds it.
func regPickGroupFor(tunnels []Tunnel, listener string) string {
	for _, tunnel := range tunnels {
		if tunnel.Front != "" && tunnel.regListener() == listener {
			return RegPickGroupFor(tunnel.Index)
		}
	}
	return ""
}

// pickRegFrontNode advances one registration selector to its next node without
// a region preference.
func (s *Supervisor) pickRegFrontNode(ctx context.Context, group string) string {
	return s.pickRegFrontNodeIn(ctx, group, Region{})
}

// regPickRegionFor reports the region bucket a tunnel was planned for, so its
// registration node can be chosen inside that bucket. A tunnel whose region is
// not known yet (before the front pool is assigned) reports the empty region,
// which makes the picker fall back to the whole group.
func regPickRegionFor(tunnels []Tunnel, index int) Region {
	for _, tunnel := range tunnels {
		if tunnel.Index == index {
			return tunnel.Region
		}
	}
	return Region{}
}

// pickRegFrontNodeIn advances one registration selector to its next node and
// reports it, preferring the nodes that bucket to region. Every failure keeps
// the group on the member it already had: a registration still has to be
// attempted, and the group's first member is a working default.
//
// The region preference is what turns "the pool as a whole takes turns" into
// "the region's nodes take turns": a tunnel keeps drawing from the addresses of
// its own country, and consecutive registrations leave from different nodes of
// it, which is how the region's /64s actually get used.
// fastRecovery reports whether the pool is too thin for the cheap path. While
// fewer than half the request tunnels answer, the fastest way to a full pool is a
// device enrolled at once through the quickest node, so a rebuild skips the front
// walk and enrolment pins the lowest-latency member instead of taking turns. The
// same rule covers the first bring-up: no tunnel has answered yet, so the pool
// counts as empty and startup enrols through the fastest node.
func (s *Supervisor) fastRecovery() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fastRecoveryLocked()
}

// fastRecoveryLocked is fastRecovery for callers that already hold the lock.
func (s *Supervisor) fastRecoveryLocked() bool {
	want := s.requestCount()
	if want <= 0 {
		return false
	}
	healthy := 0
	for _, tunnel := range s.tunnels {
		if !tunnel.Active {
			continue
		}
		if egress, ok := s.egress[tunnel.Provider]; ok && egress.Error == "" {
			healthy++
		}
	}
	return healthy*2 < want
}

// pickFastFrontNodeIn pins the lowest-latency member of a group. It is the
// recovery path, not the rotation path: a pool that is short needs a device that
// enrols on the first attempt, and taking turns spends a timeout per dead node.
// Nodes that answered a rate limit recently carry a penalty so a limited node
// does not win this pick either.
func (s *Supervisor) pickFastFrontNodeIn(ctx context.Context, group string, region Region) string {
	if group == "" {
		return ""
	}
	client := s.ControllerClient()
	if client == nil {
		return ""
	}
	members, err := client.GroupMembers(ctx, group)
	if err != nil || len(members) == 0 {
		return ""
	}
	if s.regionSpread {
		if scoped := NodesInRegion(members, region); len(scoped) > 0 {
			members = scoped
		}
	}
	delays, err := client.MemberDelays(ctx)
	if err != nil {
		delays = nil
	}
	now := time.Now()
	// Score every measured member, then walk only the quickest few: pinning the
	// single fastest node for enrolment after enrolment keeps drawing the same
	// /64, because the exit block follows the path. A small rotation keeps the
	// short-pool path fast without landing every device in one range.
	type candidate struct {
		name  string
		score float64
	}
	candidates := make([]candidate, 0, len(members))
	s.frontPickMu.Lock()
	for _, member := range members {
		delay := delays[member]
		if delay <= 0 {
			// Never answered a probe: not a candidate for "fastest".
			continue
		}
		score := float64(delay) * (1 + 2*float64(s.countFrontBans(member, now)))
		candidates = append(candidates, candidate{name: member, score: score})
	}
	turn := s.fastFrontTurn[group]
	s.frontPickMu.Unlock()
	if len(candidates) == 0 {
		// No measurements yet: fall back to the rotation so enrolment can go on.
		return s.pickRegFrontNodeIn(ctx, group, region)
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].score < candidates[j].score })
	// Only nodes close to the best one stay in the walk: a rotation is worth a
	// slightly slower node, never a much slower one.
	nearBest := candidates[:1]
	for _, next := range candidates[1:] {
		if next.score > candidates[0].score*1.5 || len(nearBest) >= fastFrontCandidates {
			break
		}
		nearBest = append(nearBest, next)
	}
	candidates = nearBest
	current, _ := client.GroupNow(ctx, group)
	choice := candidates[turn%len(candidates)].name
	if len(candidates) > 1 && choice == current {
		// The pinned node already handed back its /64: take the next quickest.
		choice = candidates[(turn+1)%len(candidates)].name
	}
	s.frontPickMu.Lock()
	if s.fastFrontTurn == nil {
		s.fastFrontTurn = map[string]int{}
	}
	s.fastFrontTurn[group] = turn + 1
	s.frontPickMu.Unlock()
	if err := client.SelectGroup(ctx, group, choice); err != nil {
		s.logger.Debug("fast front selection failed", "group", group, "node", choice, "error", err)
		return ""
	}
	return choice
}

func (s *Supervisor) pickRegFrontNodeIn(ctx context.Context, group string, region Region) string {
	if group == "" {
		return ""
	}
	client := s.ControllerClient()
	if client == nil {
		return ""
	}
	members, err := client.GroupMembers(ctx, group)
	if err != nil || len(members) == 0 {
		return ""
	}
	pick, key := members, group
	if s.regionSpread {
		if scoped := NodesInRegion(members, region); len(scoped) > 0 {
			pick, key = scoped, group+"@"+region.Code
		}
	}
	s.frontPickMu.Lock()
	name, next := rotatePick(pick, s.frontCursor[key])
	if s.frontCursor == nil {
		s.frontCursor = map[string]int{}
	}
	s.frontCursor[key] = next
	s.frontPickMu.Unlock()
	if err := client.SelectGroup(ctx, group, name); err != nil {
		s.logger.Debug("registration front selection failed", "group", group, "node", name, "error", err)
		return ""
	}
	return name
}

// frontBanWindow is how long a rate limit keeps a front node behind the others
// in the rotation. Long enough to survive one burst of 429s, short enough that a
// momentary limit does not retire a node for the day.
const frontBanWindow = 10 * time.Minute

// RotateFront moves one tunnel onto another front node without re-enrolling its
// device, and reports the node it landed on. A rate limit frequently comes from
// the path a front node takes rather than from the exit address: a pin costs
// milliseconds and no registration quota, while a rebuild burns a fresh /64. The
// data path follows because the WARP outbound dials the same selector group, so
// one call moves enrolment and traffic together.
func (s *Supervisor) RotateFront(ctx context.Context, provider string) (string, bool) {
	index := 0
	front := ""
	s.mu.Lock()
	for _, tunnel := range s.tunnels {
		if tunnel.Provider == provider {
			index, front = tunnel.Index, tunnel.Front
			break
		}
	}
	s.mu.Unlock()
	if index == 0 || front == "" {
		return "", false
	}
	client := s.ControllerClient()
	if client == nil {
		return "", false
	}
	group := RegPickGroupFor(index)
	members, err := client.GroupMembers(ctx, group)
	if err != nil || len(members) < 2 {
		return "", false
	}
	delays, err := client.MemberDelays(ctx)
	if err != nil {
		delays = nil
	}
	current, _ := client.GroupNow(ctx, group)
	now := time.Now()
	name, ok := s.pickFrontWeighted(group, members, delays, current, now)
	if !ok {
		return "", false
	}
	if err := client.SelectGroup(ctx, group, name); err != nil {
		s.logger.Warn("front rotation failed", "component", "mihomo", "event", "front_rotate_failed",
			"group", group, "node", name, "error", err)
		return "", false
	}
	// The node being left is the one that answered the rate limit, so it is the
	// one that goes behind the others for a while.
	s.banFront(current, now)
	s.logger.Warn("front rotated", "component", "mihomo", "event", "front_rotated",
		"provider", provider, "group", group, "from", current, "to", name)
	// The WARP tunnel keeps its own connection to the exit, so a new front node
	// only takes effect once that link is dropped: without this the retry walks
	// the old path to the same exit and meets the same limit. Dropping this
	// tunnel's connections leaves the rest of the pool serving.
	dropCtx, dropCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	if closed, err := client.CloseProxyConnections(dropCtx, fmt.Sprintf("warp-%d", index)); err != nil {
		s.logger.Warn("front rotation could not drop the tunnel's connections", "component", "mihomo",
			"event", "front_rotate_connection_failed", "provider", provider, "error", err)
	} else if closed > 0 {
		s.logger.Info("tunnel connections dropped after the front rotation", "component", "mihomo",
			"event", "front_rotate_connection_closed", "provider", provider, "node", name, "closed", closed)
	}
	dropCancel()
	return name, true
}

// pickFrontWeighted takes the next turn of one group's weighted rotation. The
// current member sits the turn out: rotating onto the node that just answered a
// rate limit would spend the retry budget without moving anything.
func (s *Supervisor) pickFrontWeighted(group string, members []string, delays map[string]int, current string, now time.Time) (string, bool) {
	candidates := make([]string, 0, len(members))
	for _, member := range members {
		if member != current {
			candidates = append(candidates, member)
		}
	}
	if len(candidates) == 0 {
		candidates = members
	}
	if len(candidates) == 0 {
		return "", false
	}
	s.frontPickMu.Lock()
	defer s.frontPickMu.Unlock()
	if s.frontTurn == nil {
		s.frontTurn = map[string]map[string]float64{}
	}
	turn := s.frontTurn[group]
	if turn == nil {
		turn = map[string]float64{}
		s.frontTurn[group] = turn
	}
	// Every member earns its weight each round, including the one sitting this
	// turn out: skipping it would leave it behind on credit and starve it as soon
	// as it came back.
	best := ""
	bestScore := -1.0
	total := 0.0
	for _, name := range members {
		weight := frontWeight(delays[name], s.recentFrontBans(name, now))
		turn[name] += weight
		total += weight
		if name == current {
			continue
		}
		if turn[name] > bestScore {
			best, bestScore = name, turn[name]
		}
	}
	if best == "" {
		for _, name := range members {
			if turn[name] > bestScore {
				best, bestScore = name, turn[name]
			}
		}
	}
	if best == "" {
		return "", false
	}
	turn[best] -= total
	return best, true
}

// frontWeight turns a measured delay and a count of recent rate limits into a
// share of the rotation. 800ms is the neutral point, a node four times faster is
// worth four times the turns, no node drops below a quarter, and each recent
// limit halves the share so a limited node still gets a turn but stops being the
// favourite.
func frontWeight(delayMS, bans int) float64 {
	weight := 1.0
	if delayMS > 0 {
		weight = 800 / float64(delayMS)
	}
	weight = min(max(weight, 0.25), 4)
	weight /= 1 + 2*float64(bans)
	return max(weight, 0.05)
}

// banFront records that node answered a rate limit, pruning verdicts that have
// aged out so a node is never punished for yesterday's limit.
func (s *Supervisor) banFront(node string, now time.Time) {
	if node == "" {
		return
	}
	s.frontPickMu.Lock()
	defer s.frontPickMu.Unlock()
	if s.frontBans == nil {
		s.frontBans = map[string][]time.Time{}
	}
	stamps := s.frontBans[node]
	kept := stamps[:0]
	for _, at := range stamps {
		if now.Sub(at) < frontBanWindow {
			kept = append(kept, at)
		}
	}
	s.frontBans[node] = append(kept, now)
}

// clearFrontBan forgets a node's penalties: a node that just enrolled a device
// proved it works, so yesterday's rate limit must not keep it out of rotation.
func (s *Supervisor) clearFrontBan(node string) {
	if node == "" {
		return
	}
	s.frontPickMu.Lock()
	defer s.frontPickMu.Unlock()
	delete(s.frontBans, node)
}

// countFrontBans is recentFrontBans for callers that already hold frontPickMu.
func (s *Supervisor) countFrontBans(node string, now time.Time) int {
	stamps := s.frontBans[node]
	count := 0
	for _, at := range stamps {
		if now.Sub(at) < frontBanWindow {
			count++
		}
	}
	return count
}

// recentFrontBans counts the rate limits a node answered inside frontBanWindow.
func (s *Supervisor) recentFrontBans(node string, now time.Time) int {
	stamps := s.frontBans[node]
	count := 0
	for _, at := range stamps {
		if now.Sub(at) < frontBanWindow {
			count++
		}
	}
	return count
}

// registrationProxies lists the front listeners a registration may use for one
// tunnel. The tunnel's own region comes first so a first enrolment leaves from
// the region it was planned for, and so does a rate-limit rebuild: the limit is
// counted per /64, and the next node of the same region draws a different one. A
// rebuild that has to leave the region (dead device, exhausted range) passes
// preferElsewhere and tries the other fronts first, keeping its own as the last
// resort.
func registrationProxies(tunnels []Tunnel, index int, preferElsewhere bool) []string {
	own := ""
	proxies := make([]string, 0, len(tunnels))
	for _, tunnel := range tunnels {
		if tunnel.Front == "" {
			continue
		}
		if tunnel.Index == index {
			own = tunnel.regListener()
			continue
		}
		proxies = append(proxies, tunnel.regListener())
	}
	if own != "" {
		if preferElsewhere {
			return append(proxies, own)
		}
		return append([]string{own}, proxies...)
	}
	return proxies
}

// registerWithRetry waits out the per-address registration rate limit once.
func (s *Supervisor) registerWithRetry(ctx context.Context, provider string) (Account, error) {
	account, err := s.reg.Register(ctx, provider)
	var limited RateLimitedError
	if errors.As(err, &limited) {
		s.logger.Warn("warp registration rate limited, waiting", "provider", provider)
		select {
		case <-ctx.Done():
			return Account{}, ctx.Err()
		case <-time.After(65 * time.Second):
		}
		account, err = s.reg.Register(ctx, provider)
	}
	if err != nil {
		return Account{}, fmt.Errorf("register warp device for %s: %w", provider, err)
	}
	return account, nil
}

// render writes the provider files and validates the generated mihomo config
// before promoting it. A tunnel whose account is incomplete is left out instead
// of poisoning the whole file: one half-registered device used to make mihomo
// reject the config and take every other tunnel down with it.
func (s *Supervisor) render(ctx context.Context, tunnels []Tunnel) error {
	usable := make([]Tunnel, 0, len(tunnels))
	for _, tunnel := range tunnels {
		if !usableAccount(tunnel.Account) {
			s.logger.Warn("tunnel skipped: WARP account is incomplete",
				"provider", tunnel.Provider)
			continue
		}
		path := filepath.Join(s.opts.DataDir, "providers", tunnel.Provider+".yaml")
		if err := os.WriteFile(path, ProviderYAML(tunnel.Index, tunnel.Account, DataDialer(tunnel.Index, tunnel.Front)), 0o600); err != nil {
			return fmt.Errorf("write provider %s: %w", tunnel.Provider, err)
		}
		usable = append(usable, tunnel)
	}
	spec := s.chainSpecFor(len(usable))
	if err := s.ensureFrontShardProviders(spec); err != nil {
		return err
	}
	config := ConfigYAMLWithPool(s.opts.Controller, tunnels, usable, s.sub != nil, s.resolverNeeded(), s.frontSpec(), spec)
	if err := s.pauseBringUp(ctx); err != nil {
		return err
	}
	if err := s.applyConfig(ctx, config); err != nil {
		s.logger.Error("mihomo rejected the rendered config; the previous one stays live", "error", err)
		return err
	}
	s.setDegraded(false)
	return nil
}

// hostResolvesAAAA asks the host resolver for an AAAA record, which is what an
// IPv6-only masque exit needs before it can dial any domain target. It is a
// variable so tests can stand in for a host with an IPv4-only resolver.
var hostResolvesAAAA = func(ctx context.Context) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIP(probeCtx, "ip6", "cp.cloudflare.com")
	return err == nil && len(addrs) > 0
}

// dnsFallbackReason reports why mihomo's resolver has to be rendered at
// bring-up, or "" when the host resolver is good enough. "always" wins without
// a DNS round trip: those hosts do answer AAAA, they just cannot reach it.
func (s *Supervisor) dnsFallbackReason(ctx context.Context) string {
	if !s.opts.DNSFallback || s.dnsFallbackActive() {
		return ""
	}
	if s.opts.DNSFallbackAlways {
		return "dns_fallback: always"
	}
	if !hostResolvesAAAA(ctx) {
		return "host resolver returned no AAAA record"
	}
	return ""
}

// dnsFallbackActive reports whether the rendered config already carries
// mihomo's own resolver.
func (s *Supervisor) dnsFallbackActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dnsFallback
}

// enableDNSFallback turns the fallback resolver on once and reports whether this
// call was the one that did it. The flag stays on for the rest of the run: the
// host resolver is not going to start answering AAAA later.
func (s *Supervisor) enableDNSFallback(reason string) bool {
	s.mu.Lock()
	if s.dnsFallback || !s.opts.DNSFallback {
		s.mu.Unlock()
		return false
	}
	s.dnsFallback = true
	s.mu.Unlock()
	s.logger.Info("host resolver cannot serve the tunnels; mihomo now resolves on its own",
		"component", "mihomo", "event", "dns_fallback_enabled", "reason", reason,
		"nameservers", "https://1.1.1.1/dns-query, tls://8.8.8.8")
	return true
}

// renderDNSFallback rewrites the live config with the fallback resolver and
// drops the cached probe results, so the next round dials through the new
// resolver instead of replaying the failure that triggered it.
func (s *Supervisor) renderDNSFallback(ctx context.Context, reason string) {
	if !s.enableDNSFallback(reason) {
		return
	}
	s.mu.Lock()
	tunnels := append([]Tunnel(nil), s.tunnels...)
	s.mu.Unlock()
	fallbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	if err := s.render(fallbackCtx, tunnels); err != nil {
		s.logger.Error("mihomo rejected the fallback resolver config; the previous one stays live",
			"component", "mihomo", "event", "dns_fallback_render_failed", "error", err)
		return
	}
	s.mu.Lock()
	for _, tunnel := range tunnels {
		delete(s.egress, tunnel.Provider)
		delete(s.egressFailures, tunnel.Provider)
	}
	s.mu.Unlock()
	s.logger.Info("mihomo config re-applied with its own resolver",
		"component", "mihomo", "event", "dns_fallback_applied")
}

// RegionStats reports the front-node pool by region: how many nodes exist, how
// many answered the last health round, and how many tunnels each region holds.
// The result is cached briefly because the monitor polls it.
func (s *Supervisor) RegionStats(ctx context.Context) []RegionStat {
	s.mu.Lock()
	cached := s.regionStats
	cachedAt := s.regionStatsAt
	tunnels := append([]Tunnel(nil), s.tunnels...)
	s.mu.Unlock()
	if len(cached) > 0 && time.Since(cachedAt) < 30*time.Second {
		return cached
	}
	if s.sub == nil {
		return nil
	}
	body, err := os.ReadFile(filepath.Join(s.opts.DataDir, "front.yaml"))
	if err != nil {
		return cached
	}
	stats := GroupFronts(ParseNodeNames(body), len(tunnels))
	if len(stats) == 0 {
		return cached
	}
	perTunnel := make(map[string]int, len(tunnels))
	mixedMembers := 0
	mixedNodes, mixedTunnels := 0, 0
	for _, tunnel := range tunnels {
		if tunnel.Front == "" || !tunnel.Active {
			continue
		}
		perTunnel[tunnel.Region.Code]++
	}
	alive := s.aliveByRegion(ctx, stats)
	s.mu.Lock()
	if alive == nil {
		// The controller answered too late, which happens while mihomo runs the
		// front-group health checks. Reusing the last known counts keeps the
		// table readable instead of showing every region as dead.
		alive = s.regionAlive
	} else {
		s.regionAlive = alive
	}
	s.mu.Unlock()
	for i := range stats {
		stats[i].Tunnels = perTunnel[stats[i].Code]
		if count, ok := alive[stats[i].Code]; ok {
			stats[i].Alive = count
		}
		if stats[i].Major {
			continue
		}
		// Small regions are served by one shared bucket, so their node counts
		// fold into a single row that also carries the pool's tunnels.
		mixedMembers++
		mixedNodes += stats[i].Nodes
	}
	mixedTunnels = perTunnel[MixedRegion]
	if mixedMembers > 0 {
		stats = append(stats, RegionStat{
			Code:    MixedRegion,
			Label:   newRegion(MixedRegion).Label(),
			Nodes:   mixedNodes,
			Alive:   mixedAlive(stats),
			Tunnels: mixedTunnels,
			Members: mixedMembers,
		})
	}
	s.mu.Lock()
	s.regionStats = stats
	s.regionStatsAt = time.Now()
	s.mu.Unlock()
	return stats
}

// mixedAlive sums the alive node counts of the regions folded into the mixed
// bucket, so its row reports the pool's health rather than one country's.
func mixedAlive(stats []RegionStat) int {
	total := 0
	for _, stat := range stats {
		if stat.Major || stat.Code == MixedRegion {
			continue
		}
		total += stat.Alive
	}
	return total
}

// aliveByRegion counts the nodes mihomo currently considers alive per region.
// The controller is the only source for that, so a failure simply leaves the
// counts at zero.
func (s *Supervisor) aliveByRegion(ctx context.Context, stats []RegionStat) map[string]int {
	client := s.ControllerClient()
	if client == nil {
		return nil
	}
	nodes := s.frontPoolProxies(ctx, client)
	if len(nodes) == 0 {
		return nil
	}
	counts := make(map[string]int, len(stats))
	known := make(map[string]struct{}, len(stats))
	for _, stat := range stats {
		known[stat.Code] = struct{}{}
	}
	for _, node := range nodes {
		if !node.Alive {
			continue
		}
		code := RegionOf(node.Name).Code
		if _, ok := known[code]; !ok {
			continue
		}
		counts[code]++
	}
	return counts
}

// frontPoolProxies reads the nodes of the front pool. A plain render keeps them
// in front; a sharded render splits the pool into one hard-linked copy per chain
// shard, so the single-name lookup finds nothing and the region table used to
// report every region as dead. Any copy holds the whole pool, so the first one
// that answers is enough.
func (s *Supervisor) frontPoolProxies(ctx context.Context, client *Client) []ProxyNode {
	if nodes, err := client.ProviderProxies(ctx, SubscriptionProvider); err == nil && len(nodes) > 0 {
		return nodes
	}
	names, err := client.ProviderNames(ctx)
	if err != nil {
		return nil
	}
	for _, name := range names {
		if !strings.HasPrefix(name, frontProviderPrefix) {
			continue
		}
		if nodes, err := client.ProviderProxies(ctx, name); err == nil && len(nodes) > 0 {
			return nodes
		}
	}
	return nil
}

// prefetchSubscription downloads the provider once before mihomo starts, since
// a file provider that does not exist yet fails config loading.
func (s *Supervisor) prefetchSubscription(ctx context.Context) error {
	var body []byte
	var lastErr error
	targets := subscriptionTargets(s.opts.SubscriptionURL, s.opts.SubscriptionProxy)
	if len(targets) > 1 {
		s.logger.Info("subscription download uses the proxy prefix", "component", "mihomo", "event", "subscription_via_proxy",
			"proxy", s.opts.SubscriptionProxy, "url", targets[0])
	}
	for _, target := range targets {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		request.Header.Set("User-Agent", "opencode2api")
		resp, err := s.http.Do(request)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			resp.Body.Close()
			lastErr = fmt.Errorf("subscription download: HTTP %d", resp.StatusCode)
			continue
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBytes))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if len(body) == 0 {
			lastErr = errors.New("subscription download returned an empty body")
			continue
		}
		break
	}
	if len(body) == 0 {
		if lastErr == nil {
			lastErr = errors.New("subscription download failed")
		}
		return lastErr
	}
	// A share-link list (plain or base64) is not a file provider mihomo can
	// load. Converting it here is what keeps the prefetched front.yaml usable:
	// without node names in it every tunnel dials WARP directly during the cold
	// start, and the whole pool comes up degraded.
	normalized, format, droppedLinks, err := NormalizeSubscription(body)
	if err != nil {
		return fmt.Errorf("subscription unusable: %w", err)
	}
	body, kept, dropped, truncated, cleanErr := CleanProxies(normalized, maxProviderNodes)
	if cleanErr != nil {
		return fmt.Errorf("subscription unusable: %w", cleanErr)
	}
	if format == SubscriptionFormatShareLink {
		s.logger.Info("subscription converted from share links", "helper", "prefetch",
			"nodes", kept, "dropped_links", droppedLinks)
	}
	if dropped > 0 {
		s.logger.Warn("subscription entries dropped as unusable", "helper", "prefetch", "dropped", dropped)
	}
	if truncated > 0 {
		s.logger.Warn("subscription truncated to the node cap", "helper", "prefetch",
			"kept", maxProviderNodes, "dropped", truncated)
	}
	// The same rule the periodic refresh follows: a document with no proxy in it
	// must never replace the pool on disk. The prefetch runs during a cold start
	// and after a rebuild, so writing an empty list here would leave every tunnel
	// in the stack without a front node even though the last usable pool is still
	// sitting in the file.
	if kept == 0 {
		return fmt.Errorf("prefetched subscription carries no proxy node")
	}
	return os.WriteFile(filepath.Join(s.opts.DataDir, "front.yaml"), body, 0o600)
}

// binaryPath finds the mihomo executable.
func (s *Supervisor) binaryPath() (string, error) {
	candidates := []string{}
	if s.opts.Binary != "" {
		candidates = append(candidates, s.opts.Binary)
	}
	if env := os.Getenv("MIHOMO_BIN"); env != "" {
		candidates = append(candidates, env)
	}
	// The kernel a previous start installed outside the data directory (the
	// Linux bootstrap puts it in the install dir) is remembered in the state
	// file. Without this candidate a config that lost mihomo.binary left every
	// tunnel down with "mihomo binary not found".
	if recorded := bootstrap.RecordedBinary(s.opts.DataDir); recorded != "" {
		candidates = append(candidates, recorded)
	}
	// The data-dir copy is the one bootstrap installs, and Windows keeps the
	// .exe suffix, so both names are probed: a restart from the admin page must
	// find the binary the previous start downloaded instead of reporting
	// "mihomo binary not found" and leaving the tunnels stopped.
	for _, name := range []string{"mihomo", "mihomo.exe"} {
		if found, err := exec.LookPath(name); err == nil {
			candidates = append(candidates, found)
		}
	}
	candidates = append(candidates,
		"/usr/local/bin/mihomo",
		"/usr/bin/mihomo",
		filepath.Join(s.opts.DataDir, "mihomo"),
		filepath.Join(s.opts.DataDir, "mihomo.exe"),
	)
	if found, err := exec.LookPath("mihomo"); err == nil {
		candidates = append([]string{found}, candidates...)
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	// Last resort: the Windows build carries mihomo inside the app, so unpack it
	// instead of failing the start. Without this a fresh install on a domestic
	// line could download a subscription yet never bring a single tunnel up.
	if path, err := bootstrap.InstallBundled(s.opts.DataDir, s.logger); err == nil && path != "" {
		return path, nil
	}
	return "", errors.New("mihomo binary not found: install mihomo or set mihomo.binary / MIHOMO_BIN")
}

// childEnv returns the parent environment with GOMEMLIMIT replaced when a
// per-child heap target is configured. exec passes duplicate names through and
// the child's lookup keeps the first match, so the inherited value is filtered
// instead of appending a second one.
func childEnv(memoryLimitMB int) []string {
	env := os.Environ()
	if memoryLimitMB <= 0 {
		return env
	}
	out := make([]string, 0, len(env)+1)
	for _, item := range env {
		if key, _, ok := strings.Cut(item, "="); ok && strings.EqualFold(key, "GOMEMLIMIT") {
			continue
		}
		out = append(out, item)
	}
	return append(out, fmt.Sprintf("GOMEMLIMIT=%dMiB", memoryLimitMB))
}

// spawn starts mihomo with the generated config and captures its log. The
// waiter tells the watchdog when the child dies on its own: it compares the
// process it started against the current one, so an intentional stop (which
// clears cmd before killing) never looks like a crash.
func (s *Supervisor) spawn(binary string) error {
	logFile, err := os.OpenFile(filepath.Join(s.opts.DataDir, "mihomo.log"),
		os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open mihomo log: %w", err)
	}
	cmd := exec.Command(binary, "-d", s.opts.DataDir, "-f", filepath.Join(s.opts.DataDir, configFileName))
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = processAttr()
	cmd.Env = childEnv(s.opts.MemoryLimitMB)
	s.mu.Lock()
	s.cmd = cmd
	s.mu.Unlock()
	started := make(chan error, 1)
	go func() {
		// The parent-death signal is delivered when the thread that spawned the
		// child exits, so that thread is pinned for the child's whole life. A
		// gateway killed with SIGKILL therefore takes mihomo with it instead of
		// leaving an orphan holding the tunnel ports.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := cmd.Start(); err != nil {
			logFile.Close()
			s.mu.Lock()
			if s.cmd == cmd {
				s.cmd = nil
				s.running = false
			}
			s.mu.Unlock()
			started <- err
			return
		}
		// Tie the child to this process before anyone waits on it, so an exit
		// cannot leave mihomo behind.
		attachChild(cmd)
		started <- nil
		// A stop that raced the fork must still win: nobody is tracking this
		// child any more, so end it here rather than leave it running.
		s.mu.Lock()
		tracked := s.cmd == cmd
		s.mu.Unlock()
		if !tracked {
			killProcessGroup(cmd)
		}
		_ = cmd.Wait()
		logFile.Close()
		s.mu.Lock()
		current := s.cmd == cmd
		if current {
			s.cmd = nil
			s.running = false
		}
		s.mu.Unlock()
		if !current {
			return
		}
		select {
		case s.exited <- struct{}{}:
		default:
		}
	}()
	if err := <-started; err != nil {
		return fmt.Errorf("start mihomo: %w", err)
	}
	return nil
}

// waitReady polls the controller until mihomo answers or the deadline passes.
func (s *Supervisor) waitReady(ctx context.Context) error {
	controller := s.opts.Controller
	if !strings.Contains(controller, "://") {
		controller = "http://" + controller
	}
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, controller+"/version", nil)
		if err == nil {
			if s.opts.Secret != "" {
				request.Header.Set("Authorization", "Bearer "+s.opts.Secret)
			}
			resp, err := s.http.Do(request)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return nil
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("mihomo controller did not become ready")
}

// egressLoop probes every tunnel for its public address on a slow schedule. A
// tunnel that answered is re-checked every egressHealthyInterval; one that
// failed is retried sooner, because the first probe can race the MASQUE
// handshake and the UI should not show a cold-start artefact as a dead tunnel.
func (s *Supervisor) egressLoop(ctx context.Context) {
	if !s.waitRuntimeForProbe(ctx) {
		return
	}
	s.probeEgress(ctx)
	ticker := time.NewTicker(egressTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// The pool empties at 00:00 UTC whether or not a rebuild happens to
			// run, so a quiet night still starts with a clean slate.
			if s.exitPool != nil {
				s.exitPool.rollover(time.Now())
			}
			s.probeEgress(ctx)
		}
	}
}

// waitRuntimeForProbe blocks until the tunnel runtime is up and its listeners
// have settled, so the first probe measures tunnels that exist. It gives up when
// the supervisor stops.
func (s *Supervisor) waitRuntimeForProbe(ctx context.Context) bool {
	for {
		if err := ctx.Err(); err != nil {
			return false
		}
		if s.Ready() {
			// Listener sockets are bound just after the controller answers; a
			// short settle keeps the first probe off a half-open socket.
			select {
			case <-ctx.Done():
				return false
			case <-time.After(5 * time.Second):
			}
			return s.Ready()
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(2 * time.Second):
		}
	}
}

// egressDue reports whether one tunnel is due for another probe.
func (s *Supervisor) egressDue(provider string, now time.Time) bool {
	return s.egressDueIn(provider, now, s.healthyProbeInterval())
}

// egressDueForTunnel is egressDue with the tunnel's role taken into account. A
// standby slot carries no traffic, so measuring it on the request cadence buys
// nothing until it is promoted, and the promotion re-checks it first. With a 3x
// pool that is two thirds of every probe round saved, which on one slow core is
// the difference between a pool that keeps up and one that spends its time
// measuring itself.
func (s *Supervisor) egressDueForTunnel(tunnel Tunnel, now time.Time) bool {
	if tunnel.Active {
		return s.egressDue(tunnel.Provider, now)
	}
	interval := scaleDuration(scaleDuration(egressHealthyInterval, standbyProbeFactor), s.hostSpeed())
	if s.chainOn() {
		interval = scaleDuration(chainedProbeInterval(s.probeRound), standbyProbeFactor)
	}
	return s.egressDueIn(tunnel.Provider, now, interval)
}

// egressDueIn is the cadence test itself: a tunnel that answers is re-checked
// after the healthy interval for its role, one that fails keeps the short
// backoff so a dead slot can still recover while the pool is short.
func (s *Supervisor) egressDueIn(provider string, now time.Time, healthy time.Duration) bool {
	last, seen := s.egress[provider]
	if !seen {
		return true
	}
	interval := healthy
	if last.Error != "" {
		interval = egressBackoff(s.egressFailures[provider])
		if interval > egressUnhealthyInterval {
			interval = egressUnhealthyInterval
		}
	}
	return now.Sub(last.CheckedAt) >= interval
}

// healthyProbeInterval is how often a tunnel that answered is re-checked. The
// chain makes every probe ride the first hop, so the cadence widens to half an
// hour there; a tunnel that fails keeps its short backoff, so recovery is not
// slowed down by the same change.
func (s *Supervisor) healthyProbeInterval() time.Duration {
	if s.chainOn() {
		return chainedProbeInterval(s.probeRound)
	}
	return egressHealthyInterval
}

// groupProbeGap is the youngest gap allowed between two whole-group sweeps of
// one front group, widened for the same quota reason as the exit probes.
func (s *Supervisor) groupProbeGap() time.Duration {
	if s.chainOn() {
		return chainedProbeInterval(s.probeRound)
	}
	return groupProbeInterval
}

// egressBackoff doubles the retry delay for each consecutive failure and stops
// at egressMaxBackoff. A single failure is the normal cold-start case, so it
// keeps the plain retry interval.
func egressBackoff(failures int) time.Duration {
	delay := egressFailedInterval
	for i := 1; i < failures; i++ {
		delay *= 2
		if delay >= egressMaxBackoff {
			return egressMaxBackoff
		}
	}
	return delay
}

// hostSpeed is the multiplier applied to probe deadlines: 1 on a fast core,
// higher on a weak NAS CPU.
func (s *Supervisor) hostSpeed() float64 {
	if s.speed <= 0 {
		return 1
	}
	return s.speed
}

// probeTimeout is how long one exit probe round may take on this host.
func (s *Supervisor) probeTimeout() time.Duration {
	base := egressProbeTimeout
	if s.opts.ProbeTimeout > 0 {
		base = s.opts.ProbeTimeout
	}
	return scaleDuration(base, s.hostSpeed())
}

// probeWorkers bounds how many probes run at once. Each probe makes mihomo
// health-check the front group behind that tunnel, so two at a time is already
// the widest fan-out the gateway causes. On a host that measures slower than the
// reference core the same fan-out competes with the traffic itself, so the pool
// measures one tunnel at a time instead.
func (s *Supervisor) probeWorkers() int {
	if s.hostSpeed() >= 1.5 {
		return 1
	}
	return egressProbeWorkers
}

// promotionProbeTimeout bounds the probe a promotion runs on a stale standby
// verdict.
func (s *Supervisor) promotionProbeTimeout() time.Duration {
	if timeout := s.probeTimeout(); timeout < promotionProbeTimeout {
		return timeout
	}
	return promotionProbeTimeout
}

// rebuildAfter is how many consecutive misses condemn a WARP device. A weak CPU
// answers slowly enough that a healthy tunnel can miss two quick rounds, so the
// bar rises with the host's slowness instead of destroying a live session.
func (s *Supervisor) rebuildAfter() int {
	strikes := int(s.hostSpeed() + 0.5)
	if strikes < 1 {
		strikes = 1
	}
	return egressRebuildAfter + strikes - 1
}

// probeEgress reads the Cloudflare trace through each listener, which is the
// only trustworthy source for the exit address: subscription labels lie.
func (s *Supervisor) probeEgress(ctx context.Context) {
	// A round fired before mihomo has finished loading marks every tunnel dead,
	// and those verdicts outlive the race: nothing re-probes them until the next
	// round, which on a chained host is half an hour away.
	if !s.Ready() {
		return
	}
	now := time.Now()
	s.mu.Lock()
	due := make([]Tunnel, 0, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		if s.egressDueForTunnel(tunnel, now) {
			due = append(due, tunnel)
		}
	}
	s.mu.Unlock()
	if len(due) == 0 {
		return
	}
	var wg sync.WaitGroup
	// Probing a tunnel makes mihomo health-check that tunnel's whole front
	// region, so the probes are the widest fan-out the gateway ever causes.
	// Two at a time keeps the peak down; the table just fills in a little
	// later than before.
	semaphore := make(chan struct{}, s.probeWorkers())
	for _, tunnel := range due {
		wg.Add(1)
		go func(tunnel Tunnel) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			egress := s.probeTunnel(ctx, tunnel)
			if egress.Error != "" {
				// A miss on a busy host is far more often a slow probe than a
				// dead node, so re-probe with a wider budget before blaming
				// anything. Re-testing the whole front group here instead would
				// health-check hundreds of nodes per failing tunnel, and several
				// tunnels failing together is exactly what saturates a weak CPU
				// and makes every probe miss.
				if retry := s.probeTunnelWith(ctx, tunnel, 2*s.probeTimeout(), 1); retry.Error == "" {
					egress = retry
				}
			}
			if s.recordEgress(tunnel, egress) {
				// Two misses are what condemn a device on a fast host. On any
				// host that can be a tunnel which is merely slow, and tearing
				// down a live WARP session is the expensive mistake, so give it
				// one relaxed probe before repointing or replacing it.
				if confirmed := s.probeTunnelWith(ctx, tunnel, 2*s.probeTimeout(), 1); confirmed.Error == "" {
					s.recordEgress(tunnel, confirmed)
					s.logger.Info("tunnel exit answered a relaxed probe, keeping the device",
						"component", "mihomo", "event", "tunnel_probe_tolerated",
						"provider", tunnel.Provider, "listener", tunnel.Listener,
						"latency_ms", confirmed.LatencyMS)
					return
				}
				// A front node going quiet condemns the tunnel far more often
				// than the WARP device does, and moving the tunnel off a pool
				// costs a provider rewrite and, before long, a fresh device.
				// Re-measure the pool the tunnel is already on (rate limited)
				// and give it one more probe before repointing it.
				if s.refreshFront(ctx, tunnel) {
					if retried := s.probeTunnelWith(ctx, tunnel, 2*s.probeTimeout(), 1); retried.Error == "" {
						s.recordEgress(tunnel, retried)
						s.logger.Info("front pool re-measured, tunnel kept on it",
							"component", "mihomo", "event", "tunnel_front_refreshed",
							"provider", tunnel.Provider, "listener", tunnel.Listener,
							"group", tunnel.Front, "latency_ms", retried.LatencyMS)
						return
					}
				}
				if s.repinFront(ctx, tunnel) {
					return
				}
				s.rebuildDeadTunnel(ctx, tunnel)
			} else if egress.Error != "" {
				s.mu.Lock()
				failures := s.egressFailures[tunnel.Provider]
				s.mu.Unlock()
				s.logger.Warn("tunnel exit probe failed", "component", "mihomo", "event", "tunnel_egress_failed",
					"provider", tunnel.Provider, "listener", tunnel.Listener,
					"failures", failures, "rebuild_after", s.rebuildAfter(), "error", egress.Error)
			}
		}(tunnel)
	}
	wg.Wait()
	s.advanceProbeRound()
	// Nothing answered while the host resolver was still in use: on an
	// IPv6-only exit host that is the resolver's fault far more often than the
	// front nodes', so switch mihomo to its own resolver once and let the next
	// round judge. The fallback is a rewrite plus a config reload, so it is
	// tried when the whole probe round is dead, not on a single failure.
	if s.opts.DNSFallback && !s.dnsFallbackActive() {
		s.mu.Lock()
		answered := 0
		for _, tunnel := range due {
			if egress, ok := s.egress[tunnel.Provider]; ok && egress.Error == "" {
				answered++
			}
		}
		s.mu.Unlock()
		if answered == 0 {
			s.renderDNSFallback(ctx, "no tunnel answered its exit probe while the host resolver was in use")
		}
	}
}

// resetProbeRamp puts the chained warm-up back at round zero, which the next
// sweep follows with the short intervals instead of the half-hour steady state.
func (s *Supervisor) resetProbeRamp() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.probeRound = 0
	s.probeRoundAt = time.Time{}
}

// advanceProbeRound counts a scheduled chained sweep. Retries of a failing
// tunnel fire far more often than the schedule, so the round advances only when
// the current interval has really elapsed; a subscription refresh resets both
// fields and the ramp starts over.
func (s *Supervisor) advanceProbeRound() {
	// Timed from the end of the sweep, not its start: a slow round on a weak
	// host takes minutes, and starting the next interval at the beginning
	// shortened the gap by that much.
	now := time.Now()
	s.mu.Lock()
	if !s.chainOn() {
		s.mu.Unlock()
		return
	}
	if !s.probeRoundAt.IsZero() && now.Sub(s.probeRoundAt) < chainedProbeInterval(s.probeRound) {
		s.mu.Unlock()
		return
	}
	s.probeRound++
	s.probeRoundAt = now
	round := s.probeRound
	next := chainedProbeInterval(round)
	s.mu.Unlock()
	s.logger.Info("chained probe cadence advanced", "component", "mihomo",
		"event", "probe_round", "round", round, "next_in", next.String())
}

// recordRegionDelay keeps a running average of the time a region takes, which
// the front allocation uses as a tie-break. The caller holds s.mu.
func (s *Supervisor) recordRegionDelay(code string, latencyMS int64) {
	if code == "" || latencyMS <= 0 {
		return
	}
	if s.regionDelays == nil {
		s.regionDelays = make(map[string]time.Duration)
	}
	sample := time.Duration(latencyMS) * time.Millisecond
	if previous, ok := s.regionDelays[code]; ok {
		s.regionDelays[code] = (previous*3 + sample) / 4
		return
	}
	s.regionDelays[code] = sample
}

// regionDelaySnapshot copies the measured per-region latency for the allocator.
func (s *Supervisor) regionDelaySnapshot() map[string]time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.regionDelays) == 0 {
		return nil
	}
	snapshot := make(map[string]time.Duration, len(s.regionDelays))
	for code, delay := range s.regionDelays {
		snapshot[code] = delay
	}
	return snapshot
}

// exitAction is what a fresh exit address means for the tunnel that drew it.
type exitAction int

const (
	// exitAccept keeps the device: the address is outside every condemned /64.
	exitAccept exitAction = iota
	// exitRebuild replaces the device, because the range is condemned but this
	// tunnel still has rebuilds left to find a different one.
	exitRebuild
	// exitRecycle moves the tunnel to another front node and region: the budget
	// for this range is spent, so another device cannot help.
	exitRecycle
	// exitReplayCapped keeps the blocked device as it is: the tunnel has spent
	// its whole daily rebuild allowance and another one is not on offer.
	exitReplayCapped
)

// exitVerdict compares a fresh exit with the pool's marks. The upstream limit is
// counted per /64, so with prefixBlock a sibling of a condemned address counts as
// condemned too. A tunnel gets prefixRetry rebuilds — each on the next node of
// its own region, which draws from a different /64 — before the range is treated
// as exhausted for it and the tunnel is moved off the front node and region.
func (s *Supervisor) exitVerdict(provider, ip string) (exitAction, string) {
	if s.exitPool == nil {
		return exitAccept, ""
	}
	reason, blocked := s.exitPool.blocked(ip, s.prefixBlock)
	if !blocked {
		return exitAccept, ""
	}
	attempts := s.exitBlockedAttempts(provider)
	// The replacement device often draws a block the pool has already retired,
	// and rebuilding it again straight away only destroys the device that was
	// just registered. One rebuild per slot per cooldown keeps a bad draw from
	// becoming a registration storm; the slot keeps serving as "blocked" until
	// the cooldown passes.
	if at, rebuilt := s.replayAt[provider]; rebuilt && time.Since(at) < replayCooldown {
		return exitReplayCapped, reason + " (rebuild cooldown)"
	}
	replay := s.exitPool.allowReplay(provider)
	if !replay && s.fastRecoveryLocked() {
		// A pool below half is an outage, not a spent allowance: leaving the tunnel
		// on a condemned exit is what keeps it out of the pool, so the daily replay
		// budget stops mattering here.
		replay = true
	}
	switch {
	case attempts <= s.prefixRetryLimit() && replay:
		if s.replayAt == nil {
			s.replayAt = map[string]time.Time{}
		}
		s.replayAt[provider] = time.Now()
		return exitRebuild, reason
	case replay:
		return exitRecycle, reason
	default:
		return exitReplayCapped, reason
	}
}

// recordEgress stores one probe result and reports whether the tunnel has now
// failed often enough to have its device replaced. A success clears the streak.
func (s *Supervisor) recordEgress(tunnel Tunnel, egress Egress) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if egress.Error == "" {
		s.egress[tunnel.Provider] = egress
		delete(s.egressFailures, tunnel.Provider)
		// The probe is the only thing that can prove a tunnel still works, so it
		// is what keeps the status identifier honest: without this, a slot that
		// was repaired once would keep saying ready long after it died. A device
		// interface address is not an exit, so it cannot make the slot usable.
		// A trace probe proves reachability, not quota: an exit the upstream
		// already answered 429 to stays rate limited until its device is
		// replaced, otherwise every probe would send the same limited exit back
		// into the request pool for another round of 429s.
		if current, _ := s.statusOfLocked(tunnel.Provider); current == StatusRateLimited {
			// keep the verdict
		} else if s.exitAcceptable(egress.IP) {
			s.setStatusLocked(tunnel.Provider, StatusReady, "")
		} else {
			s.setStatusLocked(tunnel.Provider, StatusCreating, "device interface address only")
		}
		s.recordRegionDelay(tunnel.Region.Code, egress.LatencyMS)
		// A fresh address only has to be compared with today's verdicts: the mark
		// is set by a device that was replaced minutes ago, and the same address
		// can come back on the new one. Such a tunnel answers the trace probe
		// fine, so nothing else in this path would ever notice it.
		if ip := exitIPv6FromEgress(egress); ip != "" && s.exitPool != nil {
			s.exitPool.observe(ip)
			switch action, reason := s.exitVerdict(tunnel.Provider, ip); action {
			case exitRebuild:
				// The rebuild takes the supervisor lock, which this path holds.
				go s.rebuildRetiredExit(tunnel, ip, reason)
				// No "online" headline: the device is about to be replaced, and
				// the replacement announces itself once it has an exit.
				return false
			case exitRecycle:
				go s.recycleBlockedExit(tunnel, reason)
				return false
			case exitReplayCapped:
				s.logger.Warn("retired exit kept: today's rebuild cap is reached",
					"component", "mihomo", "event", "exit_pool_replay_capped",
					"provider", tunnel.Provider, "ipv6", ip, "reason", reason, "cap", exitPoolReplaysPerDay)
			default:
				// A clean answer resets the range budget: the next blocked address
				// is a new problem, not a continuation of this one. The rebuild
				// cooldown goes with it, so a working replacement is not held back
				// by the stamp of the rebuild that produced it.
				delete(s.exitPrefixAttempts, tunnel.Provider)
				delete(s.replayAt, tunnel.Provider)
			}
		}
		// A tunnel that just came up is announced here, once its exit is known.
		if index, pending := s.takeTunnelAnnounce(tunnel.Provider, time.Now()); pending {
			s.logger.Info("tunnel device online", "component", "mihomo",
				"event", "tunnel_device_online", "tunnel", index,
				"provider", tunnel.Provider, "ipv6", exitIPv6FromEgress(egress))
		}
		return false
	}
	// A miss below the strike threshold is not a verdict. Storing it would flip
	// a tunnel that answered seconds ago to unhealthy, and a busy host misses
	// probes for no reason other than CPU: the table keeps the last good exit
	// until the tunnel is actually condemned.
	s.egressFailures[tunnel.Provider]++
	if s.egressFailures[tunnel.Provider] < s.rebuildAfter() {
		if _, ok := s.egress[tunnel.Provider]; !ok {
			s.egress[tunnel.Provider] = egress
		}
		return false
	}
	s.egress[tunnel.Provider] = egress
	s.setStatusLocked(tunnel.Provider, StatusDead, egress.Error)
	// Clear the streak before rebuilding: the replacement device starts with a
	// clean slate instead of triggering another rebuild on its first probe.
	delete(s.egressFailures, tunnel.Provider)
	return true
}

// rebuildRetiredExit replaces a device whose fresh exit address the pool has
// already condemned. Such an address answers the trace probe perfectly, so
// without this comparison the tunnel would sit in the table looking healthy
// while everything behind it is answered from a dead exit; the probes alone
// only condemn it after a full failure streak.
func (s *Supervisor) rebuildRetiredExit(tunnel Tunnel, ip, reason string) {
	s.mu.Lock()
	if s.exitReplayInflight == nil {
		s.exitReplayInflight = map[string]bool{}
	}
	busy := s.exitReplayInflight[tunnel.Provider]
	if !busy {
		s.exitReplayInflight[tunnel.Provider] = true
	}
	s.mu.Unlock()
	if busy {
		return
	}
	defer func() {
		s.mu.Lock()
		delete(s.exitReplayInflight, tunnel.Provider)
		s.mu.Unlock()
	}()
	// A request slot that loses its exit is refilled before anything else: the
	// standby pool exists so that traffic keeps flowing, and the device this swap
	// drops is parked in a standby slot, where hunting for a new exit by walking
	// front nodes costs no requests.
	if tunnel.Active && s.RefillFromStandby(context.Background(), tunnel.Provider) {
		s.mu.Lock()
		delete(s.egress, tunnel.Provider)
		delete(s.egressFailures, tunnel.Provider)
		s.mu.Unlock()
		s.logger.Info("retired exit handed to the standby pool", "component", "mihomo",
			"event", "exit_retired_to_standby", "provider", tunnel.Provider,
			"ipv6", ip, "reason", reason)
		return
	}
	// Registration outlives the probe that found this: it has to survive a
	// runtime swap long enough to write the new account.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	s.logger.Warn("tunnel came up on a retired exit; rebuilding its WARP device",
		"component", "mihomo", "event", "exit_pool_replay",
		"provider", tunnel.Provider, "ipv6", ip, "reason", reason,
		"prefix", exitPrefixOf(ip))
	// The next node of the tunnel's own region is asked for a new exit: the
	// retry budget exists to find a different /64, and a neighbour node is what
	// draws from one. Only when the budget is spent does recycleBlockedExit move
	// the tunnel to another front node and region.
	// Rotate the front nodes on this device first: a fresh /64 is what the pool
	// needs, and it does not cost a registration.
	if s.rotateFrontForNewExit(ctx, tunnel, ip) {
		s.mu.Lock()
		delete(s.egress, tunnel.Provider)
		delete(s.egressFailures, tunnel.Provider)
		s.mu.Unlock()
		s.logger.Info("retired exit replaced by rotating the front node", "component", "mihomo",
			"event", "exit_pool_moved_by_front", "provider", tunnel.Provider,
			"ipv6", ip, "reason", reason)
		return
	}
	if err := s.RotateAccountSameRegion(ctx, tunnel.Provider); err != nil {
		s.logger.Error("retired-exit rebuild failed", "component", "mihomo",
			"event", "exit_pool_replay_failed", "provider", tunnel.Provider, "error", err)
		return
	}
	s.mu.Lock()
	// The table lists live exits only: a rebuilt tunnel judged on the stale entry
	// would look online until the next tick.
	delete(s.egress, tunnel.Provider)
	delete(s.egressFailures, tunnel.Provider)
	s.mu.Unlock()
	s.logger.Info("tunnel rebuilt away from a retired exit", "component", "mihomo",
		"event", "exit_pool_rebuilt", "provider", tunnel.Provider, "ipv6", ip, "reason", reason)
}

// MarkRateLimited condemns the address an upstream rate limit was answered
// from, under the reason the caller saw. The pool folds the address into its
// /64, so the replacement device is judged against the range rather than the one
// address that happened to carry the request.
func (s *Supervisor) MarkRateLimited(_ context.Context, provider, reason string) bool {
	if s == nil || s.exitPool == nil || provider == "" {
		return false
	}
	ip := s.exitIPv6(provider)
	if ip == "" {
		return false
	}
	if reason == "" {
		reason = "http_429"
	}
	marked := s.exitPool.retire(ip, reason)
	s.logger.Warn("exit address marked by an upstream rate limit", "component", "mihomo",
		"event", "exit_pool_marked", "provider", provider, "ipv6", ip,
		"reason", reason, "prefix", exitPrefixOf(ip), "new", marked)
	return marked
}

// exitBlockedAttempts counts one more rebuild spent on a blocked range for this
// route. The caller holds the supervisor lock.
func (s *Supervisor) exitBlockedAttempts(provider string) int {
	if s.exitPrefixAttempts == nil {
		s.exitPrefixAttempts = map[string]int{}
	}
	s.exitPrefixAttempts[provider]++
	return s.exitPrefixAttempts[provider]
}

// prefixRetryLimit is how many rebuilds one route spends on blocked /64s before
// the range is treated as exhausted for it.
func (s *Supervisor) prefixRetryLimit() int {
	if s.prefixRetry > 0 {
		return s.prefixRetry
	}
	return defaultExitPrefixRetry
}

// recycleBlockedExit moves a tunnel off a range the pool keeps handing back.
// Another device cannot help when every replacement draws the same /64, so the
// route is repointed at another front node — and, when the region itself is the
// problem, at another region — before the device is replaced again.
func (s *Supervisor) recycleBlockedExit(tunnel Tunnel, reason string) {
	// Same rule as a retired exit: a request slot is refilled from the standby
	// pool first, and the dropped device does its front walk out of the request
	// path.
	if tunnel.Active && s.RefillFromStandby(context.Background(), tunnel.Provider) {
		s.mu.Lock()
		delete(s.exitPrefixAttempts, tunnel.Provider)
		delete(s.egress, tunnel.Provider)
		delete(s.egressFailures, tunnel.Provider)
		s.mu.Unlock()
		s.logger.Info("blocked exit handed to the standby pool", "component", "mihomo",
			"event", "exit_retired_to_standby", "provider", tunnel.Provider, "reason", reason)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	s.logger.Warn("blocked exit range keeps coming back; moving the tunnel to another front node",
		"component", "mihomo", "event", "exit_pool_prefix_exhausted",
		"provider", tunnel.Provider, "reason", reason,
		"attempts", s.prefixRetryLimit(), "region", tunnel.Region.Code)
	if !s.repinFront(ctx, tunnel) {
		s.logger.Warn("no other front group accepted the tunnel; rebuilding in place",
			"component", "mihomo", "event", "exit_pool_prefix_repin_skipped",
			"provider", tunnel.Provider)
	}
	if err := s.RotateAccount(ctx, tunnel.Provider); err != nil {
		s.logger.Error("blocked-exit rebuild failed", "component", "mihomo",
			"event", "exit_pool_prefix_rebuild_failed", "provider", tunnel.Provider, "error", err)
		return
	}
	s.mu.Lock()
	delete(s.exitPrefixAttempts, tunnel.Provider)
	delete(s.egress, tunnel.Provider)
	delete(s.egressFailures, tunnel.Provider)
	s.mu.Unlock()
	s.logger.Info("tunnel recycled off a blocked range", "component", "mihomo",
		"event", "exit_pool_recycled", "provider", tunnel.Provider)
}

// exitRotateLoop re-registers one tunnel at a time so the exits cycle through
// each region's address bucket instead of a tunnel staying on the first exit it
// drew. On by default at half an hour per tunnel; a negative
// exit_rotate_seconds turns it off, because every cycle costs a registration.
func (s *Supervisor) exitRotateLoop(ctx context.Context) {
	interval := s.opts.ExitRotateInterval
	if interval <= 0 {
		return
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			s.rotateOneExit(ctx)
			timer.Reset(interval)
		}
	}
}

// rotateOneExit gives one tunnel a fresh node from its own region. The
// registration picker advances through that region's node list, so consecutive
// rotations leave from different nodes and draw from different /64s.
//
// Which tunnel takes the turn is weighted instead of round-robin: a tunnel that
// keeps drawing blocked /64s goes first, and among equals the one that has waited
// longest. A fixed cursor moved every tunnel in lockstep, which spends
// registrations on exits that are working while a repeat offender waits its turn.
func (s *Supervisor) rotateOneExit(ctx context.Context) {
	s.mu.Lock()
	tunnels := append([]Tunnel(nil), s.tunnels...)
	s.mu.Unlock()
	if len(tunnels) == 0 {
		return
	}
	tunnel, ok := s.pickExitToRotate(tunnels, time.Now())
	if !ok {
		return
	}
	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	if err := s.RotateAccountSameRegion(runCtx, tunnel.Provider); err != nil {
		s.logger.Warn("exit rotation failed", "component", "mihomo", "event", "exit_rotate_failed",
			"provider", tunnel.Provider, "error", err)
		return
	}
	s.mu.Lock()
	delete(s.exitPrefixAttempts, tunnel.Provider)
	s.mu.Unlock()
	s.logger.Info("exit rotated within the region bucket", "component", "mihomo",
		"event", "exit_rotated", "provider", tunnel.Provider, "region", tunnel.Region.Code)
}

// pickExitToRotate chooses the tunnel whose exit is most in need of a new node:
// each blocked /64 already spent on it counts as five minutes of waiting, so a
// tunnel that keeps drawing condemned ranges is served before a healthy one, and
// the rest take turns by how long ago they were last rotated.
func (s *Supervisor) pickExitToRotate(tunnels []Tunnel, now time.Time) (Tunnel, bool) {
	s.exitRotateMu.Lock()
	defer s.exitRotateMu.Unlock()
	if s.exitRotatedAt == nil {
		s.exitRotatedAt = map[string]time.Time{}
	}
	var best Tunnel
	bestScore := -1.0
	found := false
	for _, tunnel := range tunnels {
		if tunnel.Provider == "" || !tunnel.Active {
			continue
		}
		waited := 24 * time.Hour
		if at, seen := s.exitRotatedAt[tunnel.Provider]; seen {
			waited = now.Sub(at)
		}
		score := waited.Seconds() + 300*float64(s.exitPrefixAttempts[tunnel.Provider])
		if !found || score > bestScore {
			best, bestScore, found = tunnel, score, true
		}
	}
	if !found {
		return Tunnel{}, false
	}
	s.exitRotatedAt[best.Provider] = now
	// Serving the tunnel spends the credit its blocked /64s earned: otherwise a
	// repeat offender would take every consecutive turn.
	delete(s.exitPrefixAttempts, best.Provider)
	return best, true
}

// rebuildDeadTunnel replaces a WARP device whose MASQUE session stopped
// working. A new front node cannot revive a dead session, so the only fix is a
// new device; the spare tunnels in the pool carry the traffic meanwhile.
// frontRetryLimit is how many front nodes one exit acquisition may walk before
// the device is replaced.
func (s *Supervisor) frontRetryLimit() int {
	switch {
	case s.opts.FrontRetry < 0:
		return 0
	case s.opts.FrontRetry == 0:
		return defaultFrontRetry
	default:
		return s.opts.FrontRetry
	}
}

// rotateFrontForNewExit walks other front nodes on the device the tunnel already
// owns, dropping the tunnel's own connection before each probe: a WARP exit is
// drawn per connection, so reconnecting through another node usually lands on a
// different /64. Replacing the device burns a registration, so that only happens
// after this walk has failed to produce a new address.
func (s *Supervisor) rotateFrontForNewExit(ctx context.Context, tunnel Tunnel, oldIP string) bool {
	budget := s.frontRetryLimit()
	if budget <= 0 || tunnel.Front == "" {
		return false
	}
	if s.fastRecovery() {
		// Fewer than half the tunnels answer: a fresh device on the quickest node
		// brings the pool back faster than five connection drops would.
		s.logger.Info("pool is short; replacing the device instead of rotating front nodes",
			"component", "mihomo", "event", "exit_front_walk_skipped", "provider", tunnel.Provider)
		return false
	}
	return s.walkFrontsForNewExit(ctx, tunnel, oldIP, budget)
}

// walkFrontsForNewExit is the walk itself, with no opinion about how short the
// pool is. A standby slot uses it while the request pool recovers: its device is
// reused, and redialling through other nodes is the cheap way to draw a new
// address, so the short-pool shortcut does not apply to it.
func (s *Supervisor) walkFrontsForNewExit(ctx context.Context, tunnel Tunnel, oldIP string, budget int) bool {
	for attempt := 1; attempt <= budget; attempt++ {
		if err := ctx.Err(); err != nil {
			return false
		}
		node, ok := s.RotateFront(ctx, tunnel.Provider)
		if !ok {
			return false
		}
		egress := s.probeTunnel(ctx, tunnel)
		ip := exitIPv6FromEgress(egress)
		if egress.Error != "" || ip == "" {
			s.logger.Warn("reconnected tunnel did not answer the probe", "component", "mihomo",
				"event", "exit_front_rotate_probe_failed", "provider", tunnel.Provider,
				"node", node, "attempt", attempt, "budget", budget, "error", egress.Error)
			continue
		}
		if s.exitPool != nil {
			s.exitPool.observe(ip)
		}
		if oldIP != "" && ip == oldIP {
			s.logger.Info("front rotation kept the same exit address", "component", "mihomo",
				"event", "exit_front_rotate_same", "provider", tunnel.Provider,
				"node", node, "attempt", attempt, "ipv6", ip)
			continue
		}
		if s.exitPool != nil {
			if reason, blocked := s.exitPool.blocked(ip, s.prefixBlock); blocked {
				s.logger.Warn("front rotation landed in a retired range", "component", "mihomo",
					"event", "exit_front_rotate_blocked", "provider", tunnel.Provider,
					"node", node, "attempt", attempt, "ipv6", ip,
					"prefix", exitPrefixOf(ip), "reason", reason)
				continue
			}
		}
		s.mu.Lock()
		s.egress[tunnel.Provider] = egress
		delete(s.egressFailures, tunnel.Provider)
		delete(s.exitPrefixAttempts, tunnel.Provider)
		s.mu.Unlock()
		s.logger.Info("exit moved to a new address by rotating the front node", "component", "mihomo",
			"event", "exit_moved_by_front_rotation", "provider", tunnel.Provider,
			"node", node, "attempt", attempt, "from", oldIP, "to", ip, "prefix", exitPrefixOf(ip))
		return true
	}
	return false
}

func (s *Supervisor) rebuildDeadTunnel(ctx context.Context, tunnel Tunnel) {
	// The address this device answered from is what gets condemned: the device
	// itself is being thrown away, so nothing will probe that exit again, and a
	// replacement that draws the same address has to be caught by the pool.
	if s.exitPool != nil {
		if ip := s.exitIPv6(tunnel.Provider); ip != "" {
			s.exitPool.retire(ip, "exit stopped answering")
		}
	}
	// A request slot that stopped answering is the case the standby pool exists
	// for: take a ready device and leave the front-node walk that hunts a new
	// exit to the slot receiving the dead one. Registering here instead keeps the
	// listener without a route for minutes while spares sit ready, which is what
	// the pool is supposed to make unnecessary.
	if tunnel.Active && s.RefillFromStandby(context.WithoutCancel(ctx), tunnel.Provider) {
		s.mu.Lock()
		delete(s.egress, tunnel.Provider)
		delete(s.egressFailures, tunnel.Provider)
		s.mu.Unlock()
		s.logger.Info("dead exit handed to the standby pool", "component", "mihomo",
			"event", "exit_retired_to_standby", "provider", tunnel.Provider)
		return
	}
	s.logger.Warn("tunnel exit stopped answering; rebuilding its WARP device",
		"component", "mihomo", "event", "tunnel_rebuild_started",
		"provider", tunnel.Provider, "failures", egressRebuildAfter)
	// Registration must not inherit the probe's deadline, and it should survive
	// a runtime swap long enough to finish writing the account.
	rebuildCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	// Five front nodes first, each on a fresh connection; the device only goes
	// when the walk cannot move the exit off the address that stopped answering.
	if s.rotateFrontForNewExit(rebuildCtx, tunnel, s.exitIPv6(tunnel.Provider)) {
		return
	}
	if err := s.RotateAccount(rebuildCtx, tunnel.Provider); err != nil {
		s.logger.Error("tunnel rebuild failed", "component", "mihomo", "event", "tunnel_rebuild_failed",
			"provider", tunnel.Provider, "error", err)
		return
	}
	s.mu.Lock()
	// Judge the fresh device on the next tick: the table lists only live exits,
	// so a rebuilt tunnel that waits out a whole interval stays invisible.
	delete(s.egress, tunnel.Provider)
	delete(s.egressFailures, tunnel.Provider)
	s.mu.Unlock()
	s.logger.Info("tunnel device rebuilt", "component", "mihomo", "event", "tunnel_rebuilt",
		"provider", tunnel.Provider)
}

// repinFront moves a tunnel onto another region's front group before its WARP
// device is replaced. A tunnel that stops answering usually lost the front node
// it dials through, not its device: rebinding the provider file re-points the
// route in about a second, while enrolling a new device burns a Cloudflare
// account and leaves the dead route in place. Every candidate is judged by the
// same echo probe, and the original binding is restored when none of them work.
func (s *Supervisor) repinFront(ctx context.Context, tunnel Tunnel) bool {
	if s.api == nil || tunnel.Front == "" {
		return false
	}
	attempted := 0
	for _, front := range s.frontCandidates(tunnel.Front) {
		if attempted >= maxFrontRepinAttempts {
			break
		}
		attempted++
		if err := s.bindFront(ctx, tunnel, front); err != nil {
			s.logger.Warn("front rebind failed", "component", "mihomo",
				"event", "tunnel_repin_failed", "provider", tunnel.Provider,
				"front", front, "error", err)
			continue
		}
		egress := s.probeTunnel(ctx, tunnel)
		if egress.Error != "" {
			continue
		}
		s.mu.Lock()
		for i := range s.tunnels {
			if s.tunnels[i].Provider == tunnel.Provider {
				s.tunnels[i].Front = front
			}
		}
		// The next probe should report the recovered route, not the failure.
		delete(s.egress, tunnel.Provider)
		delete(s.egressFailures, tunnel.Provider)
		s.mu.Unlock()
		s.logger.Info("tunnel moved to another front group", "component", "mihomo",
			"event", "tunnel_repinned", "provider", tunnel.Provider,
			"from", tunnel.Front, "to", front, "egress", egress.IP)
		return true
	}
	if attempted > 0 {
		if err := s.bindFront(ctx, tunnel, tunnel.Front); err != nil {
			s.logger.Warn("front rebind back failed", "component", "mihomo",
				"event", "tunnel_repin_failed", "provider", tunnel.Provider,
				"front", tunnel.Front, "error", err)
		}
	}
	return false
}

// pinDistinctFronts gives every tunnel its own first hop. A tunnel dials through
// its frontpick group, which is a selector: left alone it keeps whichever node
// its url-test sibling happened to pick, so every device of a region would leave
// through the same node and look like one client. Walking the group's members in
// turn hands each device a different source, which is what keeps the exits of one
// deployment apart instead of concentrating them on one host.
func (s *Supervisor) pinDistinctFronts(ctx context.Context) {
	client := s.ControllerClient()
	if client == nil {
		return
	}
	s.mu.Lock()
	tunnels := append([]Tunnel(nil), s.tunnels...)
	s.mu.Unlock()
	turns := make(map[string]int, len(tunnels))
	pinned := 0
	for _, tunnel := range tunnels {
		if tunnel.Front == "" || tunnel.Provider == "" {
			continue
		}
		members, err := client.GroupMembers(ctx, tunnel.Front)
		if err != nil || len(members) == 0 {
			continue
		}
		node := members[turns[tunnel.Front]%len(members)]
		turns[tunnel.Front]++
		if err := client.SelectGroup(ctx, RegPickGroupFor(tunnel.Index), node); err != nil {
			s.logger.Debug("front node could not be pinned to a tunnel", "component", "mihomo",
				"event", "front_pin_failed", "provider", tunnel.Provider, "node", node, "error", err)
			continue
		}
		pinned++
	}
	if pinned > 0 {
		s.logger.Info("front nodes spread over the devices", "component", "mihomo",
			"event", "front_pinned", "tunnels", pinned, "groups", len(turns))
	}
}

// pinDistinctFrontsLoop waits for the runtime to answer before pinning: the
// controller rejects a selector write while the config is still coming up, and a
// pinned state only means something once the groups exist.
func (s *Supervisor) pinDistinctFrontsLoop(ctx context.Context) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if !s.Ready() {
				timer.Reset(5 * time.Second)
				continue
			}
			s.pinDistinctFronts(ctx)
			return
		}
	}
}

// bindFront rewrites one tunnel's provider file with a different dialer group
// and reloads just that provider, so the swap does not disturb other tunnels.
func (s *Supervisor) bindFront(ctx context.Context, tunnel Tunnel, front string) error {
	account := tunnel.Account
	if !usableAccount(account) {
		stored, ok := s.store.load(tunnel.Provider)
		if !ok {
			return fmt.Errorf("mihomo: no account for %s", tunnel.Provider)
		}
		account = stored
	}
	path := filepath.Join(s.opts.DataDir, "providers", tunnel.Provider+".yaml")
	if err := os.WriteFile(path, ProviderYAML(tunnel.Index, account, DataDialer(tunnel.Index, front)), 0o600); err != nil {
		return fmt.Errorf("write provider %s: %w", tunnel.Provider, err)
	}
	if err := s.rotateProvider(ctx, tunnel.Provider); err != nil {
		return fmt.Errorf("reload provider %s: %w", tunnel.Provider, err)
	}
	return nil
}

// rotateProvider reloads one provider, and falls back to a whole-config reload
// when mihomo does not know that provider yet. A slot that enrolled its first
// device after the last render has no block to reload, so the per-slot PUT keeps
// answering 404 and the slot would never join the pool: that is what left the
// standby side short on hosts where some registrations landed late.
func (s *Supervisor) rotateProvider(ctx context.Context, provider string) error {
	client := s.ControllerClient()
	if client == nil {
		return errors.New("mihomo: controller client unavailable")
	}
	err := client.RotateProvider(ctx, provider)
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		return err
	}
	account, ok := s.store.load(provider)
	if !ok {
		return err
	}
	s.mu.Lock()
	for i := range s.tunnels {
		if s.tunnels[i].Provider == provider {
			s.tunnels[i].Account = account
		}
	}
	tunnels := append([]Tunnel(nil), s.tunnels...)
	s.mu.Unlock()
	if renderErr := s.render(ctx, tunnels); renderErr != nil {
		return fmt.Errorf("reload provider %s: %w", provider, renderErr)
	}
	if reloadErr := client.Reload(ctx, filepath.Join(s.opts.DataDir, configFileName)); reloadErr != nil {
		return fmt.Errorf("reload provider %s: %w", provider, reloadErr)
	}
	s.logger.Info("provider was missing from the running config, pool reloaded",
		"component", "mihomo", "event", "provider_added_by_reload", "provider", provider)
	return nil
}

// frontCandidates lists the other front groups in a stable order, so a tunnel
// whose region went dark has a deterministic set of alternatives to try.
func (s *Supervisor) frontCandidates(current string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := make(map[string]bool, len(s.tunnels))
	out := make([]string, 0, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		front := tunnel.Front
		if front == "" || front == current || seen[front] {
			continue
		}
		seen[front] = true
		out = append(out, front)
	}
	sort.Strings(out)
	return out
}

// groupProbeAllowed rate-limits whole-group health checks: each one probes every
// node of that region, so one sweep per group per interval is the most a small
// host can absorb. Several tunnels sharing a group must not stack their sweeps.
func (s *Supervisor) groupProbeAllowed(group string) bool {
	if group == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.groupProbeAt == nil {
		s.groupProbeAt = make(map[string]time.Time)
	}
	if last, ok := s.groupProbeAt[group]; ok && time.Since(last) < s.groupProbeGap() {
		return false
	}
	s.groupProbeAt[group] = time.Now()
	return true
}

// refreshFront re-runs mihomo's health check for one tunnel's front group. The
// groups are lazy url-test pools: a group keeps dialling the node it picked for
// as long as that node is still the fastest recorded one, so a node that died
// silently breaks its tunnel until something forces a new measurement.
func (s *Supervisor) refreshFront(ctx context.Context, tunnel Tunnel) bool {
	if s.api == nil || tunnel.Front == "" {
		return false
	}
	// A pool of a thousand nodes takes far longer than the per-node timeout to
	// walk, so the budget is generous: the probe itself is per node, this bounds
	// the whole sweep. The call is rate limited per group, so a tunnel that keeps
	// failing cannot turn every probe round into a full sweep.
	if !s.groupProbeAllowed(tunnel.Front) {
		return false
	}
	checkCtx, cancel := context.WithTimeout(ctx, scaleDuration(60*time.Second, s.hostSpeed()))
	defer cancel()
	if err := s.api.HealthCheckGroup(checkCtx, tunnel.Front, FrontHealthURL, scaleDuration(5*time.Second, s.hostSpeed())); err != nil {
		s.logger.Warn("front group health check failed", "component", "mihomo",
			"event", "front_healthcheck_failed", "group", tunnel.Front, "error", err)
	}
	return true
}

// probeTunnel asks the Cloudflare trace through one tunnel. A few attempts
// cover the MASQUE cold start, where the first handshake can fail on the
// endpoint certificate before the tunnel warms up; each attempt walks the next
// trace target so one dead endpoint cannot condemn a healthy device.
func (s *Supervisor) probeTunnel(ctx context.Context, tunnel Tunnel) Egress {
	return s.probeTunnelWith(ctx, tunnel, s.probeTimeout(), 3)
}

// probeTunnelWith is probeTunnel with an explicit deadline and attempt count,
// so a slow host can be re-tested with a generous budget before its device is
// declared dead.
func (s *Supervisor) probeTunnelWith(ctx context.Context, tunnel Tunnel, timeout time.Duration, attempts int) Egress {
	if attempts < 1 {
		attempts = 1
	}
	egress := Egress{Provider: tunnel.Provider, Listener: tunnel.Listener, CheckedAt: time.Now().UTC()}
	// Keep every miss: an operator reading the log needs to know which endpoint
	// failed, and the old single-error form made a dead resolver address look
	// exactly like a dead tunnel.
	failures := make([]string, 0, attempts)
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			failures = append(failures, "context: "+err.Error())
			break
		}
		target := traceTargets[attempt%len(traceTargets)]
		probeCtx, cancel := context.WithTimeout(ctx, timeout)
		result, err := s.probeTraceTarget(probeCtx, tunnel, target, timeout)
		cancel()
		if err == nil {
			return result
		}
		failures = append(failures, target.ServerName+": "+err.Error())
		if attempt < attempts-1 {
			select {
			case <-ctx.Done():
				failures = append(failures, "context: "+ctx.Err().Error())
				attempt = attempts
			case <-time.After(2 * time.Second):
			}
		}
	}
	if len(failures) > 0 {
		egress.Error = "trace targets failed: " + strings.Join(failures, "; ")
	} else {
		egress.Error = "trace failed"
	}
	return egress
}

// probeTraceTarget asks one trace endpoint through the tunnel and turns the
// answer into an Egress. The tunnel carries the WARP address in ip=, so the
// reported address is the exit, not this host's.
func (s *Supervisor) probeTraceTarget(ctx context.Context, tunnel Tunnel, target traceTarget, timeout time.Duration) (Egress, error) {
	egress := Egress{Provider: tunnel.Provider, Listener: tunnel.Listener, CheckedAt: time.Now().UTC()}
	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
			return dialSOCKS5(dialCtx, tunnel.Listener, target.Addr)
		},
		TLSClientConfig: &tls.Config{ServerName: target.ServerName, MinVersion: tls.VersionTLS12, RootCAs: traceRootCAs},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+target.ServerName+target.Path, nil)
	if err != nil {
		return egress, err
	}
	started := time.Now()
	resp, err := client.Do(request)
	if err != nil {
		return egress, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return egress, fmt.Errorf("trace HTTP %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	egress.LatencyMS = time.Since(started).Milliseconds()
	for _, line := range strings.Split(string(body), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "ip":
			egress.IP = value
		case "loc":
			egress.COLO = value
		case "warp":
			egress.Warp = value == "on"
		}
	}
	if egress.IP == "" {
		return egress, fmt.Errorf("trace returned no address")
	}
	return egress, nil
}

// localAddress returns the host address used when no front nodes exist; kept
// for logging so an operator can see which source registered the devices.
func localAddress() string {
	conn, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		return ""
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return addr.IP.String()
	}
	return ""
}
