package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"opencode2api/internal/config"
	"opencode2api/internal/mihomo"
	"opencode2api/internal/quietproc"
)

// providerRotator is the one controller call the gateway needs: reload a proxy
// provider. It is an interface so the rotator can be tested without mihomo.
type providerRotator interface {
	RotateProvider(ctx context.Context, name string) error
}

// accountRotator re-registers the WARP device behind a provider, so rotating a
// tunnel means a fresh device and a fresh public address, not just a provider
// reload.
type accountRotator interface {
	RotateAccount(ctx context.Context, provider string) error
}

// rateLimitMarker is the optional half of accountRotator: it lets the rotator
// tell the pool why the current exit is being thrown away before the
// replacement is enrolled.
type rateLimitMarker interface {
	MarkRateLimited(ctx context.Context, provider, reason string) bool
}

// sameRegionRotator asks for another node inside the tunnel's own region, since
// the limit is counted per /64 and the next node of the same country draws a
// different one.
type sameRegionRotator interface {
	RotateAccountSameRegion(ctx context.Context, provider string) error
}

// limitNotifier counts rate limits per exit address.
type limitNotifier interface {
	NoteRateLimited(ctx context.Context, provider, reason string) bool
}

// standbyRefiller swaps a warm standby device into a request slot without
// registering anything.
type standbyRefiller interface {
	RefillFromStandby(ctx context.Context, provider string) bool
}

// tunnelRotator replaces the egress behind one regional listener.
//
// A rotation is two steps. The optional rotate command swaps the account inside
// the provider file, then the controller call makes mihomo re-read that file.
// Only the named provider is rebuilt, so every other tunnel keeps its sockets
// and its current egress address.
//
// Rotations are bounded per provider: a minimum interval keeps a burst of 429s
// from re-dialling faster than mihomo can, and a per-minute cap keeps one region
// from draining the account pool.
type tunnelRotator struct {
	cfg    config.MihomoConfig
	client providerRotator
	// raw is the concrete controller client, so the subscription side can share
	// it instead of dialling the controller twice.
	raw *mihomo.Client
	// accounts, when set, owns registration; a rotation then replaces the WARP
	// device behind the provider instead of only reloading the file.
	accounts accountRotator
	logger   *slog.Logger
	timeout  time.Duration
	// run schedules a background rebuild; nil means "start a goroutine".
	run func(func())

	// standby, when set, can move a warm spare device into a request slot
	// without a registration.
	standby standbyRefiller
	// limits, when set, counts rate limits per exit address.
	limits limitNotifier

	mu        sync.Mutex
	history   map[string][]time.Time
	cooldowns map[string]time.Time
}

func newTunnelRotator(cfg config.MihomoConfig, logger *slog.Logger) (*tunnelRotator, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	client, err := mihomo.New(cfg.Controller, cfg.Secret, time.Duration(cfg.TimeoutSeconds)*time.Second)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &tunnelRotator{
		cfg:       cfg,
		client:    client,
		raw:       client,
		logger:    logger,
		timeout:   time.Duration(cfg.TimeoutSeconds) * time.Second,
		history:   make(map[string][]time.Time),
		cooldowns: make(map[string]time.Time),
	}, nil
}

// maxRotateCooldown bounds how long one tunnel is left alone after a rate
// limit. The rebuild enrols a replacement device from a different region and a
// fresh region gets its own quota, so waiting the advertised window out would
// leave a rebuildable tunnel idle for the rest of the day.
const maxRotateCooldown = 10 * time.Minute

// rotateCooldown turns the upstream's Retry-After into this rotator's cooldown.
func rotateCooldown(retryAfter time.Duration) time.Duration {
	return min(retryAfter, maxRotateCooldown)
}

// rateLimitRotation reports whether reason is a rate limit: one such response
// is enough to have the exit rebuilt, without waiting for a repeat.
func rateLimitRotation(reason string) bool {
	switch reason {
	case "http_429", "free_tier_ip_block":
		return true
	}
	return false
}

// rotateRegistrationBudget is the floor for one device rotation: it has to
// cover a few front-node attempts plus the provider reload that follows.
const rotateRegistrationBudget = 3 * time.Minute

// Rotate rebuilds the tunnel behind provider. It reports whether a rotation was
// actually performed; a skipped rotation (cooldown, cap, disabled) is not an
// error, the caller simply retries on the same route.
func (r *tunnelRotator) Rotate(ctx context.Context, provider, reason string) bool {
	return r.RotateFor(ctx, provider, reason, 0)
}

// RotateFor is Rotate with the upstream's cooling instruction. A positive
// retryAfter is remembered as the provider's cooldown. A rate limit ignores the
// cooldown and is bounded by the rotation interval and the per-minute cap
// instead, because the answer to a 429 is a fresh WARP device.
func (r *tunnelRotator) RotateFor(ctx context.Context, provider, reason string, retryAfter time.Duration) bool {
	provider = strings.TrimSpace(provider)
	if r == nil || provider == "" {
		return false
	}
	now := time.Now()
	rateLimited := rateLimitRotation(reason)
	if !rateLimited && r.cooling(provider, now) {
		r.logger.Debug("tunnel rotation deferred by upstream cooldown", "component", "mihomo", "event", "tunnel_rotate_cooling",
			"provider", provider, "reason", reason, "retry_after", retryAfter.String())
		return false
	}
	// One rate limit takes the tunnel out of the request pool. The standby pool
	// holds warm tunnels for exactly this moment, so the replacement is a device
	// swap on this listener that the clients never see.
	if rateLimited && r.limits != nil && r.limits.NoteRateLimited(ctx, provider, reason) {
		r.logger.Warn("exit address retired by a rate limit", "component", "mihomo",
			"event", "exit_retired_by_rate_limit", "provider", provider, "reason", reason)
	}
	// Honour the upstream cooling window right away: a second request must not
	// rotate the same provider before the limit has expired.
	if retryAfter > 0 {
		r.mu.Lock()
		r.cooldowns[provider] = now.Add(rotateCooldown(retryAfter))
		r.mu.Unlock()
	}
	if rateLimited && r.refillFromStandby(ctx, provider) {
		return true
	}
	if !r.reserve(provider, now, rateLimited) {
		if rateLimited {
			r.logger.Warn("request slot could not be refilled", "component", "mihomo",
				"event", "request_slot_starved", "provider", provider, "reason", reason)
			return false
		}
		r.logger.Debug("tunnel rotation skipped", "component", "mihomo", "event", "tunnel_rotate_skipped",
			"provider", provider, "reason", reason)
		return false
	}
	// Rebuild off the request path. The context is detached because the
	// request's own deadline dies with it.
	r.schedule(func() { r.rebuild(context.WithoutCancel(ctx), provider, reason, retryAfter) })
	return true
}

// refillFromStandby asks the standby pool for a warm device and puts it in this
// request slot.
func (r *tunnelRotator) refillFromStandby(ctx context.Context, provider string) bool {
	if r.standby == nil || !r.standby.RefillFromStandby(ctx, provider) {
		return false
	}
	r.logger.Info("request pool refilled from the standby pool", "component", "mihomo",
		"event", "request_pool_refilled", "provider", provider)
	return true
}

// schedule runs the background rebuild. Tests replace it with a synchronous
// call so they can assert the effects without sleeping.
func (r *tunnelRotator) schedule(task func()) {
	if r.run != nil {
		r.run(task)
		return
	}
	go task()
}

// rebuild replaces the WARP device behind one provider and reloads it, which is
// what makes a rate-limited exit usable again.
func (r *tunnelRotator) rebuild(ctx context.Context, provider, reason string, retryAfter time.Duration) {
	started := time.Now()
	timeout := r.timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	// Enrolling a WARP device is not a controller call: it walks a ladder of
	// front nodes and may take minutes on a chained host.
	if timeout < rotateRegistrationBudget {
		timeout = rotateRegistrationBudget
	}
	if r.accounts != nil {
		// A rate limit is a verdict on the exit, not only on the device: record
		// it before the replacement is enrolled.
		if marker, ok := r.accounts.(rateLimitMarker); ok && rateLimitRotation(reason) {
			marker.MarkRateLimited(ctx, provider, reason)
		}
		runCtx, cancel := context.WithTimeout(ctx, timeout)
		var err error
		// A rate limit keeps the tunnel in its region and only takes the next
		// node from that region's bucket; every other cause may leave the region.
		if same, ok := r.accounts.(sameRegionRotator); ok && rateLimitRotation(reason) {
			err = same.RotateAccountSameRegion(runCtx, provider)
		} else {
			err = r.accounts.RotateAccount(runCtx, provider)
		}
		cancel()
		if err != nil {
			r.logger.Warn("tunnel rotation failed", "component", "mihomo", "event", "tunnel_rotate_failed",
				"provider", provider, "reason", reason, "error", err)
			return
		}
		if retryAfter > 0 {
			r.mu.Lock()
			r.cooldowns[provider] = time.Now().Add(rotateCooldown(retryAfter))
			r.mu.Unlock()
		}
		r.logger.Warn("tunnel rotated", "component", "mihomo", "event", "tunnel_rotated",
			"provider", provider, "reason", reason, "retry_after", retryAfter.String(),
			"duration_ms", time.Since(started).Milliseconds())
		return
	}
	if len(r.cfg.RotateCommand) > 0 {
		runCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		args := make([]string, len(r.cfg.RotateCommand))
		for i, arg := range r.cfg.RotateCommand {
			args[i] = strings.ReplaceAll(arg, "{provider}", provider)
		}
		cmd := exec.CommandContext(runCtx, args[0], args[1:]...)
		cmd.SysProcAttr = quietproc.Attr()
		output, err := cmd.CombinedOutput()
		if err != nil {
			r.logger.Warn("tunnel rotate command failed", "component", "mihomo", "event", "tunnel_rotate_failed",
				"provider", provider, "reason", reason, "error", err, "output", truncateOutput(output))
			return
		}
	}
	if err := r.client.RotateProvider(ctx, provider); err != nil {
		r.logger.Warn("tunnel provider reload failed", "component", "mihomo", "event", "tunnel_rotate_failed",
			"provider", provider, "reason", reason, "error", err)
		return
	}
	if retryAfter > 0 {
		r.mu.Lock()
		r.cooldowns[provider] = time.Now().Add(rotateCooldown(retryAfter))
		r.mu.Unlock()
	}
	r.logger.Warn("tunnel rotated", "component", "mihomo", "event", "tunnel_rotated",
		"provider", provider, "reason", reason, "retry_after", retryAfter.String(),
		"duration_ms", time.Since(started).Milliseconds())
}

// cooling reports whether the upstream told us to leave this provider alone
// until a deadline that has not passed yet.
func (r *tunnelRotator) cooling(provider string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	until, ok := r.cooldowns[provider]
	if !ok {
		return false
	}
	if now.After(until) {
		delete(r.cooldowns, provider)
		return false
	}
	return true
}

// CooldownRemaining reports how long the provider stays in upstream-imposed
// cooldown, zero when it is free to rotate.
func (r *tunnelRotator) CooldownRemaining(provider string) time.Duration {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	until, ok := r.cooldowns[provider]
	if !ok || time.Now().After(until) {
		return 0
	}
	return time.Until(until)
}

// reserve enforces the minimum interval and the per-minute cap for provider and
// records the rotation when both allow it.
func (r *tunnelRotator) reserve(provider string, now time.Time, rateLimited bool) bool {
	interval := r.cfg.RotateInterval()
	r.mu.Lock()
	defer r.mu.Unlock()
	recent := r.history[provider][:0]
	for _, at := range r.history[provider] {
		if now.Sub(at) < time.Minute {
			recent = append(recent, at)
		}
	}
	// A rate limit is a verdict on the exit that is already in service, so the
	// minimum interval does not apply. The per-minute cap still does.
	if !rateLimited && len(recent) > 0 && now.Sub(recent[len(recent)-1]) < interval {
		r.history[provider] = recent
		return false
	}
	if len(recent) >= r.cfg.MaxRotations {
		r.history[provider] = recent
		return false
	}
	r.history[provider] = append(recent, now)
	return true
}

// controllerClient exposes the concrete controller client so the subscription
// side reuses it instead of opening a second connection pool.
func (r *tunnelRotator) controllerClient() *mihomo.Client {
	if r == nil {
		return nil
	}
	return r.raw
}

// The tunnel process is started again with exponential backoff when an attempt
// fails outright.
const (
	mihomoStartBackoff    = 2 * time.Second
	maxMihomoStartBackoff = 30 * time.Second
)

// chainProxiesForMihomo maps the configured first hops into the renderer's own
// shape. internal/mihomo deliberately does not import config, so the gateway is
// the one place that knows both sides.
func chainProxiesForMihomo(cfg config.MihomoConfig) []mihomo.ChainProxy {
	return proxySpecs(cfg.ChainProxies())
}

// frontProxiesForMihomo maps the hand-written front nodes, which use the same
// shape with a different name prefix.
func frontProxiesForMihomo(cfg config.MihomoConfig) []mihomo.ChainProxy {
	return proxySpecs(cfg.FrontProxies())
}

func proxySpecs(parsed []config.ChainProxy) []mihomo.ChainProxy {
	if len(parsed) == 0 {
		return nil
	}
	proxies := make([]mihomo.ChainProxy, 0, len(parsed))
	for _, proxy := range parsed {
		proxies = append(proxies, mihomo.ChainProxy{
			Name:     proxy.Name,
			Type:     proxy.Type,
			Server:   proxy.Server,
			Port:     proxy.Port,
			Username: proxy.Username,
			Password: proxy.Password,
			TLS:      proxy.TLS,
		})
	}
	return proxies
}

// mihomoTunnelProxies is the route list the gateway knows about: one loopback
// SOCKS entry per tunnel in the pool, request and standby alike, in provider
// order. Every entry carries its own service flag: the supervisor switches a
// tunnel in or out of the request pool by flipping that flag, so a pool change
// never rebuilds this table, never re-registers a device and never changes a
// port. Routes that are out of service are skipped when a request picks an exit.
func mihomoTunnelProxies(cfg config.MihomoConfig) []string {
	count := cfg.PoolCount()
	proxies := make([]string, 0, count)
	for i := 1; i <= count; i++ {
		proxies = append(proxies, "socks5h://"+mihomo.ListenerForBase(cfg.ListenerBasePort, i))
	}
	return proxies
}

// StartMihomoTunnels brings the tunnel stack up for this runtime: devices are
// registered (or reused from disk), a config is rendered, mihomo is started and
// the subscription and egress loops are attached. Everything stops when ctx is
// cancelled, which is what a runtime swap does to the previous runtime.
func (g *Gateway) StartMihomoTunnels(ctx context.Context) {
	if g == nil || !g.cfg.Mihomo.Enabled {
		return
	}
	supervisor, err := mihomo.NewSupervisor(mihomo.Options{
		DataDir:               g.cfg.Mihomo.DataDir,
		Controller:            g.cfg.Mihomo.Controller,
		Secret:                g.cfg.Mihomo.Secret,
		TunnelCount:           g.cfg.Mihomo.PoolCount(),
		RequestCount:          g.cfg.Mihomo.TunnelCount(),
		MemoryLimitMB:         g.cfg.Mihomo.MemoryLimitMB,
		SubscriptionURL:       g.cfg.Mihomo.SubscriptionURL,
		SubscriptionProxy:     g.cfg.Mihomo.SubscriptionProxy,
		ChainSubscriptionURL:  g.cfg.Mihomo.ChainDialer(),
		ChainProvider:         g.cfg.Mihomo.ChainProviderName(),
		ChainProxies:          chainProxiesForMihomo(g.cfg.Mihomo),
		FrontProxies:          frontProxiesForMihomo(g.cfg.Mihomo),
		Binary:                g.cfg.Mihomo.Binary,
		BasePort:              g.cfg.Mihomo.ListenerBasePort,
		HealthTarget:          g.cfg.Mihomo.HealthCheckTarget(),
		DNSFallback:           g.cfg.Mihomo.DNSFallbackEnabled(),
		DNSFallbackAlways:     g.cfg.Mihomo.DNSFallbackForced(),
		ExitPrefixBlock:       g.cfg.Mihomo.ExitPrefixBlockEnabled(),
		RoleObserver:          g.applyRouteRole,
		SessionTestURL:        g.cfg.Upstream.Anonymous,
		SessionTestModel:      g.sessionTestModel(),
		SessionTest:           g.sessionTestTunnel,
		FrontRegisterAttempts: g.cfg.Mihomo.FrontRegisterAttemptsLimit(),
		FrontRetry:            g.cfg.Mihomo.FrontRetry,
		ProbeTimeout:          g.cfg.Mihomo.ProbeTimeout(),
		ExitPrefixRetry:       g.cfg.Mihomo.ExitPrefixRetryLimit(),
		ExitRotateInterval:    g.cfg.Mihomo.ExitRotateInterval(),
		RegisterRegionSpread:  g.cfg.Mihomo.RegisterRegionSpreadEnabled(),
	}, g.logger)
	if err != nil {
		g.logger.Error("mihomo tunnels not started", "component", "mihomo", "event", "mihomo_start_failed", "error", err)
		return
	}
	g.supervisor.Store(supervisor)
	if g.tunnels != nil {
		g.tunnels.accounts = supervisor
		g.tunnels.standby = supervisor
		g.tunnels.limits = supervisor
	}
	go func() {
		// The supervisor restarts the process after it comes up, but a start that
		// fails outright used to leave the gateway without tunnels until the next
		// config change. Retry with backoff so a transient cause heals by itself.
		backoff := mihomoStartBackoff
		for {
			err := supervisor.Start(ctx)
			if err == nil {
				break
			}
			g.logger.Error("mihomo tunnels failed", "component", "mihomo", "event", "mihomo_start_failed", "error", err, "retry_in", backoff.String())
			select {
			case <-ctx.Done():
				supervisor.Stop()
				return
			case <-time.After(backoff):
			}
			if backoff < maxMihomoStartBackoff {
				backoff *= 2
				if backoff > maxMihomoStartBackoff {
					backoff = maxMihomoStartBackoff
				}
			}
		}
		// Tunnels are only usable once they have answered through their own
		// listener, so the exits are verified before traffic is routed to them.
		g.preflightTunnelExits(ctx)
		<-ctx.Done()
		supervisor.Stop()
	}()
}

// StopMihomoTunnels stops the tunnel process and keeps it stopped: it serves
// both the operator stop and the runtime teardown, and the supervisor stays
// registered so StartMihomoRuntime can bring the same stack back up without a
// configuration reload.
func (g *Gateway) StopMihomoTunnels() {
	if g == nil {
		return
	}
	if supervisor := g.supervisor.Load(); supervisor != nil {
		supervisor.StopRuntime()
	}
}

// WaitMihomoReady blocks until the tunnel process answers or the timeout
// expires. Background catalog refreshes use it so their first request does not
// fail against listeners that have not been bound yet.
func (g *Gateway) WaitMihomoReady(ctx context.Context, timeout time.Duration) bool {
	if g == nil || !g.cfg.Mihomo.Enabled {
		return true
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if supervisor := g.supervisor.Load(); supervisor != nil && supervisor.Ready() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(200 * time.Millisecond):
		}
	}
	return false
}

// MihomoReady reports whether the tunnel stack is up without waiting.
func (g *Gateway) MihomoReady() bool {
	if g == nil || !g.cfg.Mihomo.Enabled {
		return true
	}
	supervisor := g.supervisor.Load()
	return supervisor != nil && supervisor.Ready()
}

// RefreshMihomoSubscription re-downloads the subscription immediately.
func (g *Gateway) RefreshMihomoSubscription(ctx context.Context) error {
	if g == nil {
		return errors.New("mihomo: gateway unavailable")
	}
	supervisor := g.supervisor.Load()
	if supervisor == nil {
		return errors.New("mihomo: tunnels are not running")
	}
	return supervisor.RefreshSubscription(ctx)
}

// UpdateMihomoSubscriptions re-points the running downloaders instead of
// rebuilding the runtime, so a changed link takes effect without stopping the
// tunnel process or dropping live connections.
func (g *Gateway) UpdateMihomoSubscriptions(ctx context.Context, cfg config.MihomoConfig) (bool, error) {
	if g == nil {
		return false, errors.New("mihomo: gateway unavailable")
	}
	supervisor := g.supervisor.Load()
	if supervisor == nil {
		return false, errors.New("mihomo: tunnels are not running")
	}
	return supervisor.UpdateSubscriptions(ctx, cfg.SubscriptionURL, cfg.Chain.SubscriptionLink())
}

// MihomoRuntime reports the tunnel process state: whether mihomo runs, its pid,
// how often the watchdog had to recover it, and whether it is on the degraded
// DIRECT config.
func (g *Gateway) MihomoRuntime() (mihomo.RuntimeState, bool) {
	if g == nil {
		return mihomo.RuntimeState{}, false
	}
	supervisor := g.supervisor.Load()
	if supervisor == nil {
		return mihomo.RuntimeState{}, false
	}
	return supervisor.Runtime(), true
}

// RestartMihomoTunnels restarts the mihomo process in place, reusing the
// registered devices and the config on disk.
func (g *Gateway) RestartMihomoTunnels(ctx context.Context) error {
	if g == nil {
		return errors.New("mihomo: gateway unavailable")
	}
	supervisor := g.supervisor.Load()
	if supervisor == nil {
		return errors.New("mihomo: tunnels are not configured")
	}
	return supervisor.RestartRuntime(ctx)
}

// StartMihomoRuntime starts a process that was stopped by the operator.
func (g *Gateway) StartMihomoRuntime(ctx context.Context) error {
	if g == nil {
		return errors.New("mihomo: gateway unavailable")
	}
	supervisor := g.supervisor.Load()
	if supervisor == nil {
		return errors.New("mihomo: tunnels are not configured")
	}
	return supervisor.StartRuntime(ctx)
}

// MihomoEgress reports the last observed public exit of every tunnel.
func (g *Gateway) MihomoEgress() []mihomo.Egress {
	if g == nil {
		return nil
	}
	supervisor := g.supervisor.Load()
	if supervisor == nil {
		return nil
	}
	return supervisor.EgressSnapshot()
}

// MihomoPool reports every tunnel in the pool, request and standby alike.
func (g *Gateway) MihomoPool() []mihomo.Egress {
	if g == nil {
		return nil
	}
	supervisor := g.supervisor.Load()
	if supervisor == nil {
		return nil
	}
	return supervisor.PoolSnapshot()
}

// MihomoExitPool reports the exit address table.
func (g *Gateway) MihomoExitPool() (mihomo.ExitPoolStats, bool) {
	if g == nil {
		return mihomo.ExitPoolStats{}, false
	}
	supervisor := g.supervisor.Load()
	if supervisor == nil {
		return mihomo.ExitPoolStats{}, false
	}
	return supervisor.ExitPoolStats(), true
}

// MihomoPoolCounts reports how many tunnels serve requests right now and how
// many are meant to.
func (g *Gateway) MihomoPoolCounts() (request int, total int, want int) {
	if g == nil {
		return 0, 0, 0
	}
	supervisor := g.supervisor.Load()
	if supervisor == nil {
		return 0, 0, 0
	}
	return supervisor.PoolCounts()
}

// MihomoEgressLabel turns one tunnel's loopback SOCKS address into the WARP
// IPv6 that tunnel exits from, which is what the diagnostics table should show.
func (g *Gateway) MihomoEgressLabel(name string) string {
	if g == nil {
		return config.RedactURL(name)
	}
	return egressLabel(name, g.MihomoEgress())
}

// egressLabel maps a proxy address to the WARP exit address behind it. The
// scheme is ignored on both sides because the tunnels are published as
// socks5h://host:port while the supervisor records the bare host:port.
func egressLabel(name string, egress []mihomo.Egress) string {
	label := config.RedactURL(name)
	address := trimSocksPrefix(label)
	for _, tunnel := range egress {
		if trimSocksPrefix(tunnel.Listener) != address {
			continue
		}
		if tunnel.IP != "" {
			return tunnel.IP
		}
		if tunnel.IPv6 != "" {
			return tunnel.IPv6
		}
	}
	return label
}

// trimSocksPrefix drops the socks scheme so two addresses compare equal.
func trimSocksPrefix(address string) string {
	address = strings.TrimPrefix(address, "socks5h://")
	return strings.TrimPrefix(address, "socks5://")
}

// MihomoSubscriptionStatus reports the subscription loop's last results.
func (g *Gateway) MihomoSubscriptionStatus() (mihomo.SubscriptionStatus, bool) {
	if g == nil {
		return mihomo.SubscriptionStatus{}, false
	}
	supervisor := g.supervisor.Load()
	if supervisor == nil {
		return mihomo.SubscriptionStatus{}, false
	}
	status := supervisor.SubscriptionStatus()
	if status == nil {
		return mihomo.SubscriptionStatus{}, false
	}
	return *status, true
}

// MihomoRegionStats reports the front-node pool by region.
func (g *Gateway) MihomoRegionStats(ctx context.Context) []mihomo.RegionStat {
	if g == nil {
		return nil
	}
	supervisor := g.supervisor.Load()
	if supervisor == nil {
		return nil
	}
	return supervisor.RegionStats(ctx)
}

// rotateTunnelFor rotates the tunnel that carried an upstream attempt, if that
// route is bound to a mihomo provider and the policy allows it.
func (g *Gateway) rotateTunnelFor(ctx context.Context, proxy *proxyTransport, reason string) bool {
	return g.rotateTunnelForRetryAfter(ctx, proxy, reason, 0)
}

// rotateTunnelForRetryAfter rotates the tunnel behind a route and honours the
// upstream's Retry-After.
func (g *Gateway) rotateTunnelForRetryAfter(ctx context.Context, proxy *proxyTransport, reason string, retryAfter time.Duration) bool {
	if g == nil || g.tunnels == nil || proxy == nil || proxy.provider == "" {
		return false
	}
	return g.tunnels.RotateFor(ctx, proxy.provider, reason, retryAfter)
}

// rotateTunnelForStatus turns an upstream status into a rotation request. It
// reports whether the tunnel was actually rebuilt; a skipped rotation leaves the
// caller to cool the route as before.
func (g *Gateway) rotateTunnelForStatus(ctx context.Context, proxy *proxyTransport, resp *http.Response, status int) bool {
	if g == nil || g.tunnels == nil || proxy == nil || proxy.provider == "" {
		return false
	}
	var retryAfter time.Duration
	if resp != nil {
		retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
	}
	switch {
	case status == http.StatusTooManyRequests && g.tunnels.cfg.RotateOn429Enabled():
		return g.rotateTunnelForRetryAfter(ctx, proxy, "http_429", retryAfter)
	case status == http.StatusForbidden && g.tunnels.cfg.RotateOnBlockEnabled() && peekNetworkAbuseBlock(resp):
		return g.rotateTunnelForRetryAfter(ctx, proxy, "free_tier_ip_block", retryAfter)
	}
	return false
}

func truncateOutput(output []byte) string {
	text := strings.TrimSpace(string(output))
	if len(text) > 512 {
		return text[:512] + "…"
	}
	return text
}

// sessionTestModel picks the model the standby session test asks for. It has to
// be a free-tier model: the keyless lane refuses a paid model with a 401
// ("Missing API key"), which looks like a working exit and would hide a rate
// limit.
func (g *Gateway) sessionTestModel() string {
	for _, model := range g.cfg.Rotation.SOTA.Order {
		if g.catalog != nil {
			if g.catalog.IsFreeModel(model) {
				return model
			}
			continue
		}
		// Without a catalog the name rule is all there is.
		if strings.Contains(strings.ToLower(model), "free") {
			return model
		}
	}
	if g.catalog != nil {
		for _, model := range g.catalog.List() {
			if g.catalog.IsFreeModel(model) {
				return model
			}
		}
	}
	return defaultSessionTestModel
}
