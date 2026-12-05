package mihomo

import (
	"context"
	"time"
)

// The pool has two identifiers per tunnel and nothing else. Role says which
// pool the tunnel belongs to; status says whether it may carry traffic right
// now. Moving a tunnel between the pools changes the role and nothing else:
// its listener, its WARP device and its front group stay exactly as they were,
// so the exit address a client just talked to does not change because the
// supervisor decided the tunnel needed a rest.
type TunnelRole bool

const (
	RoleStandby TunnelRole = false
	RoleRequest TunnelRole = true
)

// SlotStatus is the identifier the request pool is scanned on. Only "ready"
// keeps a tunnel in the request pool; every other value retires it at the next
// scan, which is at most requestScanInterval away.
type SlotStatus string

const (
	// StatusReady means the device answered its last probe and may serve.
	StatusReady SlotStatus = "ready"
	// StatusCreating means the slot has no working device yet: enrolment in
	// flight, or the device has not been measured since it was written.
	StatusCreating SlotStatus = "creating"
	// StatusProbing means the slot is being measured right now.
	StatusProbing SlotStatus = "probing"
	// StatusRateLimited means the exit behind the slot answered a 429. The
	// device is fine; the address it drew is not.
	StatusRateLimited SlotStatus = "rate_limited"
	// StatusDead means the last probe failed: no route through this slot.
	StatusDead SlotStatus = "dead"
)

// slotState carries a status and why it was set, so the overview and the log
// say "rate limited at 15:04" instead of only "not ready".
type slotState struct {
	status SlotStatus
	since  time.Time
	reason string
}

// requestScanInterval is how often the request pool's identifiers are read.
// The scan only reads: probing, enrolment and front rotation are written by
// their own loops, so a 2s scan costs one map read per request tunnel and
// never puts a probe on the wire.
const requestScanInterval = 2 * time.Second

// standbyRepairRetry bounds how often one standby slot may start a repair. A
// repair walks front nodes, sends a real session request and can enrol a device;
// starting another one before the first finishes would spend the same Cloudflare
// enrolment twice, and testing every slot at once would spend the free tier's
// quota on tests instead of on traffic.
const standbyScanInterval = 5 * time.Second

// standbyRepairRetry bounds how often one standby slot may start a repair; it is
// one scan so a slot that fails is retried on the next pass, not hammered.
const standbyRepairRetry = standbyScanInterval

// standbyFailBackoff holds a slot that just failed its repair for longer. On a
// slow host a failing registration or a session test that ends in EOF takes
// seconds to clear, and retrying every scan only piles the failures up.
const standbyFailBackoff = 30 * time.Second

// standbyCreatingTTL bounds how long a slot may say creating. A creation pass
// that dies half way leaves that identifier behind, and nothing else would ever
// revisit the slot, because the scan takes a creating slot with a device for one
// that is already in flight.
const standbyCreatingTTL = 90 * time.Second

// statusOf reports the slot's current status. A slot with no explicit status
// falls back to what the existing signals say, so the pool keeps working
// across the boot where nothing has been written yet.
func (s *Supervisor) statusOf(provider string) (SlotStatus, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusOfLocked(provider)
}

// statusOfLocked is statusOf for callers that already hold s.mu.
func (s *Supervisor) statusOfLocked(provider string) (SlotStatus, string) {
	state, ok := s.status[provider]
	egress, measured := s.egress[provider]
	if ok {
		return state.status, state.reason
	}
	if !measured {
		return StatusCreating, "no verdict yet"
	}
	if egress.Error != "" {
		return StatusDead, egress.Error
	}
	return StatusReady, ""
}

// setStatus records a slot's status. An unchanged status keeps its timestamp,
// so "how long has this been broken" stays readable.
func (s *Supervisor) setStatus(provider string, status SlotStatus, reason string) {
	if s == nil || provider == "" {
		return
	}
	s.mu.Lock()
	s.setStatusLocked(provider, status, reason)
	s.mu.Unlock()
}

// setStatusLocked is setStatus for callers that already hold s.mu.
func (s *Supervisor) setStatusLocked(provider string, status SlotStatus, reason string) {
	if s.status == nil {
		s.status = map[string]slotState{}
	}
	if previous, ok := s.status[provider]; ok && previous.status == status {
		return
	}
	s.status[provider] = slotState{status: status, since: time.Now(), reason: reason}
}

// statusAge reports how long a slot has held its current identifier.
func (s *Supervisor) statusAge(provider string) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state, ok := s.status[provider]; ok {
		return time.Since(state.since)
	}
	return 0
}

// setRole moves one tunnel between the pools. It is the whole transition: the
// listener, the device file and the front group are untouched, which is what
// lets a request slot be replaced without its address changing.
func (s *Supervisor) setRole(provider string, role TunnelRole) bool {
	if s == nil || provider == "" {
		return false
	}
	s.mu.Lock()
	index := -1
	for i := range s.tunnels {
		if s.tunnels[i].Provider == provider {
			index = i
			break
		}
	}
	if index < 0 || s.tunnels[index].Active == bool(role) {
		s.mu.Unlock()
		return false
	}
	s.tunnels[index].Active = bool(role)
	listener := s.tunnels[index].Listener
	observer := s.roleObserver
	s.mu.Unlock()
	if observer != nil {
		observer(provider, bool(role))
	}
	s.logger.Info("tunnel changed pools", "component", "mihomo", "event", "pool_role_changed",
		"provider", provider, "listener", listener, "request", bool(role))
	return true
}

// RequestListeners lists the loopback listeners the gateway may dial right
// now, in tunnel order. The gateway rebuilds nothing when this set changes: it
// starts with every listener in the pool and switches a tunnel in or out by
// these entries.
func (s *Supervisor) RequestListeners() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	listeners := make([]string, 0, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		if tunnel.Active {
			listeners = append(listeners, tunnel.Listener)
		}
	}
	return listeners
}

// RoleSnapshot reports every tunnel's role, keyed by listener, which is what
// the gateway seeds its route table with before the first scan runs.
func (s *Supervisor) RoleSnapshot() map[string]bool {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	roles := make(map[string]bool, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		if tunnel.Provider == "" {
			continue
		}
		roles[tunnel.Listener] = tunnel.Active
	}
	return roles
}

// activeCount is the size of the request pool right now, which is at most
// requestCount(): a slot that fell out and could not be replaced leaves the
// pool one short rather than being refilled by the request pool itself.
func (s *Supervisor) activeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, tunnel := range s.tunnels {
		if tunnel.Active {
			count++
		}
	}
	return count
}

// takeReadyStandby picks the standby tunnel that may take a request slot over.
// A standby slot is only usable with a confirmed verdict: it is the request
// pool's supply, and handing over a slot that has never answered is how the
// request pool ends up serving an empty tunnel.
func (s *Supervisor) takeReadyStandby() (Tunnel, bool) {
	s.mu.Lock()
	candidates := make([]Tunnel, 0, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		if tunnel.Active || tunnel.Provider == "" {
			continue
		}
		if s.repairing[tunnel.Provider] {
			continue
		}
		candidates = append(candidates, tunnel)
	}
	s.mu.Unlock()
	best := -1
	bestLatency := int64(-1)
	for index, tunnel := range candidates {
		status, _ := s.statusOf(tunnel.Provider)
		if status != StatusReady {
			continue
		}
		if account, ok := s.store.load(tunnel.Provider); !ok || !usableAccount(account) {
			continue
		}
		s.mu.Lock()
		egress := s.egress[tunnel.Provider]
		s.mu.Unlock()
		// A spare only enters the request pool with a real WARP exit behind it: a
		// device interface address is not something a client can be routed over.
		if !s.exitAcceptable(egress.IP) {
			continue
		}
		if egress.Error != "" {
			continue
		}
		latency := egress.LatencyMS
		if best < 0 || (latency > 0 && latency < bestLatency) {
			best = index
			bestLatency = latency
		}
	}
	if best < 0 {
		return Tunnel{}, false
	}
	return candidates[best], true
}

// claimRepair reserves one standby slot for a repair pass. Returning false
// means another pass is already walking that slot.
func (s *Supervisor) claimRepair(provider string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.repairing == nil {
		s.repairing = map[string]bool{}
	}
	if s.repairedAt == nil {
		s.repairedAt = map[string]time.Time{}
	}
	if s.repairBackoff == nil {
		s.repairBackoff = map[string]time.Time{}
	}
	if s.repairing[provider] {
		return false
	}
	if at, repaired := s.repairedAt[provider]; repaired && now.Sub(at) < standbyRepairRetry {
		return false
	}
	if at, failed := s.repairBackoff[provider]; failed && now.Sub(at) < standbyFailBackoff {
		return false
	}
	s.repairing[provider] = true
	s.repairedAt[provider] = now
	return true
}

// backoffRepair holds a slot whose repair did not bring it back for the longer
// failure window.
func (s *Supervisor) backoffRepair(provider string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.repairBackoff == nil {
		s.repairBackoff = map[string]time.Time{}
	}
	s.repairBackoff[provider] = time.Now()
}

// releaseRepair ends a repair pass.
func (s *Supervisor) releaseRepair(provider string) {
	s.mu.Lock()
	delete(s.repairing, provider)
	s.mu.Unlock()
}

// scanRequestPool is the only thing that moves tunnels between the pools.
//
// The order matters: a request slot whose identifier is not "ready" is retired
// first, so the pool never keeps a tunnel it cannot serve with, and only then
// is the pool refilled from the standby side. When no standby slot is ready the
// pool simply stays short and logs that once: the request pool does not enrol
// devices, rotate fronts or rebuild anything, so its supply comes from the
// standby pool or not at all.
func (s *Supervisor) scanRequestPool(ctx context.Context) {
	if s == nil {
		return
	}
	tunnels := s.poolTunnels()

	for _, slot := range tunnels {
		if !slot.Active || slot.Provider == "" {
			continue
		}
		status, reason := s.statusOf(slot.Provider)
		// Only an available slot keeps a request port: anything else is retired
		// on this scan and the standby pool supplies the replacement.
		if status == StatusReady {
			continue
		}
		if !s.setRole(slot.Provider, RoleStandby) {
			continue
		}
		s.logger.Warn("request slot retired to the standby pool", "component", "mihomo",
			"event", "request_slot_retired", "provider", slot.Provider, "status", string(status), "reason", reason)
	}

	want := s.requestCount()
	for s.activeCount() < want {
		candidate, ok := s.takeReadyStandby()
		if !ok {
			break
		}
		if !s.setRole(candidate.Provider, RoleRequest) {
			continue
		}
		// The status is inherited: a spare qualifies only when it is ready, and
		// only a real request that meets a 429 may change that.
		s.logger.Info("standby slot took a request slot", "component", "mihomo",
			"event", "request_pool_refilled", "provider", candidate.Provider)
		s.probeSoon(ctx, candidate)
	}

	if active := s.activeCount(); active < want && s.starved != active {
		s.starved = active
		s.logger.Warn("request pool is short of ready tunnels", "component", "mihomo",
			"event", "request_slot_starved", "active", active, "want", want)
	}

	// Re-announce the whole role table once per scan. A single missed callback
	// would otherwise leave the gateway dialling a tunnel the supervisor has
	// already taken out of service, and the cost here is one store per tunnel.
	s.announceRoles()

}

// scanStandbyPool rebuilds every standby tunnel that is neither being created nor
// available. Creation and repair only ever happen here, which is what keeps the
// request pool's exits stable.
func (s *Supervisor) scanStandbyPool(ctx context.Context) {
	if s == nil {
		return
	}
	now := time.Now()
	for _, slot := range s.poolTunnels() {
		if slot.Active || slot.Provider == "" {
			continue
		}
		status, _ := s.statusOf(slot.Provider)
		if status == StatusReady {
			continue
		}
		// A creation that has a device behind it is already in flight; one with
		// nothing behind it is a slot nobody is building, so it is built here.
		if status == StatusCreating {
			if _, have := s.store.load(slot.Provider); have {
				// Only a creation that is still young is left alone; an old one is
				// a pass that never finished and is rebuilt here.
				if age := s.statusAge(slot.Provider); age < standbyCreatingTTL {
					continue
				}
			}
		}
		if !s.claimRepair(slot.Provider, now) {
			continue
		}
		provider := slot.Provider
		go func() {
			defer s.releaseRepair(provider)
			if !s.repairStandbySlot(ctx, provider) {
				s.backoffRepair(provider)
			}
		}()
	}
}

// poolTunnels snapshots the tunnel table under the lock.
func (s *Supervisor) poolTunnels() []Tunnel {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Tunnel(nil), s.tunnels...)
}

// poolScanLoop runs the request scan every requestScanInterval and the standby
// scan every standbyScanInterval for as long as the runtime lives. The standby
// side is slower because a repair costs a device registration.
func (s *Supervisor) poolScanLoop(ctx context.Context) {
	request := time.NewTicker(requestScanInterval)
	defer request.Stop()
	standby := time.NewTicker(standbyScanInterval)
	defer standby.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-request.C:
			s.scanRequestPool(ctx)
		case <-standby.C:
			s.scanStandbyPool(ctx)
		}
	}
}

// announceRoles pushes every tunnel's role to the observer.
func (s *Supervisor) announceRoles() {
	if s == nil {
		return
	}
	s.mu.Lock()
	observer := s.roleObserver
	roles := make([]struct {
		provider string
		request  bool
	}, 0, len(s.tunnels))
	for _, tunnel := range s.tunnels {
		if tunnel.Provider == "" {
			continue
		}
		roles = append(roles, struct {
			provider string
			request  bool
		}{provider: tunnel.Provider, request: tunnel.Active})
	}
	s.mu.Unlock()
	if observer == nil {
		return
	}
	for _, role := range roles {
		observer(role.provider, role.request)
	}
}

// PoolCounts reports the request pool's current size and the pool size it is
// meant to have. The console shows the difference as a missing slot rather than
// as a pool that quietly got smaller.
func (s *Supervisor) PoolCounts() (request int, total int, want int) {
	if s == nil {
		return 0, 0, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, tunnel := range s.tunnels {
		if tunnel.Provider == "" {
			continue
		}
		total++
		if tunnel.Active {
			request++
		}
	}
	return request, total, s.requestCount()
}

// ExitPoolStats reports the exit address table for the console. It is a read of
// the verdicts the pool acts on, not a second measurement.
func (s *Supervisor) ExitPoolStats() ExitPoolStats {
	if s == nil {
		return ExitPoolStats{Limit: exitPrefixStrikes}
	}
	return s.exitPool.stats()
}

// probeSoon measures a tunnel that has just changed pools, detached from the
// caller: a scan must never wait for a probe.
func (s *Supervisor) probeSoon(ctx context.Context, tunnel Tunnel) {
	if s == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	if probe := s.probeAsync; probe != nil {
		go probe(ctx, tunnel)
		return
	}
	go func() { _ = s.probeTunnel(ctx, tunnel) }()
}
