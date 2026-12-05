package mihomo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"opencode2api/internal/httpx"
	"opencode2api/internal/identity"
)

// The standby pool is where every tunnel is created and repaired. A tunnel that
// leaves the request pool arrives here with its own port, device and front group
// and is put back in order before it can return, which is what keeps the request
// pool's exits stable.
const (
	// standbyFrontAttempts is how many front nodes one retired tunnel may walk
	// for a new exit before the device itself is declared the problem.
	standbyFrontAttempts = 5

	// defaultSessionTestModel is the model the session test asks for. It only has
	// to be one the free tier serves: what the test reads is the refusal status,
	// not the answer.
	defaultSessionTestModel = "deepseek-v4.1-flash-free"

	// sessionTestConcurrency bounds how many session tests run at once. Each one
	// is a real inference request that the free tier counts against the exit, so
	// the standby pool must never test its whole depth in one burst.
	sessionTestConcurrency = 2

	// sessionTestTimeout bounds one session test. The upstream answers a one-line
	// completion, so a few seconds are enough; a standby slot carries no traffic
	// and can wait that long.
	sessionTestTimeout = 15 * time.Second
)

// sessionTest asks the one question the rebuild decision needs: does a real
// session request through this tunnel still work? The free tier meters by exit
// address and answers a refused exit with 429 (or an edge block), which a models
// listing does not: only an inference request reaches the metered path. A 200
// means the exit is fine and the tunnel only has to stand by.
func (s *Supervisor) sessionTest(ctx context.Context, tunnel Tunnel) SlotStatus {
	if s.sessionTestHook != nil {
		return s.sessionTestHook(ctx, tunnel)
	}
	if s.sessionTestSlots != nil {
		select {
		case s.sessionTestSlots <- struct{}{}:
			defer func() { <-s.sessionTestSlots }()
		case <-ctx.Done():
			return StatusDead
		}
	}
	if s.opts.SessionTest != nil {
		return s.opts.SessionTest(ctx, tunnel)
	}
	body, err := s.sessionTestBody()
	if err != nil {
		return StatusDead
	}
	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			return dialSOCKS5(dialCtx, tunnel.Listener, addr)
		},
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	defer transport.CloseIdleConnections()
	timeout := scaleDuration(sessionTestTimeout, s.speed)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(probeCtx, http.MethodPost, s.sessionTestEndpoint(), bytes.NewReader(body))
	if err != nil {
		return StatusDead
	}
	// A test is not a conversation: a pinned identity would share one bucket with
	// every other deployment running the same probe, and a charged bucket answers
	// 429 while live traffic on this exit succeeds. A fresh identity per test
	// keeps the answer about the exit.
	ids := identity.RequestIDs{
		Session: identity.CanonicalSessionID(identity.RandomID("session", 16)),
		Project: identity.RandomProjectID(),
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer public")
	request.Header.Set("x-opencode-client", "cli")
	request.Header.Set("x-session-affinity", ids.Session)
	request.Header.Set("X-Session-Id", ids.Session)
	request.Header.Set("x-opencode-session", ids.Session)
	request.Header.Set("x-opencode-session-id", ids.Session)
	request.Header.Set("x-opencode-project", sessionProjectID(ids.Project))
	request.Header.Set("User-Agent", httpx.V2UserAgent())

	client := &http.Client{Transport: transport, Timeout: timeout}
	started := time.Now()
	resp, err := client.Do(request)
	if err != nil {
		s.logger.Warn("session test could not reach the upstream through the tunnel", "component", "mihomo",
			"event", "session_test_failed", "provider", tunnel.Provider, "error", err)
		return StatusDead
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	latency := time.Since(started).Milliseconds()
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		s.logger.Warn("session test confirmed the rate limit", "component", "mihomo",
			"event", "session_test_rate_limited", "provider", tunnel.Provider, "latency_ms", latency)
		return StatusRateLimited
	case http.StatusForbidden:
		// The edge refuses some exits outright (an abuse block) instead of
		// metering them; for the pool that is the same verdict as a 429.
		if sessionTestBlocked(string(answer)) {
			s.logger.Warn("session test found the exit blocked at the edge", "component", "mihomo",
				"event", "session_test_blocked", "provider", tunnel.Provider, "latency_ms", latency)
			return StatusRateLimited
		}
	}
	if resp.StatusCode/100 != 2 {
		// Any other answer still proves the exit reached the upstream: it is a
		// request-shape or model complaint, not an exit that has to be replaced.
		s.logger.Info("session test reached the upstream", "component", "mihomo",
			"event", "session_test_passed", "provider", tunnel.Provider,
			"status", resp.StatusCode, "latency_ms", latency)
		return StatusReady
	}
	s.logger.Info("session test passed on a retired tunnel", "component", "mihomo",
		"event", "session_test_passed", "provider", tunnel.Provider,
		"status", resp.StatusCode, "latency_ms", latency)
	return StatusReady
}

// sessionTestEndpoint is the chat route of the keyless lane. The /inference
// origin groups its routes by provider family, so the family segment sits
// between the origin and the protocol path.
func (s *Supervisor) sessionTestEndpoint() string {
	base := strings.TrimRight(strings.TrimSpace(s.opts.SessionTestURL), "/")
	if base == "" {
		base = "https://opencode.ai/inference"
	}
	if strings.HasSuffix(base, "/inference") {
		return base + "/openai/v1/chat/completions"
	}
	return base + "/v1/chat/completions"
}

// sessionTestBody is a real one-line completion: the metered path is the
// inference one, so the test has to ask for an inference, not a listing.
func (s *Supervisor) sessionTestBody() ([]byte, error) {
	model := strings.TrimSpace(s.opts.SessionTestModel)
	if model == "" {
		model = defaultSessionTestModel
	}
	return json.Marshal(map[string]any{
		"model":      model,
		"stream":     false,
		"max_tokens": 16,
		"messages":   []any{map[string]any{"role": "user", "content": "Reply with OK."}},
	})
}

// sessionTestBlocked reports whether a 403 body is the edge's exit block rather
// than a request complaint.
func sessionTestBlocked(body string) bool {
	lower := strings.ToLower(body)
	for _, marker := range []string{"abuse", "blocked", "not allowed", "unusual traffic"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// sessionProjectID is the hashed project id the v2 client presents, derived the
// same way the gateway derives it so the upstream sees a normal client.
func sessionProjectID(project string) string {
	if project == "" || project == "global" {
		return "global"
	}
	sum := sha256.Sum256([]byte("opencode-project\x00" + project))
	return hex.EncodeToString(sum[:20])
}

// repairStandbySlot decides what a standby slot needs and does it. The order is
// the one the pool runs on: test the tunnel first, because most retirements are a
// single rate limit on an exit that is otherwise fine, and only rebuild what the
// test condemns. A tunnel retired for a 429 is rebuilt immediately; one that
// still answers simply stands by.
func (s *Supervisor) repairStandbySlot(ctx context.Context, provider string) bool {
	if s.standbyRecover != nil {
		// Test hook: production work is the ladder below.
		s.standbyRecover(context.WithoutCancel(ctx), provider, Account{}, false)
		return true
	}
	tunnel, ok := s.tunnelByProvider(provider)
	if !ok {
		return false
	}
	if _, have := s.store.load(provider); !have {
		// No device at all: there is nothing to test, enrolment is the only way.
		s.setStatus(provider, StatusCreating, "no device")
		s.enrolStandbyReplacement(ctx, provider)
		return true
	}
	// A real session costs free-tier quota, so it answers one question only:
	// whether an address the upstream already answered 429 to is still limited.
	// A dead slot is rebuilt and an unfinished one is measured by the trace
	// probe; neither spends a request.
	if recorded, _ := s.statusOf(provider); recorded != StatusRateLimited {
		if recorded == StatusDead {
			s.rebuildStandbySlot(ctx, provider)
		} else {
			s.probeSoon(ctx, tunnel)
		}
		status, _ := s.statusOf(provider)
		return status == StatusReady
	}
	switch status := s.sessionTest(ctx, tunnel); status {
	case StatusReady:
		s.setStatus(provider, StatusReady, "session test passed")
		s.probeSoon(ctx, tunnel)
		return true
	case StatusRateLimited:
		s.logger.Warn("retired tunnel is rate limited; rebuilding it", "component", "mihomo",
			"event", "standby_rebuild_confirmed", "provider", provider)
		s.rebuildStandbySlot(ctx, provider)
	default:
		s.logger.Warn("retired tunnel does not answer; rebuilding it", "component", "mihomo",
			"event", "standby_rebuild_dead", "provider", provider)
		s.rebuildStandbySlot(ctx, provider)
	}
	// A slot that just ended up rate limited or dead did not come back; the
	// rebuild may still have worked, so its status decides.
	status, _ := s.statusOf(provider)
	return status == StatusReady
}

// rebuildStandbySlot is the two-step ladder: walk up to standbyFrontAttempts
// front nodes for a new exit on the device the tunnel already has, and only when
// that is spent — every node handed back the same address, or the pool has no
// address left — register a new device through the quickest nodes.
func (s *Supervisor) rebuildStandbySlot(ctx context.Context, provider string) {
	tunnel, ok := s.tunnelByProvider(provider)
	if !ok {
		return
	}
	oldIP := s.exitIPv6(provider)
	walk := s.walkFrontsForNewExit
	if s.walkFrontsHook != nil {
		walk = s.walkFrontsHook
	}
	if walk(ctx, tunnel, oldIP, standbyFrontAttempts) {
		s.setStatus(provider, StatusReady, "new exit by front rotation")
		s.logger.Info("standby slot found a new exit by rotating fronts", "component", "mihomo",
			"event", "standby_exit_found", "provider", provider, "from", oldIP)
		return
	}
	if ctx.Err() != nil {
		return
	}
	s.enrolStandbyReplacement(ctx, provider)
}

// enrolStandbyReplacement registers a fresh device, preferring the quickest
// front nodes: the front ladder has already shown that the address is what the
// upstream refuses, so the next draw has to come from a node that answers fast.
func (s *Supervisor) enrolStandbyReplacement(ctx context.Context, provider string) {
	tunnel, ok := s.tunnelByProvider(provider)
	if !ok {
		return
	}
	s.setStatus(provider, StatusCreating, "registering a replacement device")
	s.mu.Lock()
	tunnels := append([]Tunnel(nil), s.tunnels...)
	s.mu.Unlock()
	account, err := s.enrolStandbyDeviceFor(ctx, tunnels, tunnel.Index)
	if err != nil {
		s.setStatus(provider, StatusDead, "enrolment failed")
		s.logger.Warn("standby slot could not register a replacement device", "component", "mihomo",
			"event", "standby_requeue_failed", "provider", provider, "error", err)
		return
	}
	if err := s.swapDevice(ctx, tunnel, provider, account); err != nil {
		s.setStatus(provider, StatusDead, "device could not be mounted")
		s.logger.Warn("replacement device could not be mounted in the standby slot", "component", "mihomo",
			"event", "standby_requeue_failed", "provider", provider, "error", err)
		return
	}
	// The rate-limit verdict belonged to the old address; the new device starts
	// without it and is judged by its own exit.
	s.setStatus(provider, StatusCreating, "device replaced")
	s.logger.Info("standby slot restarted on a new device", "component", "mihomo",
		"event", "standby_device_restarted", "provider", provider, "ipv6", account.IPv6)
	current, ok := s.tunnelByProvider(provider)
	if !ok {
		return
	}
	egress := s.probeTunnel(ctx, current)
	s.mu.Lock()
	s.egress[provider] = egress
	if egress.Error != "" {
		s.egressFailures[provider]++
	} else {
		delete(s.egressFailures, provider)
	}
	s.mu.Unlock()
	// A slot is usable once it shows a real WARP exit, i.e. an observed address
	// outside the device interface range on a /64 the pool has not condemned.
	if !s.exitAcceptable(egress.IP) {
		// The fresh device may have drawn an address the pool already recorded
		// from an earlier 429. Rotating the fronts re-draws a different /64 on
		// the same device, which is cheaper than registering again; only when
		// that fails does the slot go back to the scan.
		if s.exitPool != nil {
			if _, condemned := s.exitPool.blocked(egress.IP, s.prefixBlock); condemned {
				walk := s.walkFrontsForNewExit
				if s.walkFrontsHook != nil {
					walk = s.walkFrontsHook
				}
				if walk(ctx, current, egress.IP, standbyFrontAttempts) {
					s.setStatus(provider, StatusReady, "condemned exit replaced")
					s.logger.Info("standby slot replaced a condemned exit", "component", "mihomo",
						"event", "standby_exit_found", "provider", provider, "from", egress.IP)
					return
				}
			}
		}
		s.setStatus(provider, StatusDead, "no warp exit observed after enrolment")
		return
	}
	s.setStatus(provider, StatusReady, "created with a real exit")
}

// enrolStandbyDeviceFor registers a replacement device, preferring the quickest
// front nodes: the front ladder has already shown the address is what the
// upstream refuses, so the next draw has to come from a node that answers fast.
func (s *Supervisor) enrolStandbyDeviceFor(ctx context.Context, tunnels []Tunnel, index int) (Account, error) {
	if s.standbyEnrol != nil {
		return s.standbyEnrol(ctx, tunnels, index)
	}
	return s.registerDevice(ctx, tunnels, index, s.sub != nil, true)
}

// warpInterfacePrefix is the range WARP hands a device interface. An address from
// it is not an exit: it proves the device exists, not that the upstream can be
// reached through it, so a tunnel showing one has no route to offer.
const warpInterfacePrefix = "2606:4700:110:"

// observedExit reports whether ip is a real exit address (an observed address
// outside the device interface range).
func observedExit(ip string) bool {
	return ip != "" && !strings.HasPrefix(strings.ToLower(ip), warpInterfacePrefix)
}

// exitAcceptable reports whether a slot has an exit it may be offered with: a real
// observed WARP exit that the pool has not condemned. A device interface address
// fails here, which is what keeps such a slot out of the request pool.
func (s *Supervisor) exitAcceptable(ip string) bool {
	if !observedExit(ip) {
		return false
	}
	if s.exitPool == nil {
		return true
	}
	_, blocked := s.exitPool.blocked(ip, s.prefixBlock)
	return !blocked
}
