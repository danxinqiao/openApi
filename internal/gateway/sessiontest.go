package gateway

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"opencode2api/internal/mihomo"
	"opencode2api/internal/models"
	wire "opencode2api/internal/protocol"
)

// sessionTestTimeout bounds the session test a retired tunnel runs before the
// pool decides whether to rebuild it. The upstream answers a one-line
// completion, so the budget is generous without being a probe timeout.
const sessionTestTimeout = 20 * time.Second

// defaultSessionTestModel is the last resort when neither the rotation nor the
// catalog offers a free model. It must stay a free-tier model: the keyless lane
// only meters free models, and anything else is refused before the metered path.
const defaultSessionTestModel = "deepseek-v4.1-flash-free"

// sessionTestTunnel sends one real session request through a specific tunnel and
// reports whether its exit still works. It is deliberately the production
// request: the free tier meters exits on the inference path and only answers a
// refused exit with 429 (or an edge block) when the request looks like an
// official client session, so a listing or a bare POST would read as healthy
// while every real request behind the same exit is rate limited.
func (g *Gateway) sessionTestTunnel(ctx context.Context, tunnel mihomo.Tunnel) mihomo.SlotStatus {
	base := strings.TrimRight(strings.TrimSpace(g.cfg.Upstream.Anonymous), "/")
	if base == "" {
		base = "https://opencode.ai/inference"
	}
	model := g.sessionTestModel()
	body, err := probePayload(model, wire.Chat, "", models.IsV1Upstream(base), g.cfg.Upstream.PromptEnvironment)
	if err != nil {
		return mihomo.StatusDead
	}
	ids := probeRequestIDs()
	timeout := sessionTestTimeout
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	request, err := upstreamRequest(probeCtx, base, wire.Chat, body, ids, anonymousZenKey)
	if err != nil {
		return mihomo.StatusDead
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if listener := strings.TrimSpace(tunnel.Listener); listener != "" {
		transport.DialContext = func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			return mihomo.DialSOCKS5(dialCtx, listener, addr)
		}
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout}
	started := time.Now()
	resp, err := client.Do(request)
	if err != nil {
		g.logger.Warn("session test could not reach the upstream through the tunnel", "component", "gateway",
			"event", "session_test_failed", "provider", tunnel.Provider, "error", err)
		return mihomo.StatusDead
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	latency := time.Since(started).Milliseconds()
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		g.logger.Warn("session test confirmed the rate limit", "component", "gateway",
			"event", "session_test_rate_limited", "provider", tunnel.Provider, "latency_ms", latency)
		return mihomo.StatusRateLimited
	case http.StatusForbidden:
		if isNetworkAbuseBlock(resp.StatusCode, answer) {
			g.logger.Warn("session test found the exit blocked at the edge", "component", "gateway",
				"event", "session_test_blocked", "provider", tunnel.Provider, "latency_ms", latency)
			return mihomo.StatusRateLimited
		}
	}
	if resp.StatusCode/100 != 2 {
		// Anything else proves the exit reached the upstream: it is a
		// request-shape complaint, not an exit that has to be replaced.
		g.logger.Info("session test reached the upstream", "component", "gateway",
			"event", "session_test_passed", "provider", tunnel.Provider,
			"status", resp.StatusCode, "latency_ms", latency)
		return mihomo.StatusReady
	}
	g.logger.Info("session test passed on a retired tunnel", "component", "gateway",
		"event", "session_test_passed", "provider", tunnel.Provider,
		"status", resp.StatusCode, "latency_ms", latency)
	return mihomo.StatusReady
}
