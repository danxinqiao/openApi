package mihomo

import (
	"context"
	"os"
	"path/filepath"
	"time"
)

// Retiring a front node is the answer to a node that passes the Cloudflare
// health check but cannot carry the traffic the tunnel exists for. The pool
// check only proves "this node can reach cp.cloudflare.com"; it says nothing
// about whether the node can hold a MASQUE session long enough to serve the
// origin. That difference shows up only in real traffic, so the gateway reports
// the failing tunnel and the node behind it is dropped instead of handed out
// again.
const (
	// nodeDeprecationWindow bounds how many nodes one period may retire: a
	// broken origin or a broken probe path would otherwise erode the whole pool
	// one failure at a time. It also spaces repeated reports of the same name.
	nodeDeprecationWindow = time.Hour
	// maxNodeDeprecations is the cap per window.
	maxNodeDeprecations = 24
)

// FrontNodeFor returns the front group a provider's tunnel dials through.
func (s *Supervisor) FrontNodeFor(provider string) (string, bool) {
	tunnel, ok := s.tunnelByProvider(provider)
	if !ok || tunnel.Front == "" {
		return "", false
	}
	return tunnel.Front, true
}

// tunnelByProvider returns the tunnel served by provider.
func (s *Supervisor) tunnelByProvider(provider string) (Tunnel, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, tunnel := range s.tunnels {
		if tunnel.Provider == provider {
			return tunnel, true
		}
	}
	return Tunnel{}, false
}

// egressFreshness is how long an egress result may be trusted for attribution.
// The probe runs every 15 seconds, so a stale record means the loop stopped
// reporting and the tunnel's own state is unknown.
const egressFreshness = 45 * time.Second

// TunnelExitStatus reports whether the tunnel's own WARP exit has a current
// verdict, and whether that verdict is failure. A request that dies while the
// exit itself is down says nothing about the front node, so the node must not
// be retired for it: the tunnel rebuild path owns that failure. With no fresh
// verdict nothing is blamed.
func (s *Supervisor) TunnelExitStatus(provider string) (known, failing bool) {
	if s == nil {
		return false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	egress, ok := s.egress[provider]
	if !ok || egress.CheckedAt.IsZero() || time.Since(egress.CheckedAt) > egressFreshness {
		return false, false
	}
	return true, egress.Error != ""
}

// TunnelExitFailing is TunnelExitStatus reduced to the question the gateway
// asks before it retires a node.
func (s *Supervisor) TunnelExitFailing(provider string) bool {
	known, failing := s.TunnelExitStatus(provider)
	return known && failing
}

// DeprecateNodeBehindTunnel retires the node a tunnel currently dials and makes
// its group measure again, so the next dial lands on another candidate. It
// returns the retired node name when one was dropped.
//
// The node is removed from the pool file and the provider is reloaded, which
// invalidates nothing else: every listener and every other tunnel keep their
// sockets, and the node only comes back when the subscription is downloaded
// again.
func (s *Supervisor) DeprecateNodeBehindTunnel(ctx context.Context, provider, reason string) (string, bool) {
	tunnel, ok := s.tunnelByProvider(provider)
	if !ok {
		return "", false
	}
	if tunnel.Front == "" || s.api == nil {
		return "", false
	}
	node, err := s.api.GroupNow(ctx, tunnel.Front)
	if err != nil {
		s.logger.Warn("front node behind the tunnel could not be resolved", "component", "mihomo",
			"event", "front_node_unknown", "provider", provider, "front", tunnel.Front, "error", err)
		return "", false
	}
	if node == "" {
		return "", false
	}
	return node, s.deprecateFrontNode(ctx, tunnel, node, reason)
}

// deprecateFrontNode drops one entry from the pool file and reloads the
// provider. It refuses to act when the pool would fall to its floor, when the
// node is already gone, and when the window cap is reached.
func (s *Supervisor) deprecateFrontNode(ctx context.Context, tunnel Tunnel, node, reason string) bool {
	s.deprecateMu.Lock()
	defer s.deprecateMu.Unlock()

	now := time.Now()
	s.forgetOldDeprecations(now)
	if when, seen := s.deprecated[node]; seen {
		s.logger.Debug("front node was already deprecated", "component", "mihomo",
			"event", "front_node_deprecated_skip", "node", node, "deprecated_at", when.UTC().Format(time.RFC3339))
		return false
	}
	if len(s.deprecated) >= maxNodeDeprecations {
		s.logger.Warn("front node deprecation is capped for now", "component", "mihomo",
			"event", "front_node_deprecation_capped", "node", node, "provider", tunnel.Provider,
			"window", nodeDeprecationWindow.String(), "cap", maxNodeDeprecations)
		return false
	}

	path := filepath.Join(s.opts.DataDir, SubscriptionProvider+".yaml")
	body, err := os.ReadFile(path)
	if err != nil {
		s.logger.Warn("front node list could not be read", "component", "mihomo",
			"event", "front_node_deprecate_failed", "provider", tunnel.Provider, "path", path, "error", err)
		return false
	}
	if CountProxies(body) <= pruneKeepNodes {
		s.logger.Info("front node kept to stay above the pool floor", "component", "mihomo",
			"event", "front_node_deprecate_floor", "provider", tunnel.Provider, "node", node, "floor", pruneKeepNodes)
		return false
	}
	pruned, removed, err := PruneProxies(body, map[string]struct{}{node: {}})
	if err != nil || removed == 0 {
		if err != nil {
			s.logger.Warn("front node could not be dropped", "component", "mihomo",
				"event", "front_node_deprecate_failed", "provider", tunnel.Provider, "node", node, "error", err)
		} else {
			// A group can report a synthetic member (COMPATIBLE, DIRECT) rather
			// than one of the pool's nodes; there is nothing to prune then, and
			// calling it a failure only fills the log.
			s.logger.Debug("node behind the tunnel is not in the pool file", "component", "mihomo",
				"event", "front_node_not_prunable", "provider", tunnel.Provider, "node", node)
		}
		return false
	}
	if err := writeAtomically(path, pruned); err != nil {
		s.logger.Warn("front node list could not be written", "component", "mihomo",
			"event", "front_node_deprecate_failed", "provider", tunnel.Provider, "path", path, "error", err)
		return false
	}
	if err := s.reloadFrontPool(ctx); err != nil {
		s.logger.Warn("front node list could not be reloaded", "component", "mihomo",
			"event", "front_node_deprecate_reload_failed", "provider", tunnel.Provider, "error", err)
		return false
	}
	// A url-test group keeps dialing the node it already picked, so the group
	// has to be measured again before it will use one of the remaining nodes.
	if err := s.api.HealthCheckGroup(ctx, tunnel.Front, SubscriptionHealthURL, 5*time.Second); err != nil {
		s.logger.Debug("front group could not be re-measured", "component", "mihomo",
			"event", "front_regroup_failed", "front", tunnel.Front, "error", err)
	}
	s.deprecated[node] = now
	remaining := CountProxies(pruned)
	// This removal did not come from a health round, so the published counters
	// are moved here; otherwise the panel keeps counting the node it just lost.
	if s.sub != nil {
		s.sub.notePruned(removed, remaining)
	}
	s.invalidateRegionStats()
	s.logger.Info("front node deprecated for failing real traffic", "component", "mihomo",
		"event", "front_node_deprecated", "node", node, "provider", tunnel.Provider,
		"front", tunnel.Front, "reason", reason, "remaining", remaining,
		"retired_in_window", len(s.deprecated), "cap", maxNodeDeprecations)
	return true
}

// forgetOldDeprecations clears ledger entries older than the window, so a node
// that the next subscription download brings back is judged on its own merits.
func (s *Supervisor) forgetOldDeprecations(now time.Time) {
	for name, when := range s.deprecated {
		if now.Sub(when) >= nodeDeprecationWindow {
			delete(s.deprecated, name)
		}
	}
}
