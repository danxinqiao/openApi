package mihomo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"opencode2api/internal/bootstrap"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// maxSubscriptionBytes bounds a download. Public subscriptions with a few
// thousand nodes run to a couple of megabytes; anything far beyond that is not
// a node list and should not be written to disk.
const maxSubscriptionBytes = 32 << 20

// maxProviderNodes caps how many nodes one provider may carry. Public
// subscriptions publish thousands of entries and mihomo walks all of them in
// every health round, so the pool is cut to the first entries at load time.
const maxProviderNodes = 2000

const (
	// recheckWorkers bounds how many failed nodes are re-probed at once right
	// after a round. A dead relay usually answers fast, but a black-holed one
	// costs the full probe timeout, so the fan-out keeps the recheck short.
	recheckWorkers = 32
	// recheckBudget caps the whole recheck phase, so a slow batch can never push
	// the next round past its interval.
	recheckBudget = 2 * time.Minute
	// pruneKeepNodes is the floor the pool is never trimmed below. An outage on
	// the probing path (or a subscription that is simply down) must not empty
	// the provider the tunnels pick their front nodes from.
	pruneKeepNodes = 20
)

// SubscriptionSpec is one subscription link plus its schedule.
type SubscriptionSpec struct {
	URL            string
	Provider       string
	Path           string
	Refresh        time.Duration
	HealthInterval time.Duration
	ProbeTimeout   time.Duration
	Target         string
	// ProxyPrefix is prepended to a GitHub-hosted link when the host cannot
	// reach GitHub directly; the direct URL stays as the fallback.
	ProxyPrefix string
	// PruneKeepNodes is the smallest pool pruning may leave behind;
	// non-positive selects pruneKeepNodes.
	PruneKeepNodes int
	// Sync publishes a rewritten provider file. It replaces the plain
	// "rotate Provider" step, which is not enough for a pool that the render
	// serves through several providers (the sharded front pool): those copies
	// are hard links, and the atomic rewrite drops them.
	Sync func(ctx context.Context) error
}

// SubscriptionStatus is the operator-facing state of the subscription loop. It
// is a snapshot, safe to copy.
type SubscriptionStatus struct {
	URL                string        `json:"url"`
	Provider           string        `json:"provider"`
	Path               string        `json:"path"`
	Nodes              int           `json:"nodes"`
	Alive              int           `json:"alive"`
	Dead               int           `json:"dead"`
	LastRefresh        time.Time     `json:"last_refresh"`
	LastRefreshError   string        `json:"last_refresh_error,omitempty"`
	LastHealthRound    time.Time     `json:"last_health_round"`
	LastHealthError    string        `json:"last_health_error,omitempty"`
	LastHealthDuration time.Duration `json:"last_health_duration"`
	// Pruned counts the nodes dropped by this subscriber since the process
	// started, i.e. the entries pruned after repeated failed health rounds.
	Pruned          int       `json:"pruned"`
	LastPrune       time.Time `json:"last_prune"`
	NextRefresh     time.Time `json:"next_refresh"`
	NextHealthRound time.Time `json:"next_health_round"`
}

// Subscriber keeps one mihomo file provider fed from one subscription link and
// asks mihomo to health check it on a schedule.
//
// Downloads and probes never touch the tunnels: the subscription is fetched
// directly, and the probe is mihomo's own batched check, so the gateway holds
// no node list and its memory does not grow with the subscription.
type Subscriber struct {
	spec   SubscriptionSpec
	client *Client
	logger *slog.Logger
	http   *http.Client
	// after runs after every successful refresh inside the loop, so the gateway
	// can re-balance the tunnels when the node list changes the region mix. A
	// manual Refresh leaves the tunnel mapping alone on purpose: the operator
	// asked for the nodes, not for a reload.
	after func(context.Context)

	// onPrune runs after nodes are removed from the provider file, so the
	// cached per-region statistics can be rebuilt instead of serving counts
	// that still include deleted nodes.
	onPrune func()

	mu     sync.Mutex
	status SubscriptionStatus
}

// notePruned keeps the published counters in step with the provider file: a
// node the health round removed must disappear from the node statistics at the
// same moment, or the panel keeps reporting nodes that no longer exist.
func (s *Subscriber) notePruned(removed, kept int) {
	if removed <= 0 {
		return
	}
	s.mu.Lock()
	s.status.Nodes = kept
	if s.status.Dead > kept {
		s.status.Dead = kept
	}
	s.status.Pruned += removed
	s.status.LastPrune = time.Now()
	hook := s.onPrune
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
}

// NewSubscriber validates spec and prepares the downloader. A non-positive
// interval falls back to the documented defaults so a partially filled block
// still behaves predictably.
func NewSubscriber(spec SubscriptionSpec, client *Client) (*Subscriber, error) {
	if client == nil {
		return nil, errors.New("mihomo subscriber needs a controller client")
	}
	spec.URL = strings.TrimSpace(spec.URL)
	spec.Provider = strings.TrimSpace(spec.Provider)
	spec.Path = strings.TrimSpace(spec.Path)
	spec.Target = strings.TrimSpace(spec.Target)
	if spec.URL == "" {
		return nil, errors.New("subscription url is empty")
	}
	if spec.Provider == "" {
		return nil, errors.New("subscription provider is empty")
	}
	if spec.Path == "" {
		return nil, errors.New("subscription path is empty")
	}
	if spec.Refresh <= 0 {
		spec.Refresh = 3 * time.Hour
	}
	if spec.HealthInterval <= 0 {
		spec.HealthInterval = 10 * time.Minute
	}
	if spec.ProbeTimeout <= 0 {
		spec.ProbeTimeout = 5 * time.Second
	}
	if spec.PruneKeepNodes <= 0 {
		spec.PruneKeepNodes = pruneKeepNodes
	}
	return &Subscriber{
		spec:   spec,
		client: client,
		logger: slog.Default(),
		http: &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				Proxy:               nil,
				MaxIdleConns:        4,
				MaxIdleConnsPerHost: 2,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		status: SubscriptionStatus{
			URL:      spec.URL,
			Provider: spec.Provider,
			Path:     spec.Path,
		},
	}, nil
}

// SetLogger replaces the logger used for refresh and health events.
func (s *Subscriber) SetLogger(logger *slog.Logger) {
	if logger != nil {
		s.logger = logger
	}
}

// Start launches both loops. The first download happens immediately so a fresh
// deployment has nodes before the first health round; after that the link is
// refreshed every Refresh interval. Health rounds start one interval later and
// each round begins one interval after the previous one finished, so a slow
// round never shortens the pause it is followed by.
func (s *Subscriber) Start(ctx context.Context) {
	go s.refreshLoop(ctx)
	go s.healthLoop(ctx)
}

func (s *Subscriber) refreshLoop(ctx context.Context) {
	for {
		if err := s.refresh(ctx); err == nil && s.after != nil {
			s.after(ctx)
		}
		next := time.Now().Add(s.spec.Refresh)
		s.setStatus(func(st *SubscriptionStatus) { st.NextRefresh = next })
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.spec.Refresh):
		}
	}
}

func (s *Subscriber) healthLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(s.spec.HealthInterval):
	}
	for {
		s.checkHealth(ctx)
		next := time.Now().Add(s.spec.HealthInterval)
		s.setStatus(func(st *SubscriptionStatus) { st.NextHealthRound = next })
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.spec.HealthInterval):
		}
	}
}

// Refresh downloads the subscription once and makes mihomo re-read it. It is
// exported so the admin side can force an update without waiting for the timer.
func (s *Subscriber) Refresh(ctx context.Context) error {
	return s.refresh(ctx)
}

// SetURL re-points the download at another address, so a save that only changes
// the subscription link takes effect without rebuilding the runtime.
func (s *Subscriber) SetURL(url string) {
	s.mu.Lock()
	s.spec.URL = url
	s.mu.Unlock()
}

// URL reports the address the next download will use.
func (s *Subscriber) URL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.TrimSpace(s.spec.URL)
}

// CheckHealth runs one batched health round through mihomo.
func (s *Subscriber) CheckHealth(ctx context.Context) error {
	return s.checkHealth(ctx)
}

func (s *Subscriber) refresh(ctx context.Context) error {
	started := time.Now()
	body, err := s.download(ctx)
	if err != nil {
		s.setStatus(func(st *SubscriptionStatus) {
			st.LastRefresh = time.Now()
			st.LastRefreshError = err.Error()
		})
		s.logger.Warn("subscription refresh failed", "component", "mihomo", "event", "subscription_refresh_failed",
			"provider", s.spec.Provider, "error", err)
		return err
	}
	// A Clash provider is stored as it arrives; a share-link list (plain or
	// base64) is rendered into a proxies: block first, because mihomo's file
	// provider only reads Clash YAML.
	body, format, droppedLinks, normalizeErr := NormalizeSubscription(body)
	if normalizeErr != nil {
		s.setStatus(func(st *SubscriptionStatus) {
			st.LastRefresh = time.Now()
			st.LastRefreshError = normalizeErr.Error()
		})
		s.logger.Warn("subscription kept the previous copy", "component", "mihomo",
			"event", "subscription_unusable", "provider", s.spec.Provider, "error", normalizeErr)
		return normalizeErr
	}
	if format == SubscriptionFormatShareLink {
		s.logger.Info("subscription converted from share links", "component", "mihomo",
			"event", "subscription_converted", "provider", s.spec.Provider,
			"nodes", CountProxies(body), "dropped_links", droppedLinks)
	} else if droppedLinks > 0 {
		s.logger.Warn("subscription entries dropped as unusable", "component", "mihomo",
			"event", "subscription_sanitized", "provider", s.spec.Provider, "dropped", droppedLinks)
	}
	// A public subscription mixes working nodes with entries mihomo cannot
	// load; one of those makes the provider invalid and every tunnel behind it
	// fails. Filter the list instead of trusting it, and keep the previous file
	// when nothing usable is left.
	cleaned, dropped, sanitizeErr := SanitizeProxies(body)
	if sanitizeErr != nil {
		s.setStatus(func(st *SubscriptionStatus) {
			st.LastRefresh = time.Now()
			st.LastRefreshError = sanitizeErr.Error()
		})
		s.logger.Warn("subscription kept the previous copy", "component", "mihomo",
			"event", "subscription_unusable", "provider", s.spec.Provider, "error", sanitizeErr)
		return sanitizeErr
	}
	if dropped > 0 {
		s.logger.Warn("subscription entries dropped as unusable", "component", "mihomo",
			"event", "subscription_sanitized", "provider", s.spec.Provider, "dropped", dropped)
		body = cleaned
	}
	// Cap the pool before it reaches mihomo: a link that publishes tens of
	// thousands of entries would otherwise slow every health round down.
	if capped, truncated, err := LimitProxies(body, maxProviderNodes); err != nil {
		s.logger.Warn("subscription could not be capped", "component", "mihomo",
			"event", "subscription_cap_failed", "provider", s.spec.Provider, "error", err)
	} else if truncated > 0 {
		s.logger.Warn("subscription truncated to the node cap", "component", "mihomo",
			"event", "subscription_capped", "provider", s.spec.Provider,
			"kept", maxProviderNodes, "dropped", truncated)
		body = capped
	}
	// A document can survive normalising and sanitising and still carry no
	// proxy at all: an empty proxies: block, a Clash file whose nodes moved to
	// another file, a parked domain that answers with a stub. Writing that over
	// the provider empties the pool, and every tunnel behind it loses its front
	// node, so keep the copy that is already on disk and say why.
	if nodes := CountProxies(body); nodes == 0 {
		emptyErr := fmt.Errorf("mihomo: subscription for %s carries no proxy node", s.spec.Provider)
		s.setStatus(func(st *SubscriptionStatus) {
			st.LastRefresh = time.Now()
			st.LastRefreshError = emptyErr.Error()
		})
		s.logger.Warn("subscription carried no node, kept the previous copy", "component", "mihomo",
			"event", "subscription_empty_ignored", "provider", s.spec.Provider,
			"bytes", len(body), "error", emptyErr)
		return emptyErr
	}
	if err := writeAtomically(s.spec.Path, body); err != nil {
		s.setStatus(func(st *SubscriptionStatus) {
			st.LastRefresh = time.Now()
			st.LastRefreshError = err.Error()
		})
		s.logger.Warn("subscription write failed", "component", "mihomo", "event", "subscription_write_failed",
			"provider", s.spec.Provider, "path", s.spec.Path, "error", err)
		return err
	}
	// mihomo re-reads only the providers serving this file: the node list is
	// replaced while every tunnel keeps its sockets.
	var reloadErr error
	if s.spec.Sync != nil {
		reloadErr = s.spec.Sync(ctx)
	} else {
		reloadErr = s.client.RotateProvider(ctx, s.spec.Provider)
	}
	if reloadErr != nil {
		s.setStatus(func(st *SubscriptionStatus) {
			st.LastRefresh = time.Now()
			st.LastRefreshError = reloadErr.Error()
		})
		s.logger.Warn("subscription provider reload failed", "component", "mihomo", "event", "subscription_reload_failed",
			"provider", s.spec.Provider, "error", reloadErr)
		return reloadErr
	}
	nodes, alive, dead := s.providerSnapshot(ctx)
	// The list was just replaced, so the strike history belongs to nodes that
	// may not even exist any more: start every entry from zero.
	s.mu.Lock()
	s.mu.Unlock()
	s.setStatus(func(st *SubscriptionStatus) {
		st.LastRefresh = time.Now()
		st.LastRefreshError = ""
		if nodes > 0 {
			st.Nodes, st.Alive, st.Dead = nodes, alive, dead
		}
	})
	s.logger.Info("subscription refreshed", "component", "mihomo", "event", "subscription_refreshed",
		"provider", s.spec.Provider, "nodes", nodes, "bytes", len(body),
		"duration_ms", time.Since(started).Milliseconds())
	return nil
}

func (s *Subscriber) checkHealth(ctx context.Context) error {
	started := time.Now()
	err := s.client.HealthCheckProvider(ctx, s.spec.Provider, s.spec.Target, s.spec.ProbeTimeout)
	nodes, alive, dead := s.providerSnapshot(ctx)
	elapsed := time.Since(started)
	s.setStatus(func(st *SubscriptionStatus) {
		st.LastHealthRound = time.Now()
		st.LastHealthDuration = elapsed
		if err != nil {
			st.LastHealthError = err.Error()
		} else {
			st.LastHealthError = ""
		}
		if nodes > 0 {
			st.Nodes, st.Alive, st.Dead = nodes, alive, dead
		}
	})
	if err != nil {
		s.logger.Warn("health round failed", "component", "mihomo", "event", "health_round_failed",
			"provider", s.spec.Provider, "target", s.spec.Target, "error", err)
		return err
	}
	s.logger.Info("health round complete", "component", "mihomo", "event", "health_round",
		"provider", s.spec.Provider, "target", s.spec.Target, "nodes", nodes, "alive", alive, "dead", dead,
		"duration_ms", elapsed.Milliseconds())
	s.confirmAndPrune(ctx)
	return nil
}

// confirmAndPrune re-probes the nodes that just failed and drops the ones that
// fail again straight away. One probe on a free relay is noisy, so a single bad
// round must not delete anything; but a second failure seconds after the round
// is a dead node, and waiting another ten minutes for it to fail again only
// makes every later round slower.
func (s *Subscriber) confirmAndPrune(ctx context.Context) {
	proxies, err := s.client.ProviderProxies(ctx, s.spec.Provider)
	if err != nil {
		s.logger.Warn("health round could not list nodes for pruning", "component", "mihomo",
			"event", "prune_skipped", "provider", s.spec.Provider, "error", err)
		return
	}
	if len(proxies) == 0 {
		return
	}
	var failed []string
	for _, proxy := range proxies {
		if !proxy.Alive {
			failed = append(failed, proxy.Name)
		}
	}
	if len(failed) == 0 {
		return
	}
	// Every node failing at once points at the probe path or the upstream, not
	// at the node list: keep the pool instead of destroying it.
	if len(failed) == len(proxies) {
		s.logger.Warn("every node failed the health round; keeping the pool", "component", "mihomo",
			"event", "prune_skipped", "provider", s.spec.Provider, "nodes", len(proxies))
		return
	}
	confirmed := s.recheckFailed(ctx, failed)
	s.logger.Info("failed nodes re-probed", "component", "mihomo", "event", "health_recheck",
		"provider", s.spec.Provider, "failed", len(failed), "confirmed", len(confirmed),
		"recovered", len(failed)-len(confirmed))
	if len(confirmed) == 0 {
		return
	}
	doomed := make([]string, 0, len(confirmed))
	for _, name := range failed {
		if _, ok := confirmed[name]; ok {
			doomed = append(doomed, name)
		}
	}
	s.prune(ctx, proxies, doomed)
}

// recheckFailed probes every given node once more, with a bounded fan-out, and
// returns the ones that failed again. A probe that cannot be made at all (the
// controller is unreachable, the recheck ran out of budget) is not counted as a
// failure, so a broken path here can never delete nodes.
func (s *Subscriber) recheckFailed(ctx context.Context, names []string) map[string]struct{} {
	ctx, cancel := context.WithTimeout(ctx, recheckBudget)
	defer cancel()
	var (
		mu        sync.Mutex
		wg        sync.WaitGroup
		confirmed = make(map[string]struct{}, len(names))
		sem       = make(chan struct{}, recheckWorkers)
	)
	for _, name := range names {
		name := name
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if _, err := s.client.ProbeProxy(ctx, name, s.spec.Target, s.spec.ProbeTimeout); err != nil {
				if !errors.Is(err, ErrProbeFailed) {
					return
				}
				mu.Lock()
				confirmed[name] = struct{}{}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return confirmed
}

// prune drops the doomed nodes from the provider file. Every dead entry keeps
// costing the next round its full timeout, so a few thousand entries make each
// round slower than the interval it runs on; trimming them keeps the pool quick
// until the subscription is downloaded again.
func (s *Subscriber) prune(ctx context.Context, proxies []ProxyNode, doomed []string) {
	if len(doomed) == 0 {
		return
	}
	if room := len(proxies) - s.spec.PruneKeepNodes; len(doomed) > room {
		if room < 0 {
			room = 0
		}
		doomed = doomed[:room]
	}
	if len(doomed) == 0 {
		s.logger.Info("unhealthy nodes kept to stay above the pool floor", "component", "mihomo",
			"event", "prune_floor", "provider", s.spec.Provider, "nodes", len(proxies),
			"floor", s.spec.PruneKeepNodes)
		return
	}
	drop := make(map[string]struct{}, len(doomed))
	for _, name := range doomed {
		drop[name] = struct{}{}
	}
	body, err := os.ReadFile(s.spec.Path)
	if err != nil {
		s.logger.Warn("pruned nodes could not be read back", "component", "mihomo",
			"event", "prune_failed", "provider", s.spec.Provider, "path", s.spec.Path, "error", err)
		return
	}
	pruned, removed, err := PruneProxies(body, drop)
	if err != nil || removed == 0 {
		if err != nil {
			s.logger.Warn("pruned nodes were kept", "component", "mihomo",
				"event", "prune_failed", "provider", s.spec.Provider, "error", err)
		}
		return
	}
	if err := writeAtomically(s.spec.Path, pruned); err != nil {
		s.logger.Warn("pruned node list could not be written", "component", "mihomo",
			"event", "prune_failed", "provider", s.spec.Provider, "path", s.spec.Path, "error", err)
		return
	}
	// A changed provider file rebuilds the provider objects; every listener
	// and every tunnel stays where it is, so live traffic is not interrupted.
	if err := s.client.RotateProvider(ctx, s.spec.Provider); err != nil {
		s.logger.Warn("pruned node list could not be reloaded", "component", "mihomo",
			"event", "prune_reload_failed", "provider", s.spec.Provider, "error", err)
		return
	}
	kept := len(proxies) - removed
	if kept < 0 {
		kept = 0
	}
	s.notePruned(removed, kept)
	s.logger.Info("unhealthy nodes removed from the provider", "component", "mihomo",
		"event", "nodes_pruned", "provider", s.spec.Provider, "removed", removed,
		"remaining", kept, "recheck", true)
}

func (s *Subscriber) download(ctx context.Context) ([]byte, error) {
	var lastErr error
	targets := subscriptionTargets(s.URL(), s.spec.ProxyPrefix)
	if len(targets) > 1 {
		s.logger.Info("subscription refresh uses the proxy prefix", "component", "mihomo", "event", "subscription_via_proxy",
			"proxy", s.spec.ProxyPrefix)
	}
	for _, target := range targets {
		body, err := s.fetch(ctx, target)
		if err == nil {
			return body, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// fetch reads one subscription URL.
func (s *Subscriber) fetch(ctx context.Context, target string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("build subscription request: %w", err)
	}
	// Public subscription services answer a bare client, and a browser-like
	// agent also avoids the plain-text refusals some of them send.
	req.Header.Set("User-Agent", "clash-verge/v1.7.7")
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch subscription: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("fetch subscription: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSubscriptionBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read subscription: %w", err)
	}
	if len(body) > maxSubscriptionBytes {
		return nil, fmt.Errorf("subscription larger than %d bytes", maxSubscriptionBytes)
	}
	// A share-link list is a valid subscription too: the format is decided after
	// the download, so only a body with nothing in it is rejected here.
	if strings.TrimSpace(string(body)) == "" {
		return nil, errors.New("subscription is empty")
	}
	return body, nil
}

// validateSubscription rejects a body mihomo would choke on before it replaces
// a working file. It is a shape check, not a full YAML parse: the gateway has no
// YAML dependency and mihomo is the authority, but a login page or an empty
// answer must never overwrite the node list.
func validateSubscription(body []byte) error {
	if len(strings.TrimSpace(string(body))) == 0 {
		return errors.New("subscription is empty")
	}
	for _, line := range strings.Split(string(body), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "proxies:") {
			return nil
		}
		if strings.HasPrefix(trimmed, "proxy-providers:") {
			return nil
		}
	}
	return errors.New("subscription carries no proxies: section")
}

func writeAtomically(path string, body []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create subscription directory: %w", err)
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o644); err != nil {
		return fmt.Errorf("write subscription: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("replace subscription: %w", err)
	}
	return nil
}

func (s *Subscriber) providerSnapshot(ctx context.Context) (int, int, int) {
	status, err := s.client.Provider(ctx, s.spec.Provider)
	if err != nil {
		return 0, 0, 0
	}
	return status.ProxyCount, status.Alive, status.Dead
}

// Status returns the current snapshot.
func (s *Subscriber) Status() SubscriptionStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

func (s *Subscriber) setStatus(update func(*SubscriptionStatus)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	update(&s.status)
}

// subscriptionTargets returns the download order for one link: the mirror form
// first when a proxy prefix applies to it, then the direct URL as a fallback.
func subscriptionTargets(raw, prefix string) []string {
	if rewritten, ok := bootstrap.RewriteForProxy(raw, prefix); ok {
		return []string{rewritten, raw}
	}
	return []string{raw}
}
