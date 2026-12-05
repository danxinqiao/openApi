// Package mihomo talks to the external controller of a mihomo instance.
//
// In this fork the gateway itself no longer builds tunnels: mihomo owns the
// regional front nodes and the WARP/MASQUE tunnels that hang off them, and
// exposes one mixed listener per tunnel. The gateway only needs two things from
// it, both served by the controller REST API: reload one proxy provider so a
// single tunnel is rebuilt with a fresh egress, and read back that provider's
// state for diagnostics.
package mihomo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const defaultTimeout = 5 * time.Second

// healthCheckBudget is the wall clock one batched provider health check may
// take. mihomo walks the whole provider with its internal worker pool, so the
// cost grows with the node count: 1208 nodes at a 10s per-node timeout measured
// 56s against a live controller. The round therefore gets its own budget scaled
// from the per-node timeout instead of the short controller timeout, which
// aborts the call long before mihomo answers and silently disables pruning.
func healthCheckBudget(perNode time.Duration) time.Duration {
	if perNode <= 0 {
		perNode = defaultTimeout
	}
	budget := 10*perNode + 2*time.Minute
	if budget > 8*time.Minute {
		return 8 * time.Minute
	}
	return budget
}

// Client is a small controller client. It is safe for concurrent use.
type Client struct {
	base   *url.URL
	secret string
	http   *http.Client
	// slow has no client-level deadline: callers pass their own context. It
	// serves the calls whose duration depends on the provider size.
	slow *http.Client
}

// ProviderStatus is the operator-facing view of one proxy provider as mihomo
// reports it.
type ProviderStatus struct {
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Vehicle    string    `json:"vehicleType"`
	UpdatedAt  time.Time `json:"updatedAt"`
	Proxies    []string  `json:"-"`
	ProxyCount int       `json:"-"`
	// Alive and Dead come from the provider's own health records, i.e. the
	// result of mihomo's batched health check, not of a probe run here.
	Alive int `json:"-"`
	Dead  int `json:"-"`
}

// New builds a client for the controller listening at controller, e.g.
// http://127.0.0.1:9090. A non-positive timeout selects the five second
// default. The client never dials through an environment proxy: the controller
// is expected to be local.
func New(controller, secret string, timeout time.Duration) (*Client, error) {
	trimmed := strings.TrimSpace(controller)
	if trimmed == "" {
		return nil, errors.New("mihomo controller is empty")
	}
	base, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse mihomo controller: %w", err)
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return nil, fmt.Errorf("mihomo controller %q must be an http(s) URL", trimmed)
	}
	if base.Host == "" {
		return nil, fmt.Errorf("mihomo controller %q has no host", trimmed)
	}
	base.Path = strings.TrimRight(base.Path, "/")
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	transport := &http.Transport{
		Proxy:               nil,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Client{base: base, secret: strings.TrimSpace(secret), http: &http.Client{Timeout: timeout, Transport: transport}, slow: &http.Client{Transport: transport}}, nil
}

// RotateProvider asks mihomo to re-read one file provider. The provider keeps
// the same name and listeners; only the proxy it defines is rebuilt, so the
// other tunnels keep their sockets and their current egress addresses. An
// unchanged provider file rebuilds nothing.
func (c *Client) RotateProvider(ctx context.Context, name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("provider name is empty")
	}
	_, err := c.do(ctx, http.MethodPut, name, []byte("{}"))
	return err
}

// HealthCheckProvider asks mihomo to run its own batched health check over one
// proxy provider.
//
// This is the whole point of delegating probes: mihomo walks the provider with
// its internal worker pool, so the gateway never holds the node list and never
// fans out one connection per node. Long subscriptions therefore cost the
// gateway nothing extra, and a round cannot spike its memory.
func (c *Client) HealthCheckProvider(ctx context.Context, name, target string, timeout time.Duration) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("provider name is empty")
	}
	query := url.Values{}
	if target != "" {
		query.Set("url", target)
	}
	if timeout > 0 {
		query.Set("timeout", strconv.Itoa(int(timeout/time.Millisecond)))
	}
	// The answer only arrives after mihomo has probed every node in the
	// provider, so this call runs on the client without a fixed deadline and
	// carries its own budget instead.
	ctx, cancel := context.WithTimeout(ctx, healthCheckBudget(timeout))
	defer cancel()
	_, err := c.callWith(ctx, c.slow, http.MethodGet, "/providers/proxies/"+escapePath(name)+"/healthcheck", nil, query)
	return err
}

// HealthCheckGroup asks mihomo to health-check one proxy group. The front
// groups are lazy url-test pools: they pick a node the first time they are used
// and keep dialing it, so a node that goes dark afterwards takes the whole
// tunnel with it until the group is re-tested.
func (c *Client) HealthCheckGroup(ctx context.Context, name, target string, timeout time.Duration) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("group name is empty")
	}
	query := url.Values{}
	if target != "" {
		query.Set("url", target)
	}
	if timeout > 0 {
		query.Set("timeout", strconv.Itoa(int(timeout/time.Millisecond)))
	}
	// A group probe walks the whole pool, so it runs for minutes on a weak host,
	// while the short client carries the configured controller timeout (seconds)
	// and a client-level timeout cannot be lifted by the caller's context. That
	// is what turned every large-pool health check into "Client.Timeout exceeded"
	// and made the tunnels look dead. The caller's context, and the fallback
	// deadline below, bound this call instead.
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout+60*time.Second)
		defer cancel()
	}
	_, err := c.callWith(ctx, c.slow, http.MethodGet, "/group/"+escapePath(name)+"/delay", nil, query)
	return err
}

// GroupNow reports the node a proxy group currently dials. A url-test group
// keeps the node it picked until a fresh measurement says otherwise, so this is
// the only way to blame the node behind a failing tunnel.
func (c *Client) GroupNow(ctx context.Context, group string) (string, error) {
	if strings.TrimSpace(group) == "" {
		return "", errors.New("group name is empty")
	}
	body, err := c.call(ctx, http.MethodGet, "/proxies/"+url.PathEscape(group), nil)
	if err != nil {
		return "", err
	}
	var raw struct {
		Now string `json:"now"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return "", fmt.Errorf("decode mihomo group: %w", err)
	}
	return strings.TrimSpace(raw.Now), nil
}

// GroupMembers lists the nodes one group may dial, in the order mihomo keeps
// them. The registration path walks this list so the pool takes turns; a
// url-test group only ever reports the node it currently likes.
func (c *Client) GroupMembers(ctx context.Context, group string) ([]string, error) {
	if strings.TrimSpace(group) == "" {
		return nil, errors.New("group name is empty")
	}
	body, err := c.call(ctx, http.MethodGet, "/proxies/"+url.PathEscape(group), nil)
	if err != nil {
		return nil, err
	}
	var raw struct {
		All []string `json:"all"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode mihomo group: %w", err)
	}
	return raw.All, nil
}

// SelectGroup pins a selector group to one member. The registration front
// groups are selectors for this reason: which node enrols a device has to be
// decided by the caller, not won by whichever node answers a latency race.
func (c *Client) SelectGroup(ctx context.Context, group, name string) error {
	if strings.TrimSpace(group) == "" {
		return errors.New("group name is empty")
	}
	if strings.TrimSpace(name) == "" {
		return errors.New("proxy name is empty")
	}
	payload, err := json.Marshal(map[string]string{"name": name})
	if err != nil {
		return err
	}
	_, err = c.call(ctx, http.MethodPut, "/proxies/"+url.PathEscape(group), payload)
	return err
}

// MemberDelays reports the last delay mihomo measured for every proxy it knows,
// in milliseconds, with 0 meaning "never answered". One /proxies read serves a
// whole group, which keeps a weighted front rotation to a single controller
// call. Weighting needs these because mihomo's own groups cannot carry weights:
// a url-test group picks one winner and a selector knows nothing about latency,
// so the choice has to be made here.
func (c *Client) MemberDelays(ctx context.Context) (map[string]int, error) {
	body, err := c.call(ctx, http.MethodGet, "/proxies", nil)
	if err != nil {
		return nil, err
	}
	var raw struct {
		Proxies map[string]struct {
			History []struct {
				Delay int `json:"delay"`
			} `json:"history"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode mihomo proxies: %w", err)
	}
	delays := make(map[string]int, len(raw.Proxies))
	for name, proxy := range raw.Proxies {
		if n := len(proxy.History); n > 0 {
			delays[name] = proxy.History[n-1].Delay
		}
	}
	return delays, nil
}

// CloseProxyConnections drops the live connections that ride one proxy. A WARP
// tunnel holds a single h2 connection to its exit address, so pinning a new
// front node moves nothing until that connection is torn down: the retry would
// travel the old path to the same exit and meet the same rate limit. Only the
// named proxy's connections are closed, so the rest of the pool keeps serving.
func (c *Client) CloseProxyConnections(ctx context.Context, proxy string) (int, error) {
	body, err := c.call(ctx, http.MethodGet, "/connections", nil)
	if err != nil {
		return 0, err
	}
	var raw struct {
		Connections []struct {
			ID     string   `json:"id"`
			Chains []string `json:"chains"`
		} `json:"connections"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return 0, fmt.Errorf("decode mihomo connections: %w", err)
	}
	closed := 0
	for _, conn := range raw.Connections {
		if conn.ID == "" || !slices.Contains(conn.Chains, proxy) {
			continue
		}
		if _, err := c.call(ctx, http.MethodDelete, "/connections/"+conn.ID, nil); err != nil {
			return closed, err
		}
		closed++
	}
	return closed, nil
}

// ErrProbeFailed marks a probe that mihomo itself reported as failed. The
// caller only deletes nodes on this error, never on a transport problem between
// the gateway and its own controller.
var ErrProbeFailed = errors.New("probe failed")

// ProbeProxy measures a single node with the same URL and timeout the group
// health check uses and returns its latency in milliseconds. A failure mihomo
// reports (a non-2xx answer) comes back wrapped in ErrProbeFailed; anything else
// means the probe could not be made at all.
func (c *Client) ProbeProxy(ctx context.Context, name, target string, timeout time.Duration) (int, error) {
	if strings.TrimSpace(name) == "" {
		return 0, errors.New("proxy name is empty")
	}
	query := url.Values{}
	if target != "" {
		query.Set("url", target)
	}
	if timeout > 0 {
		query.Set("timeout", strconv.Itoa(int(timeout/time.Millisecond)))
	}
	ctx, cancel := context.WithTimeout(ctx, probeBudget(timeout))
	defer cancel()
	body, err := c.callWith(ctx, c.slow, http.MethodGet, "/proxies/"+url.PathEscape(name)+"/delay", nil, query)
	if err != nil {
		if isControllerStatusError(err) {
			return 0, fmt.Errorf("%w: %v", ErrProbeFailed, err)
		}
		return 0, err
	}
	var answer struct {
		Delay int `json:"delay"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return 0, fmt.Errorf("decode mihomo delay answer: %w", err)
	}
	if answer.Delay <= 0 {
		return 0, ErrProbeFailed
	}
	return answer.Delay, nil
}

// probeBudget leaves room for one node probe on top of the timeout mihomo was
// given, so a stuck answer cannot hold the recheck phase open.
func probeBudget(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return 2*timeout + 10*time.Second
}

// isControllerStatusError tells an HTTP answer from the controller apart from a
// transport failure: only the former says anything about the node.
func isControllerStatusError(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, "mihomo controller ") && strings.Contains(message, ": HTTP ")
}

// ProxyNode is one provider node with its last health result.
type ProxyNode struct {
	Name  string `json:"name"`
	Alive bool   `json:"alive"`
}

// Reload asks mihomo to re-read a config file in place. It is used when the
// subscription changed the region mix and the tunnels need new front groups;
// a provider-only reload cannot add those groups.
func (c *Client) Reload(ctx context.Context, path string) error {
	// mihomo resolves the path in its own process and rejects anything that is
	// not absolute, so normalise it here instead of trusting every caller.
	if !filepath.IsAbs(path) {
		if absolute, err := filepath.Abs(path); err == nil {
			path = absolute
		}
	}
	payload, err := json.Marshal(map[string]string{"path": path})
	if err != nil {
		return fmt.Errorf("encode mihomo reload: %w", err)
	}
	query := url.Values{}
	query.Set("force", "true")
	endpoint := *c.base
	endpoint.Path = c.base.Path + "/configs"
	endpoint.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if c.secret != "" {
		request.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.http.Do(request)
	if err != nil {
		return fmt.Errorf("mihomo reload: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("mihomo reload: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// ProviderNames lists every proxy provider the controller knows. The sharded
// front render names its copies frontsrc-1..N, so a reader looking for the pool
// has to discover them instead of assuming one fixed name.
func (c *Client) ProviderNames(ctx context.Context) ([]string, error) {
	body, err := c.call(ctx, http.MethodGet, "/providers/proxies", nil)
	if err != nil {
		return nil, err
	}
	var raw struct {
		Providers map[string]json.RawMessage `json:"providers"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode mihomo providers: %w", err)
	}
	names := make([]string, 0, len(raw.Providers))
	for name := range raw.Providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// ProviderProxies lists one provider's nodes with their last health result, so
// the gateway can count how many nodes a region still has.
func (c *Client) ProviderProxies(ctx context.Context, name string) ([]ProxyNode, error) {
	body, err := c.do(ctx, http.MethodGet, name, nil)
	if err != nil {
		return nil, err
	}
	var raw struct {
		Proxies []ProxyNode `json:"proxies"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode mihomo provider proxies: %w", err)
	}
	return raw.Proxies, nil
}

// Provider reads one proxy provider's state.
func (c *Client) Provider(ctx context.Context, name string) (ProviderStatus, error) {
	body, err := c.do(ctx, http.MethodGet, name, nil)
	if err != nil {
		return ProviderStatus{}, err
	}
	var raw struct {
		Name      string    `json:"name"`
		Type      string    `json:"type"`
		Vehicle   string    `json:"vehicleType"`
		UpdatedAt time.Time `json:"updatedAt"`
		Proxies   []struct {
			Name  string `json:"name"`
			Alive bool   `json:"alive"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return ProviderStatus{}, fmt.Errorf("decode mihomo provider: %w", err)
	}
	status := ProviderStatus{Name: raw.Name, Type: raw.Type, Vehicle: raw.Vehicle, UpdatedAt: raw.UpdatedAt}
	for _, proxy := range raw.Proxies {
		status.Proxies = append(status.Proxies, proxy.Name)
		if proxy.Alive {
			status.Alive++
		} else {
			status.Dead++
		}
	}
	status.ProxyCount = len(status.Proxies)
	return status, nil
}

// escapePath escapes a provider path segment by segment. Provider calls such as
// the health check append an action ("front/healthcheck"), so escaping the whole
// string would turn the separator into %2F and the controller answers 404.
func escapePath(value string) string {
	segments := strings.Split(value, "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	return strings.Join(segments, "/")
}

func (c *Client) do(ctx context.Context, method, provider string, payload []byte, query ...url.Values) ([]byte, error) {
	return c.call(ctx, method, "/providers/proxies/"+escapePath(provider), payload, query...)
}

func (c *Client) call(ctx context.Context, method, path string, payload []byte, query ...url.Values) ([]byte, error) {
	return c.callWith(ctx, c.http, method, path, payload, query...)
}

// callWith sends one controller request through client, so a call can pick the
// short-timeout client or the one that relies on the caller's context.
func (c *Client) callWith(ctx context.Context, client *http.Client, method, path string, payload []byte, query ...url.Values) ([]byte, error) {
	endpoint := *c.base
	endpoint.Path = c.base.Path + path
	if len(query) > 0 && query[0] != nil {
		endpoint.RawQuery = query[0].Encode()
	}
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
	if err != nil {
		return nil, fmt.Errorf("build mihomo request: %w", err)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("call mihomo controller: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read mihomo response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		detail := strings.TrimSpace(string(data))
		if len(detail) > 200 {
			detail = detail[:200]
		}
		if detail == "" {
			return nil, fmt.Errorf("mihomo controller %s %s: HTTP %d", method, endpoint.Path, resp.StatusCode)
		}
		return nil, fmt.Errorf("mihomo controller %s %s: HTTP %d: %s", method, endpoint.Path, resp.StatusCode, detail)
	}
	return data, nil
}
