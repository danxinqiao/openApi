// Package rotation owns sticky, service-wide model selection. No network call
// runs under its lock. A generation prevents late requests from undoing a
// switch.
package rotation

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"opencode2api/internal/config"
)

// Attempt is one upstream attempt of a rotation request, kept for the WebUI.
// Number counts the attempts of that request across models; Record sets Time.
type Attempt struct {
	Time    time.Time `json:"time"`
	Request string    `json:"request"`
	Alias   string    `json:"alias"`
	Model   string    `json:"model"`
	Number  int       `json:"number"`
	Outcome string    `json:"outcome"`
}

// Switch records one change of a group's current model.
type Switch struct {
	Time   time.Time `json:"time"`
	From   string    `json:"from"`
	To     string    `json:"to"`
	Reason string    `json:"reason"`
}

// Group is one rotation group ("sota" or "sweet"), served under Alias. Order
// is the rotation order and Current the model requests start on. Generation
// grows whenever Current is set and whenever Configure changes Order or Alias.
// Paused maps a model to the end of its pause, Available holds the models of
// the last Sync, and Switches keeps the latest 30 switches.
type Group struct {
	ID         string               `json:"id"`
	Alias      string               `json:"alias"`
	Order      []string             `json:"order"`
	Current    string               `json:"current"`
	Generation uint64               `json:"generation"`
	Paused     map[string]time.Time `json:"paused"`
	Available  map[string]bool      `json:"available"`
	Switches   []Switch             `json:"switches"`
}

// Snapshot is the rotation state: both groups, the latest 100 attempts, the
// configured first-output timeout, and the error of the last write when it
// failed.
type Snapshot struct {
	Groups             []*Group  `json:"groups"`
	Attempts           []Attempt `json:"attempts"`
	PersistenceError   string    `json:"persistence_error,omitempty"`
	FirstOutputSeconds int       `json:"first_output_seconds"`
}

// Token is the model Select handed to a request, with the group generation it
// was selected at. Fail only switches away from the model while that
// generation is still current.
type Token struct {
	Group, Model string
	Generation   uint64
}

const (
	// persistDebounce coalesces a burst of state changes into one write, so the
	// request path never waits on the disk.
	persistDebounce = 200 * time.Millisecond
	// persistRetry is the delay before a failed background write is retried.
	persistRetry = 5 * time.Second
	// persistError is the operator-facing text kept in Snapshot.
	persistError = "轮转状态写入失败，请检查磁盘空间和文件权限"
)

// Manager owns the rotation state and persists it as JSON at path, or keeps it
// in memory only when path is empty. mu guards all state; methods ending in
// Locked expect the caller to hold it. Persistence runs on its own goroutine,
// so Select, Fail, Sync and Record never block on the disk.
type Manager struct {
	mu    sync.Mutex
	path  string
	state Snapshot
	cfg   config.RotationConfig

	// aliasIndex maps an alias to its group ID. It is rebuilt under mu and read
	// without it because GroupID runs on every inference request.
	aliasIndex atomic.Pointer[map[string]string]
	// firstOutput mirrors state.FirstOutputSeconds for the same reason.
	firstOutput atomic.Int64

	// writeMu serializes disk writes; dirty is guarded by mu. saveCh has room
	// for one wakeup, so a burst of changes coalesces into a single write.
	writeMu sync.Mutex
	saveCh  chan struct{}
	stopCh  chan struct{}
	doneCh  chan struct{}
	started bool
	closed  bool
	dirty   bool
}

// New loads the state from path (a missing file starts empty), applies cfg and
// persists the result. It fails when the file cannot be read or parsed, when
// its groups are not exactly sota and sweet, or when the state cannot be
// written.
func New(path string, cfg config.RotationConfig) (*Manager, error) {
	m := &Manager{path: path}
	if path != "" {
		data, err := os.ReadFile(path)
		if err == nil {
			if err := json.Unmarshal(data, &m.state); err != nil {
				return nil, fmt.Errorf("invalid rotation state: %w", err)
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	if len(m.state.Groups) != 0 && (len(m.state.Groups) != 2 || m.state.Groups[0] == nil || m.state.Groups[1] == nil || m.state.Groups[0].ID != "sota" || m.state.Groups[1].ID != "sweet") {
		return nil, fmt.Errorf("invalid rotation groups")
	}
	m.Configure(cfg)
	if m.path != "" {
		if err := m.flushNow(); err != nil {
			return nil, fmt.Errorf("cannot persist rotation state: %w", err)
		}
		m.startWriter()
	}
	return m, nil
}

// Configure applies the configured aliases and orders and persists the state.
// When a group has no order yet, or its configured order differs from the one
// applied last, the configured order replaces it and the models of the old
// order that it omits are appended. A Current that left the order moves to its
// first model.
func (m *Manager) Configure(cfg config.RotationConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg.Defaults()
	for i, c := range []config.RotationGroup{cfg.SOTA, cfg.Sweet} {
		id := []string{"sota", "sweet"}[i]
		if len(m.state.Groups) <= i {
			m.state.Groups = append(m.state.Groups, &Group{ID: id})
		}
		g := m.state.Groups[i]
		previous := m.cfg.SOTA
		if i == 1 {
			previous = m.cfg.Sweet
		}
		order := slices.Clone(g.Order)
		if len(order) == 0 || !slices.Equal(previous.Order, c.Order) {
			order = slices.Clone(c.Order)
			for _, v := range g.Order {
				if !slices.Contains(order, v) {
					order = append(order, v)
				}
			}
		}
		if !slices.Equal(order, g.Order) || g.Alias != c.Alias {
			g.Generation++
		}
		g.Order = order
		g.Alias = c.Alias
		if g.Paused == nil {
			g.Paused = map[string]time.Time{}
		}
		if !slices.Contains(g.Order, g.Current) && len(g.Order) > 0 {
			g.Current = g.Order[0]
			g.Generation++
		}
	}
	m.cfg = cfg
	m.state.FirstOutputSeconds = cfg.FirstOutputSeconds
	m.firstOutput.Store(int64(cfg.FirstOutputSeconds))
	m.rebuildAliasLocked()
	m.saveLocked()
}

// rebuildAliasLocked refreshes the lock-free alias index. The caller holds m.mu.
func (m *Manager) rebuildAliasLocked() {
	index := make(map[string]string, len(m.state.Groups))
	for _, g := range m.state.Groups {
		if g == nil {
			continue
		}
		// Keep the first match so a duplicated alias resolves like the linear
		// scan this index replaces.
		if _, ok := index[g.Alias]; !ok {
			index[g.Alias] = g.ID
		}
	}
	m.aliasIndex.Store(&index)
}

// Sync replaces each group's Available set with the models of available that
// belong to it (the SOTA models to sota, every other model to sweet). Models
// new to a group are appended to its order in sorted order, glm-5.3-flash
// first when the order was empty, and a group without a Current starts on its
// first model. The state is persisted only when an order or Current changed.
func (m *Manager) Sync(available map[string]bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for _, g := range m.state.Groups {
		g.Available = map[string]bool{}
		for model := range available {
			if config.IsSOTA(model) == (g.ID == "sota") {
				g.Available[model] = true
			}
		}
		added := []string{}
		for model := range g.Available {
			if !slices.Contains(g.Order, model) {
				added = append(added, model)
			}
		}
		sort.Strings(added)
		if len(g.Order) == 0 && slices.Contains(added, "glm-5.3-flash") {
			added = append([]string{"glm-5.3-flash"}, slices.Delete(added, slices.Index(added, "glm-5.3-flash"), slices.Index(added, "glm-5.3-flash")+1)...)
		}
		if len(added) > 0 {
			g.Order = append(g.Order, added...)
			changed = true
		}
		if g.Current == "" && len(g.Order) > 0 {
			g.Current = g.Order[0]
			g.Generation++
			changed = true
		}
	}
	if changed {
		m.saveLocked()
	}
}

// GroupID returns the ID of the group served under alias, or "" when alias
// names no group. It reads the immutable alias index, so the inference path
// takes no lock.
func (m *Manager) GroupID(alias string) string {
	index := m.aliasIndex.Load()
	if index == nil {
		return ""
	}
	return (*index)[alias]
}

// FirstOutputSeconds returns the configured first-output timeout without
// taking the state lock.
func (m *Manager) FirstOutputSeconds() int {
	return int(m.firstOutput.Load())
}

// Snapshot returns a deep copy of the state.
func (m *Manager) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Snapshot{
		Groups:             make([]*Group, 0, len(m.state.Groups)),
		Attempts:           slices.Clone(m.state.Attempts),
		PersistenceError:   m.state.PersistenceError,
		FirstOutputSeconds: m.state.FirstOutputSeconds,
	}
	for _, g := range m.state.Groups {
		if g == nil {
			s.Groups = append(s.Groups, nil)
			continue
		}
		clone := *g
		clone.Order = slices.Clone(g.Order)
		clone.Switches = slices.Clone(g.Switches)
		clone.Paused = maps.Clone(g.Paused)
		clone.Available = maps.Clone(g.Available)
		s.Groups = append(s.Groups, &clone)
	}
	return s
}

// groupLocked returns the group with id, or nil. The caller holds m.mu.
func (m *Manager) groupLocked(id string) *Group {
	for _, g := range m.state.Groups {
		if g.ID == id {
			return g
		}
	}
	return nil
}

// modelUsable reports whether model is available in g and not paused.
func modelUsable(g *Group, model string) bool {
	return g.Available[model] && !time.Now().Before(g.Paused[model])
}

// Select returns the first usable model of group id that the request has not
// visited, starting at Current and following the order. When Current itself
// is unusable, the selection becomes the new global Current; skipping a model
// the request already visited does not. It reports false when no model is
// left.
func (m *Manager) Select(id string, visited map[string]bool) (Token, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g := m.groupLocked(id)
	if g == nil || len(g.Order) == 0 {
		return Token{}, false
	}
	start := max(slices.Index(g.Order, g.Current), 0)
	for n := 0; n < len(g.Order); n++ {
		model := g.Order[(start+n)%len(g.Order)]
		if visited[model] || !modelUsable(g, model) {
			continue
		}
		// A request-local skip must not change a newer, healthy global selection.
		if !modelUsable(g, g.Current) {
			m.switchLocked(g, model, "当前模型暂停或已下架")
			m.saveLocked()
		}
		return Token{g.ID, model, g.Generation}, true
	}
	return Token{}, false
}

// switchLocked sets the Current of g to to, bumps its Generation and records
// the switch only when the model changes, keeping the latest 30. The caller persists the state.
func (m *Manager) switchLocked(g *Group, to, reason string) {
	from := g.Current
	g.Current = to
	g.Generation++
	if from == to {
		return
	}
	g.Switches = append(g.Switches, Switch{time.Now().UTC(), from, to, reason})
	if len(g.Switches) > 30 {
		g.Switches = g.Switches[len(g.Switches)-30:]
	}
}

// Fail pauses the model of t for pause, never shortening a longer pause. If
// t is still the group's Current at the same generation, Current moves to the
// next usable model in the order; when there is none, it remains the same model
// and Generation still bumps without recording a switch.
func (m *Manager) Fail(t Token, pause time.Duration, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g := m.groupLocked(t.Group)
	if g == nil {
		return
	}
	until := time.Now().Add(pause).UTC()
	if until.After(g.Paused[t.Model]) {
		g.Paused[t.Model] = until
	}
	if g.Current == t.Model && g.Generation == t.Generation {
		start := slices.Index(g.Order, t.Model)
		next := t.Model
		for n := 1; n < len(g.Order); n++ {
			v := g.Order[(start+n)%len(g.Order)]
			if modelUsable(g, v) {
				next = v
				break
			}
		}
		m.switchLocked(g, next, reason)
	}
	m.saveLocked()
}

// Manual makes model the Current of group id at an operator's request and
// lifts its pause. The model must be in the group's order and available. It
// fails when the new state cannot be persisted.
func (m *Manager) Manual(id, model string) error {
	m.mu.Lock()
	g := m.groupLocked(id)
	if g == nil || !slices.Contains(g.Order, model) || !g.Available[model] {
		m.mu.Unlock()
		return fmt.Errorf("请选择该组当前可用的 Go 模型")
	}
	delete(g.Paused, model)
	m.switchLocked(g, model, "管理员手动切换")
	m.markDirtyLocked()
	m.mu.Unlock()
	// An operator action is explicit, so it waits for the write instead of
	// leaving it to the background writer.
	if err := m.flushNow(); err != nil {
		return fmt.Errorf("轮转状态保存失败")
	}
	return nil
}

// Record stamps a with the current time and keeps it among the latest 100
// attempts.
func (m *Manager) Record(a Attempt) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a.Time = time.Now().UTC()
	m.state.Attempts = append(m.state.Attempts, a)
	if len(m.state.Attempts) > 100 {
		m.state.Attempts = m.state.Attempts[len(m.state.Attempts)-100:]
	}
	m.saveLocked()
}

// saveLocked marks the state dirty and wakes the background writer. It never
// touches the disk, so it is safe on the request path. Close flushes the final
// state.
func (m *Manager) saveLocked() {
	m.markDirtyLocked()
	if m.saveCh == nil {
		return
	}
	select {
	case m.saveCh <- struct{}{}:
	default:
	}
}

// markDirtyLocked records that the state must be written. The caller holds m.mu.
func (m *Manager) markDirtyLocked() {
	if m.path == "" || m.closed {
		return
	}
	m.dirty = true
}

// startWriter starts the background persistence goroutine.
func (m *Manager) startWriter() {
	m.saveCh = make(chan struct{}, 1)
	m.stopCh = make(chan struct{})
	m.doneCh = make(chan struct{})
	m.started = true
	go m.writeLoop()
}

// writeLoop debounces changes and retries a failed write.
func (m *Manager) writeLoop() {
	defer close(m.doneCh)
	var timer *time.Timer
	var timerC <-chan time.Time
	for {
		select {
		case <-m.stopCh:
			if timer != nil {
				timer.Stop()
			}
			return
		case <-m.saveCh:
			if timer == nil {
				timer = time.NewTimer(persistDebounce)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(persistDebounce)
			}
			timerC = timer.C
		case <-timerC:
			timerC = nil
			if err := m.flushNow(); err != nil {
				timer = time.NewTimer(persistRetry)
				timerC = timer.C
			}
		}
	}
}

// flushNow writes the current state. It serializes writers with writeMu and
// marshals under mu only briefly, so the disk write does not block the request
// path.
func (m *Manager) flushNow() error {
	if m.path == "" {
		return nil
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	m.mu.Lock()
	if !m.dirty {
		m.mu.Unlock()
		return nil
	}
	m.dirty = false
	b, err := json.MarshalIndent(m.state, "", "  ")
	m.mu.Unlock()
	if err == nil {
		err = writeAtomic(m.path, b)
	}
	m.mu.Lock()
	if err != nil {
		m.dirty = true
		m.state.PersistenceError = persistError
	} else {
		m.state.PersistenceError = ""
	}
	m.mu.Unlock()
	return err
}

// Close stops the background writer and flushes the final state.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	started := m.started
	m.mu.Unlock()
	if started {
		close(m.stopCh)
		<-m.doneCh
	}
	return m.flushNow()
}

// writeAtomic writes b through a temporary file, syncs it and renames it over
// path.
func writeAtomic(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".rotation-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
