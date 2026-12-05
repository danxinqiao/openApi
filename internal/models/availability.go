package models

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// FreeModelCheckInterval is the delay before a free model is probed again
// after a success or an inconclusive failure.
const FreeModelCheckInterval = time.Hour

// FailedModelCheckInterval is the longer delay once a probe has found the model
// unavailable, and after an inconclusive recheck of a disabled model.
const FailedModelCheckInterval = 24 * time.Hour

// EffortProbe is the result of the automatic reasoning-effort probe: the
// highest Effort the model accepted ("none" when only the baseline request
// succeeded) and the Protocol it was probed on. Reset is never persisted; it
// asks Record to clear a previously stored result.
type EffortProbe struct {
	Effort   string `json:"effort,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Reset    bool   `json:"-"`
}

// Availability is the probe state of one free model. Generation lives only in
// memory: every manual/automatic switch bumps it, so Record can drop the result
// of a probe that started before the switch. ProbeVersion 0 marks a record
// written by the old probe, which AvailabilityStore migrates on load.
type Availability struct {
	Model           string      `json:"model"`
	Disabled        bool        `json:"disabled"`
	CheckedAt       time.Time   `json:"checked_at,omitempty"`
	NextCheck       time.Time   `json:"next_check"`
	Reason          string      `json:"reason,omitempty"`
	Channel         string      `json:"channel,omitempty"`
	Manual          bool        `json:"manual,omitempty"`
	Generation      uint64      `json:"-"`
	ProbeVersion    int         `json:"probe_version,omitempty"`
	AutoEffort      EffortProbe `json:"auto_effort,omitempty"`
	EffortCheckedAt time.Time   `json:"effort_checked_at,omitempty"`
}

const (
	// availabilityDebounce coalesces passive observations into one write, so a
	// request never waits on the disk.
	availabilityDebounce = 200 * time.Millisecond
	// availabilityRetry is the delay before a failed background write is retried.
	availabilityRetry = 5 * time.Second
)

// AvailabilityRegistry tracks which free models the background probes found
// available and which ones an operator put under manual control. It is
// persisted as JSON at path, or kept in memory only when path is empty.
type AvailabilityRegistry struct {
	mu    sync.RWMutex
	path  string
	items map[string]Availability

	// writeMu serializes disk writes; dirty is guarded by mu. saveCh has room
	// for one wakeup, so a burst of passive observations coalesces.
	writeMu sync.Mutex
	saveCh  chan struct{}
	stopCh  chan struct{}
	doneCh  chan struct{}
	started bool
	closed  bool
	dirty   bool
}

// AvailabilityStore loads the registry from path. A missing file starts an
// empty registry; an unreadable or malformed one is an error.
func AvailabilityStore(path string) (*AvailabilityRegistry, error) {
	s := &AvailabilityRegistry{path: path, items: map[string]Availability{}}
	if path != "" {
		b, err := os.ReadFile(path)
		if err == nil {
			if err = json.Unmarshal(b, &s.items); err != nil {
				return nil, err
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	if s.items == nil {
		s.items = map[string]Availability{}
	}
	// Legacy probes used invalid session IDs and treated temporary errors as
	// permanent failures. These records cannot establish model unavailability.
	// The migration stays in memory and is re-derived on every load; the next
	// explicit write persists it.
	for model, item := range s.items {
		if item.ProbeVersion == 0 && item.Disabled {
			item.Disabled = false
			item.NextCheck = time.Time{}
			item.Reason = "legacy_probe_recheck"
			s.items[model] = item
		}
		// Manual restores predate the manual lock flag. Preserve the
		// operator's intent: a model left as manually_enabled stays under
		// manual control instead of falling back under automatic probing.
		if !item.Disabled && !item.Manual && item.Reason == "manually_enabled" {
			item.Manual = true
			s.items[model] = item
		}
	}
	if path != "" {
		s.startWriter()
	}
	return s, nil
}

// Get returns the record of model, or an enabled, never-checked record when the
// registry has none.
func (s *AvailabilityRegistry) Get(model string) Availability {
	s.mu.RLock()
	defer s.mu.RUnlock()
	item := s.items[model]
	item.Model = model
	return item
}

func (s *AvailabilityRegistry) Disabled(model string) bool { return s.Get(model).Disabled }

// SetManual switches a model between manual and automatic control. Manual
// mode keeps the model enabled and excludes it from automatic probing;
// switching back to automatic schedules a probe on the next check. A call that
// does not change the mode is a no-op. A switch bumps Generation, and the
// previous record is restored when it cannot be persisted.
func (s *AvailabilityRegistry) SetManual(model string, manual bool, now time.Time) error {
	s.mu.Lock()
	item, existed := s.items[model]
	// Retried requests must not erase disable evidence or reset the schedule.
	if item.Manual == manual {
		s.mu.Unlock()
		return nil
	}
	previous := item
	item.Model = model
	item.Manual = manual
	item.Generation++
	item.ProbeVersion = 1
	if manual {
		item.Disabled = false
		item.Reason = "manually_enabled"
		item.NextCheck = now.Add(FreeModelCheckInterval)
	} else {
		item.Reason = "auto_probe"
		item.NextCheck = time.Time{}
	}
	s.items[model] = item
	s.markDirtyLocked()
	s.mu.Unlock()
	// An operator action is explicit, so it waits for the write.
	if err := s.flushNow(); err != nil {
		s.mu.Lock()
		if existed {
			s.items[model] = previous
		} else {
			delete(s.items, model)
		}
		s.mu.Unlock()
		return err
	}
	return nil
}

// Restore takes the model under manual control, which re-enables it and, by
// bumping Generation, invalidates results from probes that were already
// running. A model already under manual control is left untouched and its
// Generation is not bumped; Record ignores manual records anyway.
func (s *AvailabilityRegistry) Restore(model string, now time.Time) error {
	return s.SetManual(model, true, now)
}

// ScheduleSweep marks every automatically controlled model due for a probe,
// so the next check pass re-probes them instead of waiting out their
// scheduled backoff. Manually controlled records are left untouched.
func (s *AvailabilityRegistry) ScheduleSweep() error {
	s.mu.Lock()
	for model, item := range s.items {
		if item.Manual {
			continue
		}
		item.NextCheck = time.Time{}
		s.items[model] = item
	}
	s.markDirtyLocked()
	s.mu.Unlock()
	return s.flushNow()
}

// Record stores the result of an automatic probe that started when the record
// was at generation. The result is dropped when Generation has moved on since
// then or the model is under manual control. Only the reason
// "model_unavailable" disables a model and moves it to the daily schedule; any
// other failure of an enabled model is recorded with an hourly retry. A
// successful probe stores effort when it names a level and clears the stored
// level when effort.Reset is set.
func (s *AvailabilityRegistry) Record(model string, generation uint64, success bool, reason, channel string, now time.Time, effort EffortProbe) error {
	s.mu.Lock()
	item := s.items[model]
	if item.Generation != generation {
		s.mu.Unlock()
		return nil
	}
	// Manual control freezes the record: automatic probes must never
	// overwrite a manually_enabled state (neither Disabled nor Reason).
	if item.Manual {
		s.mu.Unlock()
		return nil
	}
	item.Model = model
	if success {
		item.Disabled = false
	} else if reason == "model_unavailable" {
		item.Disabled = true
	} else if item.Disabled {
		// An inconclusive recheck of a still-disabled model carries no new
		// evidence. Keep the previous disable reason and backoff instead of
		// resetting to an hourly retry with the transient error.
		item.CheckedAt = now
		item.ProbeVersion = 1
		// A scheduled recheck has already reached NextCheck. Advance it to
		// avoid probing on every scheduler tick after an inconclusive result.
		if !item.NextCheck.After(now) {
			item.NextCheck = now.Add(FailedModelCheckInterval)
		}
		s.items[model] = item
		s.markDirtyLocked()
		s.mu.Unlock()
		return s.flushNow()
	}
	item.CheckedAt, item.Reason, item.Channel = now, reason, channel
	item.ProbeVersion = 1
	if success && effort.Effort != "" {
		item.AutoEffort, item.EffortCheckedAt = effort, now
	} else if success && effort.Reset {
		item.AutoEffort, item.EffortCheckedAt = EffortProbe{}, time.Time{}
	}
	interval := FreeModelCheckInterval
	if !success && reason == "model_unavailable" {
		interval = FailedModelCheckInterval
	}
	item.NextCheck = now.Add(interval)
	s.items[model] = item
	s.markDirtyLocked()
	s.mu.Unlock()
	return s.flushNow()
}

// RecordPassiveObservation updates model availability based on real user traffic.
// Unlike active synthetic probes, it never issues upstream requests.
// 2xx marks model available. Generic HTTP 400, 404, 429, 403, 5xx, timeouts
// and transport errors never disable the model. Only an explicit, authoritative
// model-unavailable response (isModelUnavailable: model_not_found, model_retired, etc.)
// can mark a model as disabled.
func (s *AvailabilityRegistry) RecordPassiveObservation(model string, success bool, status int, body string, channel string, now time.Time) error {
	s.mu.Lock()
	previous := s.items[model]
	if previous.Manual {
		s.mu.Unlock()
		return nil
	}
	item := previous
	item.Model = model
	item.ProbeVersion = 1
	item.CheckedAt = now
	item.Channel = channel
	if success {
		item.Disabled = false
		item.Reason = "passive_traffic_succeeded"
		item.NextCheck = now.Add(FreeModelCheckInterval)
	} else if IsModelUnavailableReason(status, body) {
		item.Disabled = true
		item.Reason = "model_unavailable"
		item.NextCheck = now.Add(FailedModelCheckInterval)
	}
	s.items[model] = item
	// A stream of successful requests must not rewrite the file each time.
	// Only a change of the persisted verdict is worth a background write; the
	// in-memory timestamp still moves so the scheduler sees it.
	material := item.Disabled != previous.Disabled || item.Reason != previous.Reason || item.Channel != previous.Channel || previous.CheckedAt.IsZero()
	if material {
		s.saveAsyncLocked()
	}
	s.mu.Unlock()
	return nil
}

// IsModelUnavailableReason reports whether status and response body contain authoritative
// evidence that the model is nonexistent or retired.
func IsModelUnavailableReason(status int, body string) bool {
	if status != 400 && status != 404 && status != 410 && status != 422 {
		return false
	}
	text := strings.ToLower(body)
	for _, marker := range []string{
		"model_not_found", "model_not_available", "model_retired",
		"model_deprecated", "unknown model", "model does not exist",
		"model has been retired", "model is no longer available",
	} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// markDirtyLocked records that the registry must be written. The caller holds
// s.mu for writing.
func (s *AvailabilityRegistry) markDirtyLocked() {
	if s.path == "" || s.closed {
		return
	}
	s.dirty = true
}

// saveAsyncLocked marks the registry dirty and wakes the background writer.
// The caller holds s.mu for writing.
func (s *AvailabilityRegistry) saveAsyncLocked() {
	s.markDirtyLocked()
	if s.saveCh == nil {
		return
	}
	select {
	case s.saveCh <- struct{}{}:
	default:
	}
}

// startWriter starts the background persistence goroutine.
func (s *AvailabilityRegistry) startWriter() {
	s.saveCh = make(chan struct{}, 1)
	s.stopCh = make(chan struct{})
	s.doneCh = make(chan struct{})
	s.started = true
	go s.writeLoop()
}

// writeLoop debounces changes and retries a failed write.
func (s *AvailabilityRegistry) writeLoop() {
	defer close(s.doneCh)
	var timer *time.Timer
	var timerC <-chan time.Time
	for {
		select {
		case <-s.stopCh:
			if timer != nil {
				timer.Stop()
			}
			return
		case <-s.saveCh:
			if timer == nil {
				timer = time.NewTimer(availabilityDebounce)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(availabilityDebounce)
			}
			timerC = timer.C
		case <-timerC:
			timerC = nil
			if err := s.flushNow(); err != nil {
				timer = time.NewTimer(availabilityRetry)
				timerC = timer.C
			}
		}
	}
}

// flushNow writes the registry. It serializes writers with writeMu and
// marshals under mu only briefly, so the disk write does not block readers.
func (s *AvailabilityRegistry) flushNow() error {
	if s.path == "" {
		return nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	s.dirty = false
	b, err := json.MarshalIndent(s.items, "", "  ")
	s.mu.Unlock()
	if err == nil {
		err = writeAvailability(s.path, b)
	}
	if err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
	}
	return err
}

// Close stops the background writer and flushes the final state.
func (s *AvailabilityRegistry) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	started := s.started
	s.mu.Unlock()
	if started {
		close(s.stopCh)
		<-s.doneCh
	}
	return s.flushNow()
}

// writeAvailability writes b through a temporary file, syncs it and renames it
// over path.
func writeAvailability(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".availability-*.tmp")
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
