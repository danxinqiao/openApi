package mihomo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// The tunnel process is managed here rather than by systemd, supervisord or a
// shell loop: the gateway is the only thing that knows which config revision a
// crash belongs to, so it is also the only thing that can roll back to the
// previous one instead of restarting into the same broken file.

// RuntimeState is the process side of the tunnel stack, as the UI reports it.
type RuntimeState struct {
	Running bool `json:"running"`
	PID     int  `json:"pid,omitempty"`
	// Restarts counts recoveries after an unexpected exit, not operator
	// restarts, so a stable deployment shows a flat number.
	Restarts int    `json:"restarts"`
	Since    string `json:"since,omitempty"`
	// LastExit and LastError explain the most recent recovery.
	LastExit  string `json:"last_exit,omitempty"`
	LastError string `json:"last_error,omitempty"`
	// ConfigOK is false while the last render was rejected.
	ConfigOK bool `json:"config_ok"`
	// Degraded is true while mihomo runs the DIRECT fallback instead of the
	// rendered tunnels.
	Degraded bool `json:"degraded,omitempty"`
	// Stopped reports an operator stop, which the watchdog respects.
	Stopped bool `json:"stopped,omitempty"`
}

// Runtime reports the current process state.
func (s *Supervisor) Runtime() RuntimeState {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := RuntimeState{
		Running:   s.running,
		Restarts:  s.restarts,
		LastExit:  s.lastExit,
		LastError: s.lastError,
		ConfigOK:  s.configOK,
		Degraded:  s.degraded,
		Stopped:   s.stopped,
	}
	if s.cmd != nil && s.cmd.Process != nil {
		state.PID = s.cmd.Process.Pid
	}
	if !s.startedAt.IsZero() {
		state.Since = s.startedAt.UTC().Format(time.RFC3339)
	}
	return state
}

// RestartRuntime stops and starts the tunnel process on the current config. It
// is the operator action; the watchdog is what recovers unexpected exits.
func (s *Supervisor) RestartRuntime(ctx context.Context) error {
	s.logger.Info("mihomo restart requested")
	s.stopProcess()
	s.mu.Lock()
	s.stopped = false
	s.mu.Unlock()
	return s.boot(ctx)
}

// StopRuntime stops the tunnel process and keeps it stopped: the watchdog only
// recovers unexpected exits, so an operator stop survives until StartRuntime.
func (s *Supervisor) StopRuntime() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.stopProcess()
	s.logger.Info("mihomo stopped by operator")
}

// StartRuntime starts a stopped process again, reusing the config on disk.
func (s *Supervisor) StartRuntime(ctx context.Context) error {
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	if running {
		return nil
	}
	s.logger.Info("mihomo start requested")
	s.mu.Lock()
	s.stopped = false
	s.mu.Unlock()
	return s.boot(ctx)
}

// boot brings the process up on the best config available: the current one, the
// previous revision, or the DIRECT fallback. Each step is tried only because the
// one before it failed, and the reason is logged, so a deployment that keeps
// degrading is visible instead of silently running without WARP.
func (s *Supervisor) boot(ctx context.Context) error {
	// boot is reachable from the watchdog, from RestartRuntime/StartRuntime and
	// from the gateway retry loop. Two boots at once used to race: one spawns the
	// child, the other reaps "orphans" and kills it, which drops every listener.
	s.bootMu.Lock()
	defer s.bootMu.Unlock()
	binary, err := s.binaryPath()
	if err != nil {
		s.recordError(err)
		return err
	}
	if reaped := reapOrphans(s.opts.DataDir, s.logger); reaped > 0 {
		s.logger.Warn("killed leftover mihomo processes before starting", "count", reaped)
	}
	live := filepath.Join(s.opts.DataDir, configFileName)
	var lastErr error
	if err := s.TestConfig(ctx, live); err == nil {
		s.setConfigOK()
		if err := s.trySpawn(ctx, binary); err == nil {
			s.setDegraded(false)
			return nil
		} else {
			lastErr = err
		}
	} else {
		lastErr = err
		s.setConfigError(err)
		s.logger.Warn("mihomo config is not loadable", "error", err)
	}
	if err := s.restorePreviousConfig(ctx); err == nil {
		if err := s.trySpawn(ctx, binary); err == nil {
			s.setConfigOK()
			s.setDegraded(false)
			s.logger.Warn("mihomo started on the previous config")
			return nil
		} else {
			lastErr = err
		}
	}
	s.mu.Lock()
	tunnels := append([]Tunnel(nil), s.tunnels...)
	s.mu.Unlock()
	// The live file is the config that just failed to load. applyConfig keeps the
	// previous revision by copying the live file first, so leaving it in place
	// would overwrite the last known-good revision with the broken one and make
	// the degraded start permanent: every later boot would validate DIRECT and
	// never come back to a WARP config.
	lastLive, lastLiveErr := os.ReadFile(live)
	_ = os.Remove(live)
	if err := s.applyConfig(ctx, FallbackConfigYAML(s.opts.Controller, tunnels)); err == nil {
		s.setDegraded(true)
		if err := s.trySpawn(ctx, binary); err == nil {
			s.logger.Error("mihomo running degraded: every listener is DIRECT, no WARP exit")
			return nil
		} else {
			lastErr = err
		}
	} else if lastLiveErr == nil {
		// The fallback could not be promoted (it was rejected, or the boot
		// deadline ran out): put the revision back so the data dir keeps a config
		// to inspect and the next boot still has something to fall back from.
		_ = os.WriteFile(live, lastLive, 0o600)
	}
	if lastErr == nil {
		lastErr = errors.New("mihomo did not start")
	}
	s.recordError(lastErr)
	return fmt.Errorf("mihomo could not start: %w", lastErr)
}

// trySpawn starts the binary and waits for its controller, including the check
// that our own child is the one answering: with a port conflict the old process
// keeps replying while the new one has already exited.
func (s *Supervisor) trySpawn(ctx context.Context, binary string) error {
	if err := s.spawn(binary); err != nil {
		return err
	}
	if err := s.waitReady(ctx); err != nil {
		s.stopProcess()
		return err
	}
	// Liveness comes from the supervisor's own bookkeeping. os.Process.Signal
	// cannot be used here: on Windows it is unsupported and returns an error
	// even while the child runs, which made every healthy start look like a
	// crash. The waiter goroutine clears s.cmd the moment the child is reaped,
	// so a non-nil entry means the process we spawned is still ours and alive.
	s.mu.Lock()
	alive := s.cmd != nil
	if alive {
		s.running = true
		s.startedAt = time.Now()
		s.lastError = ""
	}
	s.mu.Unlock()
	if !alive {
		s.stopProcess()
		return errors.New("mihomo exited during startup (controller port already in use?)")
	}
	return nil
}

// stopProcess kills the child and forgets it. Clearing s.cmd first is what tells
// the waiter goroutine this exit was intentional, so the watchdog stays quiet.
func (s *Supervisor) stopProcess() {
	s.mu.Lock()
	cmd := s.cmd
	s.cmd = nil
	s.running = false
	s.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	// The waiter goroutine still owns Wait, so killing alone leaves no zombie:
	// it is reaped there as soon as the kernel reports the exit.
	killProcessGroup(cmd)
}

// watch recovers unexpected exits and unresponsive controllers. The backoff
// keeps a crash loop from spending the whole registration quota or filling the
// disk with logs.
func (s *Supervisor) watch(ctx context.Context) {
	backoff := 2 * time.Second
	const maxBackoff = 30 * time.Second
	unresponsive := 0
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.exited:
			s.mu.Lock()
			stopped := s.stopped
			s.mu.Unlock()
			if stopped {
				// Operator stopped it: keep watching, so a later start is
				// guarded again and a stale exit is not counted as a crash.
				unresponsive = 0
				backoff = 2 * time.Second
				continue
			}
			s.mu.Lock()
			s.lastExit = time.Now().UTC().Format(time.RFC3339)
			s.lastError = "process exited unexpectedly"
			s.mu.Unlock()
			s.logger.Warn("mihomo exited unexpectedly, restarting", "backoff", backoff.String())
			if err := sleepCtx(ctx, backoff); err != nil {
				return
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			unresponsive = 0
			if err := s.boot(ctx); err != nil {
				s.logger.Error("mihomo recovery failed", "error", err)
				continue
			}
			s.recordRestart()
		case <-ticker.C:
			s.mu.Lock()
			stopped := s.stopped
			running := s.running
			s.mu.Unlock()
			if stopped || !running {
				continue
			}
			if s.controllerHealthy(ctx) {
				unresponsive = 0
				backoff = 2 * time.Second
				continue
			}
			unresponsive++
			s.logger.Warn("mihomo controller did not answer", "attempts", unresponsive)
			if unresponsive < 3 {
				continue
			}
			unresponsive = 0
			s.logger.Warn("mihomo controller stayed unresponsive, restarting")
			s.stopProcess()
			if err := s.boot(ctx); err != nil {
				s.logger.Error("mihomo recovery failed", "error", err)
				continue
			}
			s.recordRestart()
		}
	}
}

// recordRestart notes a successful recovery.
func (s *Supervisor) recordRestart() {
	s.mu.Lock()
	s.restarts++
	restarts := s.restarts
	pid := 0
	if s.cmd != nil && s.cmd.Process != nil {
		pid = s.cmd.Process.Pid
	}
	s.mu.Unlock()
	s.logger.Info("mihomo recovered", "pid", pid, "restarts", restarts)
}

// controllerHealthy probes the API the gateway itself uses, so a hung process
// (alive but not serving) is treated like a dead one.
func (s *Supervisor) controllerHealthy(ctx context.Context) bool {
	controller := s.opts.Controller
	if !hasScheme(controller) {
		controller = "http://" + controller
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(probeCtx, http.MethodGet, controller+"/version", nil)
	if err != nil {
		return false
	}
	if s.opts.Secret != "" {
		request.Header.Set("Authorization", "Bearer "+s.opts.Secret)
	}
	resp, err := s.http.Do(request)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// hasScheme reports whether addr already carries http:// or https://.
func hasScheme(addr string) bool {
	return len(addr) > 7 && (addr[:7] == "http://" || (len(addr) > 8 && addr[:8] == "https://"))
}

// setConfigError records a rejected render; the tunnels keep running on the
// config they already loaded.
func (s *Supervisor) setConfigError(err error) {
	s.mu.Lock()
	s.configOK = false
	if err != nil {
		s.lastError = err.Error()
	}
	s.mu.Unlock()
}

// setConfigOK clears the rejection state after a render mihomo accepted.
func (s *Supervisor) setConfigOK() {
	s.mu.Lock()
	s.configOK = true
	s.lastError = ""
	s.mu.Unlock()
}

// setDegraded records that mihomo is running the DIRECT fallback.
func (s *Supervisor) setDegraded(degraded bool) {
	s.mu.Lock()
	changed := s.degraded != degraded
	s.degraded = degraded
	s.mu.Unlock()
	if changed && degraded {
		s.logger.Warn("mihomo degraded: listeners fall back to DIRECT")
	}
}

// recordError keeps the last startup failure visible in the UI.
func (s *Supervisor) recordError(err error) {
	if err == nil {
		return
	}
	s.mu.Lock()
	s.lastError = err.Error()
	s.mu.Unlock()
	s.logger.Error("mihomo runtime error", "error", err)
}

// sleepCtx waits for d or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
