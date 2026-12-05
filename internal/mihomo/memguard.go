package mihomo

import (
	"context"
	"time"
)

const (
	// memorySoftRatio is the share of the cgroup memory limit the pool is
	// allowed to reach before bring-up pauses. Peak memory is driven by bursts
	// (device registration, mihomo reloads, front health checks), and a burst
	// that crosses the hard limit gets the whole gateway killed. Pausing is
	// always cheaper than a restart, so the pool slows down instead.
	memorySoftRatio = 0.7
	// memoryPollInterval is how often a paused bring-up re-reads the cgroup.
	memoryPollInterval = 2 * time.Second
	// defaultBringUpInterval spaces out the memory-heaviest steps so devices
	// and mihomo reloads never pile up. Operators who want the pool up faster
	// can shrink it, at the cost of a higher peak.
	defaultBringUpInterval = 3 * time.Second
)

// memoryUsage reports the bytes charged to this process' cgroup and the limit
// the pool has to stay under: the lowest of memory.high and memory.max, since a
// unit that sets both throttles at the high mark first. ok is false when the
// host does not expose cgroup v2 accounting, in which case every runtime cost
// above stays unthrottled.
func memoryUsage() (used, limit uint64, ok bool) {
	return cgroupMemory()
}

// memoryPressure reports whether the cgroup is already close enough to its
// hard limit that another memory-heavy step could push it over.
func memoryPressure() bool {
	used, limit, ok := memoryUsage()
	if !ok || limit == 0 {
		return false
	}
	return float64(used) >= float64(limit)*memorySoftRatio
}

// bringUpInterval is the spacing between memory-heavy bring-up steps.
func (s *Supervisor) bringUpInterval() time.Duration {
	switch {
	case s.opts.BringUpInterval < 0:
		return 0
	case s.opts.BringUpInterval == 0:
		return defaultBringUpInterval
	default:
		return s.opts.BringUpInterval
	}
}

// pauseBringUp spaces memory-heavy steps apart and, when the cgroup is already
// near its limit, waits for the last burst to be collected. It never fails the
// caller on a deadline: the step is skipped only when the caller's context is
// done, and the caller's own error path handles that.
func (s *Supervisor) pauseBringUp(ctx context.Context) error {
	delay := s.bringUpInterval()
	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	throttled := false
	for memoryPressure() {
		if !throttled {
			throttled = true
			used, limit, _ := memoryUsage()
			s.logger.Warn("bring-up paused, memory is above the soft limit",
				"component", "mihomo", "event", "memory_backpressure",
				"used_mb", used/(1024*1024), "limit_mb", limit/(1024*1024),
				"soft_ratio", memorySoftRatio)
		}
		timer := time.NewTimer(memoryPollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}
