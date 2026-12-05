package mihomo

import (
	"sync"
	"time"
)

// Weak NAS CPUs answer probes several times slower than the desktop core the
// deadlines were tuned on. A Celeron J1900 that takes three seconds to complete
// a MASQUE handshake looks dead against a two-second budget, and the pool used
// to tear those tunnels down as if the device had died. Every probe deadline is
// therefore scaled by how slow this host measures, and a slow host needs more
// consecutive misses before anything is rebuilt.
const (
	// hostScaleReference is how long the calibration workload takes on a
	// current x86 core. Nothing depends on it being exact: it only sets the
	// neutral point of the multiplier.
	hostScaleReference = 8 * time.Millisecond
	// hostScaleMax bounds the multiplier. Beyond four times the reference the
	// host cannot serve tunnels at all, so a larger factor would only hide a
	// real failure.
	hostScaleMax = 4.0
	// hostScaleWorkload is sized so the reference run takes a few
	// milliseconds: long enough to measure, short enough to stay invisible.
	hostScaleWorkload = 4_000_000
)

var (
	hostScaleOnce  sync.Once
	hostScaleValue = 1.0
)

// hostSpeedFactor is how much slower this machine is than the reference core,
// clamped to [1, hostScaleMax]. It is measured once per process.
func hostSpeedFactor() float64 {
	hostScaleOnce.Do(func() { hostScaleValue = calibrateHostSpeed() })
	return hostScaleValue
}

// calibrateHostSpeed times a fixed arithmetic workload. The result is pure CPU
// time, so a slow network cannot masquerade as a slow host.
func calibrateHostSpeed() float64 {
	started := time.Now()
	x := uint32(0x811c9dc5)
	for i := 0; i < hostScaleWorkload; i++ {
		x = (x ^ uint32(i)) * 16777619
	}
	elapsed := time.Since(started)
	if x == 0 {
		// Keep the compiler from folding the loop away.
		return hostScaleMax
	}
	scale := float64(elapsed) / float64(hostScaleReference)
	if scale < 1 {
		return 1
	}
	if scale > hostScaleMax {
		return hostScaleMax
	}
	return scale
}

// scaleDuration grows a deadline with the host's slowness.
func scaleDuration(base time.Duration, scale float64) time.Duration {
	if scale <= 1 {
		return base
	}
	return time.Duration(float64(base) * scale)
}
