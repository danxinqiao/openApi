//go:build !linux && !windows

package mihomo

import (
	"log/slog"
	"os/exec"
	"syscall"
)

// processAttr is the portable fallback: no parent-death signal is available, so
// the gateway relies on killing the child itself during shutdown.
func processAttr() *syscall.SysProcAttr { return nil }

// attachChild is a no-op here: the child tie is handled by the platform
// spawn attributes (Linux Pdeathsig, Windows job object).
func attachChild(cmd *exec.Cmd) {}

// killProcessGroup kills the child process.
func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}

// reapOrphans is a no-op where /proc is unavailable.
func reapOrphans(dataDir string, logger *slog.Logger) int { return 0 }
