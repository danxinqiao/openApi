//go:build windows

package mihomo

import (
	"log/slog"
	"os/exec"
	"syscall"

	"opencode2api/internal/quietproc"
)

// processAttr runs mihomo without a console window. The desktop build is a GUI
// binary, so a plain child would pop a black cmd window on every (re)start.
func processAttr() *syscall.SysProcAttr { return quietproc.Attr() }

// attachChild ties the child to this process through a job object: Windows has no
// parent-death signal, so without this mihomo keeps running (and keeps holding
// the tunnel ports) after the desktop window closes.
func attachChild(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = quietproc.AttachToJob(cmd.Process.Pid)
}

// killProcessGroup kills the child process.
func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}

// reapOrphans is a no-op where /proc is unavailable.
func reapOrphans(dataDir string, logger *slog.Logger) int { return 0 }
