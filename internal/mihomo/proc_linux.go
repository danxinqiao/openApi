//go:build linux

package mihomo

import (
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// processAttr detaches mihomo into its own session and, more importantly, ties
// its life to the gateway with PR_SET_PDEATHSIG: if the gateway dies for any
// reason, including SIGKILL, the kernel takes the tunnel process down with it.
// Without this a crashed gateway leaves mihomo holding the listener ports and
// still tunnelling with a config nobody can roll back.
func processAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true, Pdeathsig: syscall.SIGKILL}
}

// attachChild is a no-op here: Pdeathsig in processAttr already ties the child
// to this process.
func attachChild(cmd *exec.Cmd) {}

// killProcessGroup kills the child together with anything it forked. The waiter
// goroutine still owns Wait, so no zombie is left for us to reap.
func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	// Setsid made the child a process group leader, so -pid covers its children.
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		_ = cmd.Process.Kill()
	}
}

// reapOrphans kills tunnel processes left behind by an earlier gateway that died
// without delivering the death signal (an older build, or a kill that raced the
// fork). A restart must not fight an orphan for the listener ports, and an orphan
// must not keep tunnelling behind the gateway's back.
func reapOrphans(dataDir string, logger *slog.Logger) int {
	dir := filepath.Clean(dataDir)
	config := filepath.Join(dir, configFileName)
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	self := os.Getpid()
	reaped := 0
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == self {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		if !hasArgPair(args, "-d", dir) || !hasArgPair(args, "-f", config) {
			continue
		}
		// Kill the whole group: mihomo was started in its own session, so this
		// also takes down anything it forked. A pid that is not a group leader
		// makes the negative call fail, and the plain kill still lands.
		if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil {
			if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
				continue
			}
		}
		reaped++
		if logger != nil {
			logger.Warn("killed leftover mihomo process", "pid", pid)
		}
	}
	return reaped
}

// hasArgPair reports whether args contains flag immediately followed by value.
func hasArgPair(args []string, flag, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}
