package mihomo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The generated configuration is treated like a deployment artifact: a new
// revision is written aside, loaded by mihomo itself as a test, and only then
// promoted over the live file. The previous revision is kept so a rejected or
// crashing config can be rolled back without registering anything again.
const (
	configFileName     = "config.yaml"
	pendingConfigName  = "config.yaml.next"
	previousConfigName = "config.yaml.good"
	// configTestTimeout bounds `mihomo -t`, which parses the config and every
	// file provider behind it.
	configTestTimeout = 30 * time.Second
)

// TestConfig runs `mihomo -t` against a candidate file. The binary is the only
// authority on what it accepts: hand-rolled validation cannot know whether a
// masque key parses, whether a provider path is inside the home directory, or
// whether a filter regex compiles.
func (s *Supervisor) TestConfig(ctx context.Context, path string) error {
	binary, err := s.binaryPath()
	if err != nil {
		return err
	}
	// `mihomo -t` parses every provider behind the config, and a slow host that
	// is already running a chained stack needs far longer than the reference
	// budget: a timeout there made the whole runtime look unstartable. Measure
	// the host and give a timed-out test one more, longer try before blaming
	// the file.
	budget := scaleDuration(configTestTimeout, s.hostSpeed())
	var output []byte
	for attempt := 0; attempt < 2; attempt++ {
		testCtx, cancel := context.WithTimeout(ctx, budget)
		args := []string{"-t", "-d", s.opts.DataDir, "-f", path}
		cmd := exec.CommandContext(testCtx, binary, args...)
		// The config test runs on every render; on Windows a visible child
		// window would flash over the console once per revision.
		cmd.SysProcAttr = processAttr()
		output, err = cmd.CombinedOutput()
		timedOut := testCtx.Err() != nil
		cancel()
		if err == nil {
			return nil
		}
		if !timedOut || ctx.Err() != nil {
			break
		}
		budget *= 2
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "signal: killed") {
		return fmt.Errorf("mihomo config test timed out for %s", filepath.Base(path))
	}
	if len(bytes.TrimSpace(output)) == 0 {
		// The binary died without saying a word, which is what an unsupported
		// instruction set looks like on Windows: an illegal instruction kills
		// the process before it can print anything. Saying so is the whole
		// point, because "rejected config: no output" sent operators chasing
		// a config that was never the problem.
		code := 0
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		}
		return fmt.Errorf("mihomo %s exited with code %d and no output: the binary cannot run on this CPU, install the -compatible release",
			filepath.Base(binary), code)
	}
	return fmt.Errorf("mihomo rejected %s: %s", filepath.Base(path), summarizeOutput(output))
}

// applyConfig promotes a rendered config to the live path, but only after
// mihomo agrees it loads. A rejected candidate never touches the file the
// running process reads, so a bad render cannot take the tunnels down and a
// later restart still finds the last config that worked.
func (s *Supervisor) applyConfig(ctx context.Context, config []byte) error {
	live := filepath.Join(s.opts.DataDir, configFileName)
	pending := filepath.Join(s.opts.DataDir, pendingConfigName)
	if err := os.WriteFile(pending, config, 0o600); err != nil {
		return fmt.Errorf("write pending mihomo config: %w", err)
	}
	if err := s.TestConfig(ctx, pending); err != nil {
		_ = os.Remove(pending)
		s.setConfigError(err)
		return err
	}
	if err := copyFile(live, filepath.Join(s.opts.DataDir, previousConfigName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.logger.Warn("mihomo could not keep the previous config", "error", err)
	}
	if err := os.Rename(pending, live); err != nil {
		return fmt.Errorf("promote mihomo config: %w", err)
	}
	s.setConfigOK()
	return nil
}

// restorePreviousConfig rolls the live config back to the last revision that
// loaded, so a process that keeps dying can start on known-good input.
func (s *Supervisor) restorePreviousConfig(ctx context.Context) error {
	previous := filepath.Join(s.opts.DataDir, previousConfigName)
	if _, err := os.Stat(previous); err != nil {
		return fmt.Errorf("no previous mihomo config to restore: %w", err)
	}
	if err := s.TestConfig(ctx, previous); err != nil {
		return fmt.Errorf("previous mihomo config is unusable too: %w", err)
	}
	if err := copyFile(previous, filepath.Join(s.opts.DataDir, configFileName)); err != nil {
		return fmt.Errorf("restore mihomo config: %w", err)
	}
	return nil
}

// usableAccount reports whether a stored WARP device carries everything the
// masque outbound needs. A half-registered account used to be rendered into a
// provider file that mihomo then refused, which took down every other tunnel.
func usableAccount(account Account) bool {
	return strings.TrimSpace(account.PrivateKey) != "" &&
		strings.TrimSpace(account.EndpointPublicKey) != "" &&
		strings.TrimSpace(account.IPv6) != ""
}

// copyFile copies src to dst, reporting os.ErrNotExist when there is no source.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// summarizeOutput keeps the useful part of mihomo's rejection message: the first
// lines name the offending proxy or key, the remainder is usually the usage.
func summarizeOutput(output []byte) string {
	text := strings.TrimSpace(string(output))
	if text == "" {
		return "no output"
	}
	lines := strings.Split(text, "\n")
	if len(lines) > 4 {
		lines = lines[:4]
	}
	summary := strings.Join(lines, "; ")
	if len(summary) > 400 {
		summary = summary[:400] + "…"
	}
	return summary
}
