package bootstrap

import "log/slog"

// InstallBundled unpacks the mihomo copy that ships with the app, if any. It
// returns an error (never a panic) when the build carries no copy, so callers
// can treat it as one more install source.
func InstallBundled(dataDir string, logger *slog.Logger) (string, error) {
	return installBundled(dataDir, logger)
}
