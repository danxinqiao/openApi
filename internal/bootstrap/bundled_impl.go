package bootstrap

import (
	"errors"
	"log/slog"
)

// installBundled is a no-op for this repository: the mihomo binary is installed
// by the container image or by the release download, so no copy is embedded in
// the gateway binary.
func installBundled(string, *slog.Logger) (string, error) {
	return "", errors.New("this build ships no mihomo")
}
