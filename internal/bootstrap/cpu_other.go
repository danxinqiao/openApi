//go:build !linux && !windows

package bootstrap

// supportsAVX2 has no portable source on this platform, so the plain build is
// tried first; bootstrap still probes the installed binary by running it and
// retries with the -compatible release when it will not execute.
func supportsAVX2() bool { return true }
