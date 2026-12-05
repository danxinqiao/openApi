//go:build !windows

// Package quietproc keeps child processes from opening a console window. Only
// Windows needs the extra creation flags; on other platforms Attr is nil and the
// field keeps its default meaning.
package quietproc

import "syscall"

// Attr returns nil outside Windows: no platform there opens a console window for
// a child process, and treating the unix field as a Windows one would change
// session and signal semantics.
func Attr() *syscall.SysProcAttr { return nil }
