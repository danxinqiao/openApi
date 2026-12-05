//go:build windows

// Package quietproc keeps child processes from opening a console window. The
// desktop build is linked with -H windowsgui, so every console child it starts
// (mihomo -v, mihomo -t, certutil during the CA repair) would otherwise flash a
// black cmd window over the console UI.
package quietproc

import "syscall"

// createNoWindow is CREATE_NO_WINDOW: the child runs without a console at all,
// which is what a GUI parent wants for its helpers.
const createNoWindow = 0x08000000

// Attr returns the creation flags for a silent child process.
func Attr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}
