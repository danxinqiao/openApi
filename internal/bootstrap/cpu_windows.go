//go:build windows

package bootstrap

import (
	"sync"
	"syscall"
)

// pfAVX2InstructionsAvailable is the PF_AVX2_INSTRUCTIONS_AVAILABLE bit in the
// Windows processor-feature table.
const pfAVX2InstructionsAvailable = 40

var (
	avx2Once sync.Once
	avx2Seen bool
)

// supportsAVX2 asks the kernel whether this CPU implements AVX2. mihomo builds
// its plain amd64 release for GOAMD64 v3, so a host without AVX2 kills the
// process before it prints a single byte; that silence used to be mistaken for
// a rejected configuration. Answering "no" costs a little throughput and always
// runs.
func supportsAVX2() bool {
	avx2Once.Do(func() {
		proc := syscall.NewLazyDLL("kernel32.dll").NewProc("IsProcessorFeaturePresent")
		if err := proc.Find(); err != nil {
			return
		}
		available, _, _ := proc.Call(uintptr(pfAVX2InstructionsAvailable))
		avx2Seen = available != 0
	})
	return avx2Seen
}
