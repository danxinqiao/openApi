package bootstrap

import (
	"os"
	"strings"
	"sync"
)

var (
	avx2Once sync.Once
	avx2Seen bool
)

// supportsAVX2 reports whether this CPU can run the plain amd64 release, which
// mihomo builds for GOAMD64 v3. /proc/cpuinfo is the cheapest reliable source;
// when it cannot be read the answer is "yes" only because the caller still
// verifies the binary by executing it and falls back to -compatible on failure.
func supportsAVX2() bool {
	avx2Once.Do(func() {
		raw, err := os.ReadFile("/proc/cpuinfo")
		if err != nil {
			avx2Seen = true
			return
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if !strings.HasPrefix(line, "flags") {
				continue
			}
			for _, flag := range strings.Fields(line) {
				if flag == "avx2" {
					avx2Seen = true
					return
				}
			}
			return
		}
		avx2Seen = true
	})
	return avx2Seen
}
