//go:build linux

package mihomo

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

var (
	cgroupOnce sync.Once
	cgroupDir  string
)

// cgroupMemory reports this process' cgroup v2 usage and hard limit. The
// gateway runs as a systemd unit on the hosts it targets, so the unit's
// MemoryHigh/MemoryMax are exactly the numbers worth staying below.
func cgroupMemory() (used, limit uint64, ok bool) {
	cgroupOnce.Do(func() { cgroupDir = findCgroupDir() })
	if cgroupDir == "" {
		return 0, 0, false
	}
	used, err := readCgroupUint(filepath.Join(cgroupDir, "memory.current"))
	if err != nil {
		return 0, 0, false
	}
	limit, err = readCgroupUint(filepath.Join(cgroupDir, "memory.max"))
	if err != nil || limit == 0 {
		// "max" means the cgroup has no hard limit: nothing to throttle against.
		return used, 0, false
	}
	// A unit that sets both MemoryHigh and MemoryMax throttles earlier: crossing
	// the high mark only slows the cgroup down, so staying under it is already
	// the cheaper target.
	if high, highErr := readCgroupUint(filepath.Join(cgroupDir, "memory.high")); highErr == nil && high > 0 && high < limit {
		limit = high
	}
	return used, limit, true
}

// findCgroupDir resolves this process' cgroup v2 directory from /proc/self/cgroup.
func findCgroupDir() string {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		// cgroup v2 has a single "0::<path>" entry.
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		rel := strings.TrimPrefix(line, "0::")
		if rel == "" || rel == "/" {
			rel = ""
		}
		return filepath.Join("/sys/fs/cgroup", rel)
	}
	return ""
}

// readCgroupUint reads one of the single-number cgroup interface files.
func readCgroupUint(path string) (uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}
