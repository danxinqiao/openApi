//go:build !linux

package mihomo

// cgroupMemory is a no-op off Linux: there is no cgroup to read, so bring-up
// runs unthrottled and the platform's own limits apply instead.
func cgroupMemory() (used, limit uint64, ok bool) {
	return 0, 0, false
}
