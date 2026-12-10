//go:build linux

package capacity

// cgroupLimitBytes is the container's memory limit, 0 for none. The
// same files, and the same "max" / near-2^63 handling, as the headroom
// figure in mem_linux.go.
func cgroupLimitBytes() uint64 {
	if lim, ok := readCgroupBytes(cgroup2Max); ok {
		return lim
	}
	if lim, ok := readCgroupBytes(cgroup1Limit); ok {
		return lim
	}
	return 0
}

// hostTotalBytes is MemTotal, 0 if unreadable.
func hostTotalBytes() uint64 {
	mb := procMemTotalMB()
	if mb <= 0 {
		return 0
	}
	return uint64(mb) * bytesPerMB
}
