//go:build !linux

package capacity

// Not read off Linux. The agents that were OOM-killed are Linux
// containers; a macOS or Windows agent keeps the runtime's default
// rather than a limit derived from a guess. GOMEMLIMIT still works
// there -- the runtime reads it itself.
func cgroupLimitBytes() uint64 { return 0 }

func hostTotalBytes() uint64 { return 0 }
