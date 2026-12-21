//go:build !linux

package capacity

// Not Linux: no cgroups, so nothing to count. Callers report a killed
// child by its signal alone and say nothing about memory.

// OOMKills reports "could not tell" off Linux.
func OOMKills() (uint64, bool) { return 0, false }

// ContainerMemoryLimitMB reports no limit off Linux.
func ContainerMemoryLimitMB() int { return 0 }
