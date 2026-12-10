//go:build linux

package capacity

import "os"

// The files, next to the memory ones in mem_linux.go. v2 first, as
// there: it is what current Docker and systemd use.
const (
	cgroup2Events     = "/sys/fs/cgroup/memory.events"
	cgroup1OOMControl = "/sys/fs/cgroup/memory/memory.oom_control"
)

// OOMKills is how many processes in this agent's cgroup the kernel has
// killed for memory, ever. ok is false when neither file is readable or
// has the counter: a host with no cgroup memory controller, or a v1
// kernel too old to count -- "could not tell", which a caller must not
// read as zero.
func OOMKills() (n uint64, ok bool) {
	for _, p := range []string{cgroup2Events, cgroup1OOMControl} {
		if n, ok := readOOMKill(p); ok {
			return n, true
		}
	}
	return 0, false
}

func readOOMKill(path string) (uint64, bool) {
	// #nosec G304 -- the two paths above, as constants; a parameter only
	// so the test can point it at a temp file.
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	return parseOOMKill(b)
}

// ContainerMemoryLimitMB is the cgroup's hard memory limit in MB: what
// the kernel will hold every task of this agent to, together. 0 for no
// limit or could not read. The same files, and the same "max" / near
// 2^63 handling, as the headroom figure in mem_linux.go.
func ContainerMemoryLimitMB() int {
	for _, p := range []string{cgroup2Max, cgroup1Limit} {
		if lim, ok := readCgroupBytes(p); ok {
			return headroomMB(lim, 0)
		}
	}
	return 0
}
