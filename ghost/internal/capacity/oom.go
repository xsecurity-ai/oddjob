package capacity

import (
	"strconv"
	"strings"
)

// The container's own account of OOM kills, for telling a scanner that
// was killed for memory apart from one that was killed for any other
// reason.
//
// Why it is needed: a child killed by the kernel comes back to Go as
// exit code -1 with nothing on stderr -- the process never got to say
// anything. That was reported as "nuclei_dast did not run (exit -1)"
// followed by a templates diagnosis, which sent an operator looking at
// the template corpus while dmesg on the host said "Memory cgroup out of
// memory: Killed process (nuclei)". The cgroup counts those kills, so
// the agent can say which it was without anyone reading dmesg.
//
// The counter is cumulative for the cgroup's lifetime. What matters is
// whether it MOVED while one child ran, so callers read it before and
// after and compare -- see OOMKills.

// parseOOMKill finds the `oom_kill N` line in a cgroup v2 memory.events
// or a cgroup v1 memory.oom_control. Both files are "key value" lines
// and both name the counter the same way, which is why one parser
// serves the two. False when the line is absent -- v1 kernels before
// 4.13 do not have it -- or does not parse, which is "could not tell",
// not zero.
func parseOOMKill(b []byte) (uint64, bool) {
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || f[0] != "oom_kill" {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			return 0, false
		}
		return n, true
	}
	return 0, false
}
