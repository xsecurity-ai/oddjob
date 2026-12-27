package capacity

import (
	"runtime/metrics"
	"sort"
	"sync"
)

// The container's memory limit as a budget for the heavy CHILD
// processes -- nuclei and its variants, chromium, semgrep.
//
// Why the existing check was not enough: `Unaffordable` compares a
// kind's cost with what is available NOW. A nuclei -dast run starts
// small and grows to 120-600 MB over twenty minutes, so four of them
// claimed together on a ghost with a 1200 MB `--memory` cap all looked
// affordable when claimed, and the kernel killed them one by one as
// they grew into each other. Charging what the running ones are going
// to cost against the cgroup's LIMIT is what sees that coming.
//
// Only a container limit is a budget here. Without one the host's own
// available memory is still checked by `Unaffordable`, and inventing a
// share of a host this agent does not own would be the guess this
// package avoids.

// childKinds are the kinds that run as a separate process and have a
// figure in kindMemMB. Their memory is not the agent's heap, but it is
// in the agent's cgroup and counts against the same limit.
var childKinds = map[string]bool{
	"nuclei": true, "nuclei_tech": true, "nuclei_confirm": true,
	"nuclei_dast": true, "screenshot": true, "xss": true, "browse": true, "semgrep": true,
	"trufflehog": true, "osv": true,
}

var inflight = struct {
	sync.Mutex
	n map[string]int
}{n: map[string]int{}}

// Track records one task of `kind` starting; call the result when it
// ends. Kept here rather than read from the agent so the budget below
// needs nothing passed to it.
func Track(kind string) func() {
	inflight.Lock()
	inflight.n[kind]++
	inflight.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			inflight.Lock()
			if inflight.n[kind]--; inflight.n[kind] <= 0 {
				delete(inflight.n, kind)
			}
			inflight.Unlock()
		})
	}
}

func inflightSnapshot() map[string]int {
	inflight.Lock()
	defer inflight.Unlock()
	out := make(map[string]int, len(inflight.n))
	for k, v := range inflight.n {
		out[k] = v
	}
	return out
}

// ChildOverBudget lists the heavy child kinds this agent should not be
// offered right now, because what is already running plus one more
// would not fit under the container's memory limit.
func ChildOverBudget() []string {
	return childOverBudget(ContainerMemoryLimitMB(), selfGoMB(), inflightSnapshot())
}

// childOverBudget is the decision, from figures passed in so it can be
// tested on a machine with no cgroup.
//
// Committed is the agent's own memory, the reserve, and the full cost
// of every heavy child in flight -- full, not what it holds now, which
// is the whole point. With no heavy child running it refuses nothing:
// a kind that cannot fit on its own is already refused by Unaffordable
// on the host figures, and refusing one into an idle ghost here would
// mean never running it at all where one at a time is right.
func childOverBudget(limitMB, agentMB int, running map[string]int) []string {
	if limitMB <= 0 {
		return nil
	}
	committed, busy := agentMB+reserveMemMB, false
	for k, n := range running {
		if childKinds[k] && n > 0 {
			committed += n * kindMemMB[k]
			busy = true
		}
	}
	if !busy {
		return nil
	}
	var out []string
	for kind := range childKinds {
		if need, ok := kindMemMB[kind]; ok && committed+need > limitMB {
			out = append(out, kind)
		}
	}
	sort.Strings(out)
	return out
}

// selfGoMB is this process's own Go memory in MB: what the runtime has
// mapped less what it has returned to the kernel, which is what tracks
// RSS for a Go program. It is in the same cgroup as the children.
func selfGoMB() int {
	s := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(s)
	var total, released uint64
	if s[0].Value.Kind() == metrics.KindUint64 {
		total = s[0].Value.Uint64()
	}
	if s[1].Value.Kind() == metrics.KindUint64 {
		released = s[1].Value.Uint64()
	}
	if total <= released {
		return 0
	}
	return int((total - released) >> 20) // #nosec G115 -- MB of one process
}
