package capacity

import (
	"fmt"
	"math"
	"os"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
)

// The Go runtime's soft memory limit (GOMEMLIMIT), set at startup.
//
// # Why
//
// Since httpx and katana were linked in as libraries, a crawl's memory
// is the AGENT's memory. With no limit the Go collector runs on GOGC
// alone -- it lets the heap double between cycles -- so a crawl that
// holds 250 MB live lets the process reach 500 MB before anything is
// collected. On 3.8 GB hosts shared by four ghost containers that is
// what the kernel saw: the ghost process OOM-killed at 470-660 MB RSS
// every couple of minutes, and every task in flight with it.
//
// A memory limit makes the collector work harder as the process nears
// it instead of letting the heap balloon. It is SOFT: it never refuses
// an allocation, and the runtime caps the extra GC at about half the
// CPU, so the worst case of a limit set too low is a slower agent,
// never a crash. That asymmetry is why the figures below err low.
//
// It does not stop live data growing. What stops the agent TAKING more
// in-process work while its own heap grows is `AgentPressure` and the
// in-process budget in afford.go, which read the same limit.
//
// # The figures
//
//	GOMEMLIMIT set      the operator's, untouched -- the runtime has
//	                    already applied it.
//	cgroup limit        70% of it. The cgroup also holds every scanner
//	                    the agent starts (nmap, nuclei, chromium), so
//	                    the Go heap cannot have all of it; 70% leaves
//	                    the rest for them before the kernel has to
//	                    choose a victim.
//	no cgroup limit     70% of MemTotal divided by GHOST_MEM_SHARE,
//	                    default 4. The machine is shared with the
//	                    agent's own child scanners and, in the fleet
//	                    this was written for, three other ghost
//	                    containers with no limits of their own. Four
//	                    is the layout that was being OOM-killed; a
//	                    host that runs one ghost sets GHOST_MEM_SHARE=1.
//	                    A 3.8 GB t3.medium gets ~660 MB, the size at
//	                    which those agents were dying, so the collector
//	                    is already working hard before the kernel acts.
//
// Never below memLimitFloorMB: below that a ghost's idle heap is a
// large share of the limit and the collector would run constantly to
// no benefit. Unknown memory (not Linux, or nothing readable) sets
// nothing: the runtime default is better than an invented figure.
const (
	memLimitFraction  = 0.70
	defaultHostShare  = 4
	memLimitFloorMB   = 128
	memLimitEnv       = "GOMEMLIMIT"
	memShareEnv       = "GHOST_MEM_SHARE"
	bytesPerMB        = 1 << 20
	noMemoryLimitSent = math.MaxInt64
)

// DeriveMemoryLimit is the decision, from figures passed in so it can
// be tested on a machine that is not the one the case describes.
// `cgroupLimit` and `hostTotal` are bytes, 0 for "no limit" / "could
// not read". `share` below 1 means the default. Returns 0 when there
// is nothing to base a limit on.
func DeriveMemoryLimit(cgroupLimit, hostTotal uint64, share int) (int64, string) {
	if share < 1 {
		share = defaultHostShare
	}
	var lim float64
	var why string
	switch {
	case cgroupLimit > 0:
		lim = float64(cgroupLimit) * memLimitFraction
		why = fmt.Sprintf("%.0f%% of the %d MB cgroup limit",
			memLimitFraction*100, cgroupLimit/bytesPerMB)
	case hostTotal > 0:
		lim = float64(hostTotal) * memLimitFraction / float64(share)
		why = fmt.Sprintf("%.0f%% of the host's %d MB, shared %d ways "+
			"(%s)", memLimitFraction*100, hostTotal/bytesPerMB, share,
			memShareEnv)
	default:
		return 0, "memory size unknown; runtime default kept"
	}
	if floor := float64(memLimitFloorMB * bytesPerMB); lim < floor {
		lim = floor
		why += fmt.Sprintf(", raised to the %d MB floor", memLimitFloorMB)
	}
	return int64(lim), why
}

// ApplyMemoryLimit sets the runtime's soft memory limit from this host,
// unless GOMEMLIMIT is already set. Returns the limit in force (0 for
// none) and a line for the log.
func ApplyMemoryLimit() (int64, string) {
	if v := strings.TrimSpace(os.Getenv(memLimitEnv)); v != "" {
		return currentMemoryLimit(), "GOMEMLIMIT=" + v + " (from the environment)"
	}
	share := 0
	if v := strings.TrimSpace(os.Getenv(memShareEnv)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			share = n
		}
	}
	lim, why := DeriveMemoryLimit(cgroupLimitBytes(), hostTotalBytes(), share)
	if lim <= 0 {
		return 0, why
	}
	debug.SetMemoryLimit(lim)
	return lim, why
}

// currentMemoryLimit reads the limit without changing it; 0 for none.
func currentMemoryLimit() int64 {
	l := debug.SetMemoryLimit(-1)
	if l <= 0 || l == noMemoryLimitSent {
		return 0
	}
	return l
}

// AgentMemoryMB is this process's own Go memory and its limit, in MB.
//
// "Own memory" is what GOMEMLIMIT itself counts: every byte the runtime
// has mapped less what it has handed back to the kernel. That is the
// figure that tracks RSS for a Go program -- the in-process crawls
// live here -- and the one the limit is compared against, so the two
// numbers are in the same units. Limit 0 is "none set".
func AgentMemoryMB() (usedMB, limitMB int) {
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
	if total > released {
		usedMB = int((total - released) / bytesPerMB)
	}
	return usedMB, int(currentMemoryLimit() / bytesPerMB)
}

// The agent's own memory against its limit. Separate thresholds for
// the same reason resumeFraction exists: one line means a ghost near
// it flips between taking work and refusing it on every beat.
const (
	agentMemBlockFraction  = 0.85
	agentMemResumeFraction = 0.75
)

// AgentPressure is the veto on the agent's own memory: when the
// process is near its soft limit it must not take more work, because
// the next in-process crawl lands in this same heap, and an OOM kill
// of the agent takes every task it holds -- not just the heavy one.
//
// Like `assess`, unknown never blocks: no limit set means nothing to
// measure against.
func AgentPressure(usedMB, limitMB int, blocked bool) (bool, string) {
	if limitMB <= 0 || usedMB <= 0 {
		return false, ""
	}
	line := agentMemBlockFraction
	if blocked {
		line = agentMemResumeFraction
	}
	f := float64(usedMB) / float64(limitMB)
	if f < line {
		return false, ""
	}
	return true, fmt.Sprintf("holding off: the agent itself holds %d MB, "+
		"%s of its %d MB memory limit (in-process crawls live in this "+
		"heap)", usedMB, pct(f), limitMB)
}
