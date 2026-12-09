//go:build linux

package capacity

import (
	"os"
	"strconv"
	"strings"
)

// availableMemMB is what this process can actually allocate.
//
// Two sources, and the smaller wins, because either one alone is wrong
// in a way that matters here:
//
//	/proc/meminfo   MemAvailable, the kernel's own estimate of what can
//	                be allocated without swapping — not MemFree, which
//	                excludes reclaimable page cache and reads as almost
//	                nothing on any box up for a week.
//	cgroup          the container's own limit, when there is one.
//
// A Ghost in a container with `mem_limit: 512m` on a 64 GB host reads
// 60-odd GB from /proc/meminfo: that file is the HOST's, and the cgroup
// is the thing that will actually kill it. Sizing from the host figure
// there is not conservative-but-wrong, it is the direction that ends in
// the OOM killer taking the agent out mid-scan. Most of this fleet runs
// in Docker, so this is the common case rather than an exotic one.
//
// Returns 0 for "could not tell", which the caller treats as unknown
// rather than as none.
func availableMemMB() int {
	n := procMemAvailableMB()
	if c := cgroupAvailableMB(); c > 0 && (n == 0 || c < n) {
		n = c
	}
	return n
}

func procMemAvailableMB() int {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "MemAvailable:") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			return 0
		}
		kb, err := strconv.Atoi(f[1])
		if err != nil {
			return 0
		}
		return kb / 1024
	}
	return 0
}

// cgroupAvailableMB is the container's limit less what it is already
// using, or 0 when there is no limit to speak of.
//
// Both cgroup versions, v2 first because that is what current Docker
// and systemd use. An unlimited cgroup says "max" on v2 and a number
// near 2^63 on v1; neither is a limit, and treating either as one would
// have every unconstrained host report an absurd amount of headroom
// and then be ignored anyway for being larger than MemAvailable.
func cgroupAvailableMB() int {
	if lim, used, ok := cgroupMem(); ok {
		return headroomMB(lim, used)
	}
	return 0
}

// cgroupMem is the container's memory limit and what it is using that
// cannot simply be reclaimed, v2 first. ok is false with no limit.
//
// NOT the raw `memory.current` / `memory.usage_in_bytes`. Those count
// the page cache the cgroup has touched -- every file this agent has
// read or written, every tool it installed, every template set it
// unpacked -- and the kernel does not give that back until something
// needs the memory. On a container with a limit, the raw figure
// therefore climbs towards the limit and stays there on a box doing
// nothing. Read as "used", it made a freshly-enrolled ghost report
// under 20% free after installing its tools and veto all work with
// `ready: false`; it needs 25% to resume, and an idle agent creates
// no pressure that would make the kernel reclaim the cache, so it
// never did. Its siblings sat either side of the line and took a few
// tasks between vetoes.
//
// So `inactive_file` is taken off, which is the reclaimable cache and
// the same subtraction `docker stats` and the kubelet's working set
// make. It is the cgroup equivalent of reading MemAvailable rather
// than MemFree from /proc/meminfo, which `availableMemMB` already does
// for exactly this reason. Active file pages stay counted: they can be
// reclaimed too, but not cheaply, and erring towards "used" is the
// direction that keeps the OOM killer away.
func cgroupMem() (limit, used uint64, ok bool) {
	if lim, used, ok := cgroupMemAt(cgroup2Max, cgroup2Current,
		cgroup2Stat, "inactive_file"); ok {
		return lim, used, true
	}
	// v1 names the hierarchical figure `total_inactive_file`; the bare
	// `inactive_file` there excludes child cgroups.
	return cgroupMemAt(cgroup1Limit, cgroup1Usage, cgroup1Stat,
		"total_inactive_file")
}

// cgroupMemAt is cgroupMem against named files, so the test can point
// it at a temp directory.
func cgroupMemAt(maxPath, usagePath, statPath, key string) (limit, used uint64, ok bool) {
	lim, ok := readCgroupBytes(maxPath)
	if !ok {
		return 0, 0, false
	}
	used, _ = readCgroupBytes(usagePath)
	// An unreadable stat file subtracts nothing: the old, pessimistic
	// reading, which is the safe side to be wrong on.
	if cache, ok := readStatKey(statPath, key); ok {
		used = freeBytes(used, cache)
	}
	return lim, used, true
}

// readStatKey reads one "name value" line out of a cgroup memory.stat.
func readStatKey(path, key string) (uint64, bool) {
	// #nosec G304 -- one of the stat paths named below, or a test's
	// temp file; nothing reaches it from a request.
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	return parseStatKey(string(b), key)
}

func parseStatKey(body, key string) (uint64, bool) {
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || f[0] != key {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	return 0, false
}

// The files, named once. Passing them as arguments is what lets the
// test drive `readCgroupBytes` against a temp directory.
const (
	cgroup2Max     = "/sys/fs/cgroup/memory.max"
	cgroup2Current = "/sys/fs/cgroup/memory.current"
	cgroup1Limit   = "/sys/fs/cgroup/memory/memory.limit_in_bytes"
	cgroup1Usage   = "/sys/fs/cgroup/memory/memory.usage_in_bytes"
	cgroup2Stat    = "/sys/fs/cgroup/memory.stat"
	cgroup1Stat    = "/sys/fs/cgroup/memory/memory.stat"
)

// headroomMB is limit-minus-used in megabytes, clamped into an int.
//
// The clamp is not decoration. `int` is 32 bits on the 32-bit targets
// this cross-compiles for, and an unchecked uint64 conversion there
// wraps — a wrap to a negative or enormous figure would size the whole
// fleet off one unusual cgroup value. `readCgroupBytes` already refuses
// anything past a petabyte, so this cannot trigger in practice; it is
// here so that it cannot trigger in theory either.
func headroomMB(limit, used uint64) int {
	if limit <= used {
		return 0
	}
	mb := (limit - used) / (1 << 20)
	const maxMB = 1 << 30 // an exabyte; far past any real machine
	if mb > maxMB {
		mb = maxMB
	}
	return int(mb)
}

// readCgroupBytes reads one cgroup number. The bool is false for an
// absent file, an unparseable one, or a value that means "no limit" —
// all three of which have to be distinguishable from a real limit of
// zero, which is why this does not just return an int.
func readCgroupBytes(path string) (uint64, bool) {
	// #nosec G304 -- the callers pass the four cgroup paths named
	// above as constants. It takes a parameter so the test can point
	// it at a temp directory; nothing reaches it from a request.
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	s := strings.TrimSpace(string(b))
	if s == "" || s == "max" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	// v1 spells "unlimited" as a huge number rather than a word. The
	// exact value varies with page size, so this tests the shape:
	// anything past a petabyte is not a memory limit somebody set.
	if v >= 1<<50 {
		return 0, false
	}
	return v, true
}
