//go:build linux

package capacity

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadCgroupBytes(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	cases := []struct {
		name, body string
		want       uint64
		ok         bool
	}{
		{"a real limit", "536870912\n", 536870912, true},
		{"no trailing newline", "1048576", 1048576, true},
		// Three different ways of saying "no limit", all of which must
		// be distinguishable from a limit of zero -- which is why this
		// returns a bool rather than just a number.
		{"v2 unlimited", "max\n", 0, false},
		{"v1 unlimited", "9223372036854771712\n", 0, false},
		{"empty", "", 0, false},
		{"not a number", "lots\n", 0, false},
		// A petabyte is not something an operator typed.
		{"absurd is not a limit", "1125899906842624", 0, false},
		// Zero IS a readable value, even if a useless one; it must not
		// be confused with "no file".
		{"zero is a value", "0\n", 0, true},
	}
	for _, c := range cases {
		got, ok := readCgroupBytes(write(c.name, c.body))
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got (%d, %v) want (%d, %v)", c.name, got, ok, c.want, c.ok)
		}
	}

	if _, ok := readCgroupBytes(filepath.Join(dir, "does-not-exist")); ok {
		t.Error("an absent file reported a limit")
	}
}

func TestHeadroomMB(t *testing.T) {
	cases := []struct {
		name        string
		limit, used uint64
		want        int
	}{
		{"half of 512 MB used", 512 << 20, 256 << 20, 256},
		{"nothing used", 1 << 30, 0, 1024},
		// Over its limit is not negative headroom, it is none. On a
		// 32-bit target the unchecked subtraction would wrap to an
		// enormous positive figure and size the fleet off it.
		{"over the limit", 256 << 20, 300 << 20, 0},
		{"exactly at the limit", 256 << 20, 256 << 20, 0},
		{"a limit of zero", 0, 0, 0},
		// Past anything real, clamped rather than converted.
		{"absurd is clamped", 1 << 62, 0, 1 << 30},
	}
	for _, c := range cases {
		if got := headroomMB(c.limit, c.used); got != c.want {
			t.Errorf("%s: headroomMB(%d, %d) = %d want %d",
				c.name, c.limit, c.used, got, c.want)
		}
	}
}

func TestAvailableMemIsSane(t *testing.T) {
	// Whatever this machine is, the answer has to be usable: a
	// negative or absurd figure would size the whole fleet wrongly,
	// and 0 is allowed only as "could not tell".
	got := availableMemMB()
	if got < 0 {
		t.Fatalf("negative memory: %d", got)
	}
	if got > 1<<24 { // 16 TB
		t.Fatalf("implausible memory: %d MB", got)
	}
	// /proc/meminfo exists on any Linux running these tests, so the
	// host figure at least should be readable. If this ever fails on a
	// stripped container, the fallback is already "unknown" and
	// `size()` handles it — but it is worth knowing.
	if procMemAvailableMB() == 0 {
		t.Log("MemAvailable unreadable here; sizing will fall back to cores")
	}
}

// A container whose limit is mostly page cache is not out of memory.
// The raw usage counters include every file the agent has read or
// written -- its installed tools, unpacked templates, scan output --
// and on an idle box nothing makes the kernel give that back. Read as
// "used", it held a freshly-enrolled ghost under the 20% pressure line
// with a deep queue waiting, and it never came back.
func TestCgroupMemSubtractsReclaimableCache(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	maxP := write("memory.max", "1073741824\n")    // 1 GB
	curP := write("memory.current", "966367641\n") // ~90% of it
	// Trimmed from a real cgroup v2 memory.stat; 700 MB of it is
	// inactive file cache.
	statP := write("memory.stat", "anon 188743680\nfile 775946240\n"+
		"active_file 41943040\ninactive_file 734003200\n"+
		"inactive_anon 0\n")

	lim, used, ok := cgroupMemAt(maxP, curP, statP, "inactive_file")
	if !ok || lim != 1<<30 {
		t.Fatalf("limit: got (%d, %v)", lim, ok)
	}
	if want := uint64(966367641 - 734003200); used != want {
		t.Fatalf("used = %d, want %d (usage less inactive_file)", used, want)
	}
	free := fractionU(freeBytes(lim, used), lim)
	if free < resumeFraction {
		t.Fatalf("an idle container full of page cache reads %.2f free, "+
			"under the %.2f it needs to take work", free, resumeFraction)
	}
	if blocked, _, _ := assess(free, Unknown, true); blocked {
		t.Fatal("a ghost holding off would never resume on this reading")
	}
	// Same reading without the subtraction, which is what it used to
	// be: blocked, and stuck there.
	raw := fractionU(freeBytes(lim, 966367641), lim)
	if blocked, _, _ := assess(raw, Unknown, true); !blocked {
		t.Fatalf("fixture does not reproduce the bug: raw free %.2f", raw)
	}
	if got := headroomMB(lim, used); got < 700 {
		t.Fatalf("headroom %d MB; nuclei's 256 MB would be refused", got)
	}

	// No stat file: the old, pessimistic figure, not an error.
	_, used, ok = cgroupMemAt(maxP, curP, filepath.Join(dir, "absent"), "inactive_file")
	if !ok || used != 966367641 {
		t.Fatalf("without memory.stat: got (%d, %v)", used, ok)
	}
	// Cache larger than usage (counters read at different instants)
	// floors at zero rather than wrapping.
	big := write("big.stat", "inactive_file 2000000000\n")
	if _, used, _ = cgroupMemAt(maxP, curP, big, "inactive_file"); used != 0 {
		t.Fatalf("cache over usage: used = %d, want 0", used)
	}
	// No limit at all is still "no cgroup figure".
	unl := write("unlimited.max", "max\n")
	if _, _, ok = cgroupMemAt(unl, curP, statP, "inactive_file"); ok {
		t.Fatal("an unlimited cgroup reported a limit")
	}
}

func TestParseStatKey(t *testing.T) {
	body := "total_cache 10\ninactive_file 5\ntotal_inactive_file 7\nbad\n"
	if v, ok := parseStatKey(body, "inactive_file"); !ok || v != 5 {
		t.Errorf("inactive_file: (%d, %v)", v, ok)
	}
	// The v1 hierarchical key is a different line, not a prefix match.
	if v, ok := parseStatKey(body, "total_inactive_file"); !ok || v != 7 {
		t.Errorf("total_inactive_file: (%d, %v)", v, ok)
	}
	if _, ok := parseStatKey(body, "file"); ok {
		t.Error("a key that is not present was found")
	}
	if _, ok := parseStatKey("inactive_file lots\n", "inactive_file"); ok {
		t.Error("a non-number was read")
	}
}
