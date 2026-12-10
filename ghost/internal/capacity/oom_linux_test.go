//go:build linux

package capacity

import (
	"os"
	"path/filepath"
	"testing"
)

// The before/after comparison the task runner makes, against a fake
// memory.events: a rise is an OOM kill during the run, no rise is not.
func TestReadOOMKillDelta(t *testing.T) {
	p := filepath.Join(t.TempDir(), "memory.events")
	write := func(body string) {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("low 0\nhigh 0\nmax 0\noom 0\noom_kill 2\n")
	before, ok := readOOMKill(p)
	if !ok || before != 2 {
		t.Fatalf("before: got (%d, %v)", before, ok)
	}
	write("low 0\nhigh 0\nmax 40\noom 1\noom_kill 3\n")
	after, ok := readOOMKill(p)
	if !ok || after-before != 1 {
		t.Fatalf("after: got (%d, %v), want one more than %d", after, ok, before)
	}
	if _, ok := readOOMKill(filepath.Join(t.TempDir(), "absent")); ok {
		t.Error("a missing file read as a count")
	}
}
