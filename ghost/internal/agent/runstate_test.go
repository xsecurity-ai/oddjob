package agent

import (
	"strings"
	"testing"
	"time"
)

// A clean stop leaves nothing; a kill leaves the last snapshot, and
// the next start says what it shows.
func TestRunStateSurvivesOnlyAnUncleanStop(t *testing.T) {
	dir := t.TempDir()
	writeRunState(dir, runState{BootID: "b1", At: time.Now(),
		AgentMB: 640, LimitMB: 680, MemFree: 0.04,
		Running: []string{"katana", "katana", "httpx"}})
	prev, ok := readRunState(dir)
	if !ok || prev.BootID != "b1" {
		t.Fatalf("snapshot not read back: %+v %v", prev, ok)
	}
	note := lastExitNote(prev, ok, []string{"katana", "katana", "httpx"})
	for _, want := range []string{"did not shut down cleanly", "640 MB",
		"680 MB limit", "katana x2", "httpx", "OOM"} {
		if !strings.Contains(note, want) {
			t.Errorf("note %q does not say %q", note, want)
		}
	}

	clearRunState(dir)
	if _, ok := readRunState(dir); ok {
		t.Error("a clean exit left a snapshot behind")
	}
	if n := lastExitNote(runState{}, false, nil); n != "" {
		t.Errorf("a clean previous run produced a note: %q", n)
	}
}

// From a build that wrote no snapshot, the spool's open tasks are the
// only evidence -- and a requested stop with work in flight looks the
// same, so no cause is claimed.
func TestLastExitFromOrphansAloneClaimsNoCause(t *testing.T) {
	n := lastExitNote(runState{}, false, []string{"nmap"})
	if !strings.Contains(n, "1 task(s) in flight: nmap") {
		t.Errorf("orphan note: %q", n)
	}
	if strings.Contains(n, "OOM") {
		t.Errorf("claimed a cause without evidence: %q", n)
	}
}

// The server keys on these words to requeue without spending an
// attempt; builds already in the field send exactly this text.
func TestInterruptedMarkIsWhatTheFleetAlreadySends(t *testing.T) {
	if interruptedMark != "the agent stopped while this task was running" {
		t.Errorf("interruptedMark changed to %q; the server matches the old text",
			interruptedMark)
	}
}
