package tasks

import (
	"sort"
	"testing"
)

// Kinds is what the server dispatches on. A kind missing from it is
// never offered to this agent, and one in it that has no runner is
// failed "no runner" -- so it must be exactly the map, init-added
// runners included.
func TestKindsMatchesRunners(t *testing.T) {
	got := Kinds()
	if !sort.StringsAreSorted(got) {
		t.Fatalf("Kinds not sorted: %v", got)
	}
	if len(got) != len(Runners) {
		t.Fatalf("Kinds has %d entries, Runners %d", len(got), len(Runners))
	}
	for _, k := range got {
		if _, ok := Runners[k]; !ok {
			t.Errorf("Kinds lists %q with no runner", k)
		}
	}
	// Added by an init function, not the literal: the reason Kinds is
	// computed at call time.
	for _, want := range []string{"poc", "nuclei_dast", "testssl"} {
		i := sort.SearchStrings(got, want)
		if i >= len(got) || got[i] != want {
			t.Errorf("Kinds is missing %q", want)
		}
	}
}
