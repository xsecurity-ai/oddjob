package tasks

import (
	"strings"
	"testing"
)

// nuclei_dast is nuclei with -dast. The flag must be present, and present
// exactly once even when the operator also wrote it.
func TestNucleiDASTAddsFlag(t *testing.T) {
	argv, _ := nucleiDASTArgv(t.Context(), []string{"https://a.acme.example/?id=1"},
		map[string]any{}, "/tmp/out.jsonl")
	if countArg(argv, "-dast") != 1 {
		t.Errorf("want exactly one -dast, argv = %v", argv)
	}
}

func TestNucleiDASTNoDoubleFlag(t *testing.T) {
	argv, _ := nucleiDASTArgv(t.Context(), []string{"https://a.acme.example/"},
		map[string]any{"extra": "-dast -fuzz-param-frequency 5"}, "/tmp/out.jsonl")
	if n := countArg(argv, "-dast"); n != 1 {
		t.Errorf("operator's -dast should not be duplicated, got %d: %v", n, argv)
	}
}

func TestNucleiDASTNeedsTargets(t *testing.T) {
	res := runNucleiDAST(t.Context(), map[string]any{}, t.TempDir())
	if res.Status != "failed" || !strings.Contains(res.Error, "targets") {
		t.Fatalf("want failure about targets, got %q / %q", res.Status, res.Error)
	}
}

func TestNucleiDASTRegistered(t *testing.T) {
	if _, ok := Runners["nuclei_dast"]; !ok {
		t.Fatal("nuclei_dast is not in Runners")
	}
}

func countArg(argv []string, want string) int {
	n := 0
	for _, a := range argv {
		if a == want {
			n++
		}
	}
	return n
}
