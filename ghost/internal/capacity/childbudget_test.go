package capacity

import (
	"slices"
	"testing"
)

// The case that was OOM-killing tasks: --memory 1200m, nuclei_dast
// claimed while others were already running. Each one looked
// affordable against what was free when claimed; charged at full cost
// against the limit, the second is the last one that fits.
func TestChildOverBudgetChargesRunningAtFullCost(t *testing.T) {
	const limit, agent = 1200, 60
	// Nothing heavy running: never refused here, even on a limit too
	// small for one (Unaffordable on the host figure handles that).
	if got := childOverBudget(limit, agent, nil); got != nil {
		t.Errorf("idle ghost refused %v", got)
	}
	if got := childOverBudget(300, agent, map[string]int{"nmap": 3}); got != nil {
		t.Errorf("light work running refused %v", got)
	}
	// One DAST in flight: 60 + 64 + 512 = 636; a second is 1148 < 1200.
	one := childOverBudget(limit, agent, map[string]int{"nuclei_dast": 1})
	if slices.Contains(one, "nuclei_dast") {
		t.Errorf("a second nuclei_dast fits in %d MB, refused: %v", limit, one)
	}
	if len(one) != 0 {
		t.Errorf("636 MB committed of %d refused %v", limit, one)
	}
	// Two in flight: 1148 committed, nothing heavy fits.
	two := childOverBudget(limit, agent, map[string]int{"nuclei_dast": 2})
	for _, k := range []string{"nuclei_dast", "nuclei", "nuclei_tech", "nuclei_confirm"} {
		if !slices.Contains(two, k) {
			t.Errorf("%s offered with two nuclei_dast holding the limit: %v", k, two)
		}
	}
	// No container limit: not this check's business.
	if got := childOverBudget(0, agent, map[string]int{"nuclei_dast": 9}); got != nil {
		t.Errorf("no limit, refused %v", got)
	}
	// In-process kinds are not charged or refused here.
	if slices.Contains(two, "amass") {
		t.Errorf("amass is in-process, not a child: %v", two)
	}
}

func TestTrackCountsInFlight(t *testing.T) {
	done1 := Track("nuclei_dast")
	done2 := Track("nuclei_dast")
	if n := inflightSnapshot()["nuclei_dast"]; n != 2 {
		t.Fatalf("in flight %d, want 2", n)
	}
	done1()
	done1() // idempotent: a double call must not free a slot twice
	if n := inflightSnapshot()["nuclei_dast"]; n != 1 {
		t.Fatalf("in flight %d after one ended, want 1", n)
	}
	done2()
	if _, ok := inflightSnapshot()["nuclei_dast"]; ok {
		t.Fatal("kind still listed with nothing in flight")
	}
}

// The DAST figure is the measured top of its range, not nuclei's.
func TestNucleiDASTWeighsMoreThanNuclei(t *testing.T) {
	if kindMemMB["nuclei_dast"] < 512 || kindMemMB["nuclei_confirm"] == 0 {
		t.Errorf("nuclei_dast %d MB, nuclei_confirm %d MB",
			kindMemMB["nuclei_dast"], kindMemMB["nuclei_confirm"])
	}
}
