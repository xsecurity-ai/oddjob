package capacity

import (
	"strings"
	"testing"
)

const mb = 1 << 20

func TestDeriveMemoryLimit(t *testing.T) {
	cases := []struct {
		name         string
		cgroup, host uint64
		share        int
		wantMB       int64
		wantWhy      string
	}{
		// A container limit wins: it is what the kernel enforces.
		{"cgroup", 1024 * mb, 64 * 1024 * mb, 0, 716, "cgroup"},
		// No limit: the host, shared four ways by default. A 3.8 GB
		// t3.medium -- the hosts that were OOM-killing -- lands near
		// the size the agents were dying at, not above it.
		{"t3.medium, default share", 0, 3891 * mb, 0, 680, "shared 4 ways"},
		{"one ghost on the host", 0, 3891 * mb, 1, 2723, "shared 1 ways"},
		// A tiny host is held to the floor rather than starved.
		{"tiny host floors", 0, 458 * mb, 0, memLimitFloorMB, "floor"},
		{"tiny cgroup floors", 100 * mb, 0, 0, memLimitFloorMB, "floor"},
	}
	for _, c := range cases {
		lim, why := DeriveMemoryLimit(c.cgroup, c.host, c.share)
		if got := lim / mb; got != c.wantMB {
			t.Errorf("%s: %d MB, want %d (%s)", c.name, got, c.wantMB, why)
		}
		if !strings.Contains(why, c.wantWhy) {
			t.Errorf("%s: reason %q does not say %q", c.name, why, c.wantWhy)
		}
	}
	// Nothing to go on sets nothing: the runtime default beats a guess.
	if lim, _ := DeriveMemoryLimit(0, 0, 0); lim != 0 {
		t.Errorf("unknown memory produced a limit of %d", lim)
	}
}

// GOMEMLIMIT in the environment is the operator's, and wins.
func TestApplyMemoryLimitRespectsGOMEMLIMIT(t *testing.T) {
	t.Setenv("GOMEMLIMIT", "300MiB")
	_, why := ApplyMemoryLimit()
	if !strings.Contains(why, "from the environment") {
		t.Errorf("GOMEMLIMIT set, but the agent derived its own: %q", why)
	}
}

func TestAgentPressure(t *testing.T) {
	if b, _ := AgentPressure(500, 0, false); b {
		t.Error("no limit set, but the agent blocked on its own memory")
	}
	if b, _ := AgentPressure(0, 600, false); b {
		t.Error("unread memory blocked")
	}
	if b, _ := AgentPressure(500, 600, false); b {
		t.Error("83% of the limit blocked; the line is 85%")
	}
	b, why := AgentPressure(540, 600, false)
	if !b || !strings.Contains(why, "540 MB") {
		t.Errorf("90%% of the limit did not block: %v %q", b, why)
	}
	// Hysteresis: once holding off, 80% is not enough to resume.
	if b, _ := AgentPressure(480, 600, true); !b {
		t.Error("resumed at 80%; the resume line is 75%")
	}
	if b, _ := AgentPressure(420, 600, true); b {
		t.Error("still holding off at 70%")
	}
}

func TestAgentMemoryMBReadsSomething(t *testing.T) {
	used, _ := AgentMemoryMB()
	if used <= 0 {
		t.Errorf("the runtime's own memory read as %d MB", used)
	}
}
