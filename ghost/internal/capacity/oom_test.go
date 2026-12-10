package capacity

import "testing"

// The counter that says whether a SIGKILLed scanner was the kernel's
// OOM killer's doing. Parsed from both cgroup versions' files, which
// share the line; "could not tell" must stay apart from zero.
func TestParseOOMKill(t *testing.T) {
	cases := []struct {
		name, body string
		want       uint64
		ok         bool
	}{
		{"cgroup v2 memory.events",
			"low 0\nhigh 0\nmax 112\noom 4\noom_kill 3\noom_group_kill 0\n", 3, true},
		{"cgroup v1 memory.oom_control",
			"oom_kill_disable 0\nunder_oom 0\noom_kill 7\n", 7, true},
		// oom_kill_disable and oom_group_kill share a prefix with the
		// line wanted; matching on a prefix would read the wrong one.
		{"only look-alikes", "oom_kill_disable 1\noom_group_kill 9\n", 0, false},
		// v1 kernels before 4.13 have the file but not the counter.
		{"old v1 kernel", "oom_kill_disable 0\nunder_oom 0\n", 0, false},
		{"empty", "", 0, false},
		{"garbage value", "oom_kill lots\n", 0, false},
		{"zero is a value", "oom_kill 0\n", 0, true},
	}
	for _, c := range cases {
		got, ok := parseOOMKill([]byte(c.body))
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got (%d, %v), want (%d, %v)", c.name, got, ok, c.want, c.ok)
		}
	}
}
