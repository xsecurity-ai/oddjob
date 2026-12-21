package tasks

import (
	"context"
	"strings"
	"testing"
)

// What an operator reads in place of "exit -1". Each case is one thing
// the evidence can say, and the words have to match it: "confirmed"
// only when the counter moved, "likely" only when it could not be
// read, and neither when it was read and did not move.
func TestChildKillWording(t *testing.T) {
	cases := []struct {
		name      string
		k         childKill
		want      []string
		not       []string
		oom, conf bool
	}{
		{"OOM confirmed by the counter",
			childKill{Signal: 9, Name: "SIGKILL", LimitMB: 1200, Before: 3, After: 4, Counted: true},
			[]string{"killed by signal 9 (SIGKILL", "OOM confirmed",
				"container memory limit 1200 MB", "oom_kill=4", "was 3"},
			[]string{"likely", "exit -1"}, true, true},
		{"no counter to read",
			childKill{Signal: 9, Name: "SIGKILL", LimitMB: 1200},
			[]string{"killed by signal 9 (SIGKILL", "likely OOM",
				"container memory limit 1200 MB", "could not be read"},
			[]string{"confirmed"}, true, false},
		{"counter read and unchanged",
			childKill{Signal: 9, Name: "SIGKILL", Before: 5, After: 5, Counted: true},
			[]string{"killed by signal 9 (SIGKILL", "not counted as an OOM kill",
				"oom_kill=5, unchanged"},
			[]string{"likely OOM", "confirmed", "memory limit"}, false, false},
		{"not a SIGKILL at all",
			childKill{Signal: 11, Name: "SIGSEGV", LimitMB: 1200, Before: 1, After: 2, Counted: true},
			[]string{"killed by signal 11 (SIGSEGV)"},
			[]string{"OOM", "memory"}, false, false},
		{"a signal we do not name",
			childKill{Signal: 42},
			[]string{"killed by signal 42 (signal 42)"}, nil, false, false},
	}
	for _, c := range cases {
		s := c.k.String()
		for _, w := range c.want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: %q missing %q", c.name, s, w)
			}
		}
		for _, w := range c.not {
			if strings.Contains(s, w) {
				t.Errorf("%s: %q should not say %q", c.name, s, w)
			}
		}
		if c.k.OOM() != c.oom || c.k.OOMConfirmed() != c.conf {
			t.Errorf("%s: OOM()=%v OOMConfirmed()=%v, want %v %v",
				c.name, c.k.OOM(), c.k.OOMConfirmed(), c.oom, c.conf)
		}
	}
}

// The templates diagnosis is for "no templates", not for every failure.
// A signal is never about templates; an error that is plainly about
// something else is not either.
func TestTemplateDiagnosisOnlyWhenItCouldBeTemplates(t *testing.T) {
	killed := execResult{code: -1, killed: &childKill{Signal: 9, Name: "SIGKILL"}}
	if wantsTemplateDiagnosis(killed) || nucleiDiagnosis(killed) != "" {
		t.Error("a SIGKILLed nuclei got the templates diagnosis")
	}
	for _, c := range []struct {
		r    execResult
		want bool
	}{
		{execResult{code: 1, stderr: ""}, true},
		{execResult{code: 1, stderr: "[FTL] Could not run nuclei: no templates provided for scan"}, true},
		{execResult{code: 1, stderr: "[FTL] flag provided but not defined: -bogus"}, false},
		{execResult{code: 0}, false},
	} {
		if got := wantsTemplateDiagnosis(c.r); got != c.want {
			t.Errorf("%+v: got %v, want %v", c.r, got, c.want)
		}
	}
	if got := exitDesc(killed); !strings.HasPrefix(got, "killed by signal 9") {
		t.Errorf("exitDesc for a kill: %q", got)
	}
	if got := exitDesc(execResult{code: 2}); got != "exit 2" {
		t.Errorf("exitDesc for an exit: %q", got)
	}
}

// The structured fields reach a failed result through Run without the
// runner copying them, and never a done one.
func TestKillSinkStampsFailedResultsOnly(t *testing.T) {
	ctx, sink := withKillSink(context.Background())
	noteKill(ctx, &childKill{Signal: 9, Name: "SIGKILL", Before: 1, After: 2, Counted: true})
	// The first kill is the one kept.
	noteKill(ctx, &childKill{Signal: 15, Name: "SIGTERM"})
	got := sink.apply(Result{Status: "failed"})
	if got.KilledSignal != 9 || !got.OOM {
		t.Errorf("failed result: signal %d oom %v", got.KilledSignal, got.OOM)
	}
	if d := sink.apply(Result{Status: "done"}); d.KilledSignal != 0 || d.OOM {
		t.Errorf("done result stamped: %+v", d)
	}
	// No sink in the context: noted nowhere, and no panic.
	noteKill(context.Background(), &childKill{Signal: 9})
}
