package tasks

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// childKill is a scanner process that ended on a signal rather than by
// exiting, and what the container's memory counters said about it.
//
// Why it exists: Go reports a signalled child as exit code -1, and a
// child the kernel killed has written nothing to stderr. Formatted as
// "did not run (exit -1): " with an empty tail, plus the templates
// diagnosis nuclei appends to any failure, an OOM kill read as a
// template problem -- and the operator went to look at the template
// corpus while the host's dmesg said "Memory cgroup out of memory:
// Killed process (nuclei)". The wait status says it was a signal, and
// the cgroup's oom_kill counter says whether the kernel's OOM killer
// sent it; both are here, so the agent can say so itself.
type childKill struct {
	Signal int
	// Name is the signal's name, "SIGKILL"; empty if not one we name.
	Name string
	// LimitMB is the container's memory limit, 0 for none or unknown.
	LimitMB int
	// Before and After are the cgroup's oom_kill counter around the
	// run. Counted is false when either read failed: "could not tell".
	Before, After uint64
	Counted       bool
}

func (k *childKill) sigkill() bool { return k.Name == "SIGKILL" }

// OOMConfirmed: SIGKILL, and the cgroup counted an OOM kill while this
// child was running. With several children in flight the kill counted
// could in principle be a sibling's; this one being SIGKILLed in the
// same window is what makes it ours.
func (k *childKill) OOMConfirmed() bool {
	return k.sigkill() && k.Counted && k.After > k.Before
}

// OOM is what the server is told: confirmed, or SIGKILL with no counter
// to say otherwise. A SIGKILL the counter did NOT see is not an OOM by
// the only evidence there is, and is reported as an ordinary failure.
func (k *childKill) OOM() bool {
	return k.sigkill() && (!k.Counted || k.After > k.Before)
}

func (k *childKill) String() string {
	name := k.Name
	if name == "" {
		name = "signal " + fmt.Sprint(k.Signal)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "killed by signal %d (%s", k.Signal, name)
	if k.sigkill() {
		var facts []string
		if k.LimitMB > 0 {
			facts = append(facts, fmt.Sprintf("container memory limit %d MB", k.LimitMB))
		}
		switch {
		case k.OOMConfirmed():
			b.WriteString(" — OOM confirmed")
			facts = append(facts, fmt.Sprintf(
				"memory.events oom_kill=%d, was %d when it started", k.After, k.Before))
		case k.Counted:
			// Said rather than guessed: the counter is the evidence, and
			// it did not move. Something else sent the signal -- a
			// person, a supervisor, a host-level killer outside this
			// cgroup -- and the host's own log is where to find out.
			b.WriteString(" — not counted as an OOM kill by this container")
			facts = append(facts, fmt.Sprintf(
				"memory.events oom_kill=%d, unchanged during the run; "+
					"the host's kernel log says what sent it", k.After))
		default:
			b.WriteString(" — likely OOM")
			facts = append(facts, "the cgroup's oom_kill counter could not be read")
		}
		if len(facts) > 0 {
			b.WriteString("; " + strings.Join(facts, ", "))
		}
	}
	b.WriteString(")")
	return b.String()
}

// The kill, carried from runCmd out to Run without every runner having
// to copy it into its Result. A runner that starts several children
// (nmap's IPv4 and IPv6 legs) reports the first kill: it is the one
// that failed the task.
type killSinkKey struct{}

type killSink struct {
	mu sync.Mutex
	k  *childKill
}

func withKillSink(ctx context.Context) (context.Context, *killSink) {
	s := &killSink{}
	return context.WithValue(ctx, killSinkKey{}, s), s
}

func noteKill(ctx context.Context, k *childKill) {
	if s, ok := ctx.Value(killSinkKey{}).(*killSink); ok && k != nil {
		s.mu.Lock()
		if s.k == nil {
			s.k = k
		}
		s.mu.Unlock()
	}
}

// apply stamps the structured fields on a FAILED result. A task that
// still came back done survived whatever was killed, and the server has
// nothing to requeue.
func (s *killSink) apply(res Result) Result {
	s.mu.Lock()
	k := s.k
	s.mu.Unlock()
	if k == nil || res.Status == "done" {
		return res
	}
	res.KilledSignal = k.Signal
	res.OOM = k.OOM()
	return res
}

// exitDesc is how a failed child is described in a task's error: its
// exit code, or what killed it.
func exitDesc(r execResult) string {
	if r.killed != nil {
		return r.killed.String()
	}
	return fmt.Sprintf("exit %d", r.code)
}

// wantsTemplateDiagnosis says whether a failed nuclei run is worth the
// templates-directory diagnosis. Not after a signal: the process was
// stopped from outside and the templates had nothing to do with it.
// And not when nuclei said something that is plainly about something
// else -- the diagnosis is the answer to "no templates", and bolted
// onto every failure it teaches the reader to skip it. An empty stderr
// still gets it: nuclei under -silent can exit 1 saying nothing, and
// that is exactly the case the diagnosis was written for.
func wantsTemplateDiagnosis(r execResult) bool {
	if r.killed != nil || r.code == 0 {
		return false
	}
	e := strings.ToLower(strings.TrimSpace(r.stderr))
	return e == "" || strings.Contains(e, "template")
}
