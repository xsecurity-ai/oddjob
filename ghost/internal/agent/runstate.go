package agent

import (
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// runState is this process's last word about itself, kept on disk so
// the NEXT process can say how this one ended.
//
// The failure it exists for: a ghost OOM-killed every two minutes
// looked, from Oddjob, like a ghost that was simply online -- it
// re-registered within seconds each time, and the only trace was a
// pile of tasks failed with "the agent stopped". The kernel does not
// tell a process it is about to be killed, so the evidence has to be
// left beforehand: rewritten on every heartbeat, removed on a clean
// exit. Still there at startup means the last run did not end
// cleanly, and its final snapshot is the best account of why.
type runState struct {
	BootID  string    `json:"boot_id"`
	PID     int       `json:"pid"`
	Started time.Time `json:"started"`
	At      time.Time `json:"at"`
	AgentMB int       `json:"agent_mb"`
	LimitMB int       `json:"limit_mb"`
	MemFree float64   `json:"mem_free"`
	Running []string  `json:"running,omitempty"`
}

const runStateFile = "ghost-run.json"

// interruptedMark opens the error of every task reported because the
// agent stopped under it. The server matches it (INTERRUPTED_MARK in
// backend/app/routers/agents.py) -- it is also exactly what builds
// before this one sent, which is why it is matched as text rather
// than carried in a new field: the fleet already running says it.
const interruptedMark = "the agent stopped while this task was running"

func runStatePath(workDir string) string {
	return filepath.Join(workDir, runStateFile)
}

// newBootID names this process to the server, so it can count starts
// rather than registrations (one start registers twice).
func newBootID() string {
	b := make([]byte, 8)
	if _, err := crand.Read(b); err != nil {
		return fmt.Sprintf("t%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// writeRunState replaces the snapshot. Atomic by rename, so a kill
// mid-write leaves the previous snapshot rather than half of one.
func writeRunState(workDir string, s runState) {
	if workDir == "" {
		return
	}
	b, err := json.Marshal(s)
	if err != nil {
		return
	}
	p := runStatePath(workDir)
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o600) != nil {
		return
	}
	_ = os.Rename(tmp, p)
}

// clearRunState is the clean exit: nothing for the next start to find.
func clearRunState(workDir string) {
	if workDir != "" {
		_ = os.Remove(runStatePath(workDir))
	}
}

// readRunState is the previous process's snapshot, if it left one.
func readRunState(workDir string) (runState, bool) {
	var s runState
	if workDir == "" {
		return s, false
	}
	b, err := os.ReadFile(runStatePath(workDir)) // #nosec G304 -- our own work dir
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, false
	}
	return s, true
}

// lastExitNote is one line describing how the previous process ended,
// "" when it ended cleanly (or there was never one). `orphans` is the
// kind of each task the spool still had open, which is evidence of an
// unclean stop by itself, even from a build that wrote no snapshot.
//
// Says what is known and no more. The kernel's OOM kill is the usual
// cause on this fleet and the snapshot often makes it plain -- the
// agent's own memory near its limit -- but a SIGKILL from an operator
// or a host losing power look the same from here, and the line does
// not pretend otherwise.
func lastExitNote(prev runState, havePrev bool, orphans []string) string {
	if !havePrev && len(orphans) == 0 {
		return ""
	}
	var b strings.Builder
	if !havePrev {
		// Only the spool's word for it: tasks were open when the last
		// process went. A stop that was asked for (SIGTERM with work
		// in flight) looks like this too, so no cause is offered.
		fmt.Fprintf(&b, "previous run stopped with %d task(s) in flight: %s",
			len(orphans), summarizeKinds(orphans))
		return b.String()
	}
	b.WriteString("previous run did not shut down cleanly")
	if !prev.At.IsZero() {
		fmt.Fprintf(&b, " (last heartbeat %s", prev.At.UTC().Format(time.RFC3339))
		if prev.AgentMB > 0 {
			fmt.Fprintf(&b, ", agent at %d MB", prev.AgentMB)
			if prev.LimitMB > 0 {
				fmt.Fprintf(&b, " of a %d MB limit", prev.LimitMB)
			}
		}
		if prev.MemFree > 0 && prev.MemFree <= 1 {
			fmt.Fprintf(&b, ", %.0f%% host memory free", prev.MemFree*100)
		}
		b.WriteString(")")
	}
	kinds := orphans
	if len(kinds) == 0 {
		kinds = prev.Running
	}
	if len(kinds) > 0 {
		fmt.Fprintf(&b, "; %d task(s) in flight: %s", len(kinds),
			summarizeKinds(kinds))
	}
	b.WriteString(" -- killed without warning, which on Linux is " +
		"usually the OOM killer")
	return b.String()
}

// summarizeKinds is "katana x3, httpx" -- sorted, counted.
func summarizeKinds(kinds []string) string {
	n := map[string]int{}
	for _, k := range kinds {
		if k == "" {
			k = "unknown"
		}
		n[k]++
	}
	names := make([]string, 0, len(n))
	for k := range n {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, k := range names {
		if n[k] > 1 {
			parts = append(parts, fmt.Sprintf("%s x%d", k, n[k]))
		} else {
			parts = append(parts, k)
		}
	}
	return strings.Join(parts, ", ")
}
