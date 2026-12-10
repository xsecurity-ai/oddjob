//go:build unix

package tasks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xsecurity-ai/oddjob/ghost/internal/capacity"
)

// fakeNuclei puts a shell script called nuclei first on PATH.
func fakeNuclei(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "nuclei")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil { // #nosec G306 -- test script
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// The ticket's case end to end, with the kernel's part played by the
// child killing itself: a SIGKILLed nuclei_dast is reported as killed
// by signal 9, not "exit -1", carries the structured marker, and does
// NOT get the templates diagnosis.
func TestNucleiDASTKilledBySignalIsReportedAsSuch(t *testing.T) {
	fakeNuclei(t, "kill -9 $$\n")
	res := Run(t.Context(), Runners["nuclei_dast"],
		map[string]any{"targets": []any{"https://a.acme.example/?q=1"}}, t.TempDir())

	if res.Status != "failed" {
		t.Fatalf("status %q, want failed", res.Status)
	}
	if !strings.Contains(res.Error, "killed by signal 9 (SIGKILL") {
		t.Errorf("error does not name the signal: %q", res.Error)
	}
	for _, bad := range []string{"exit -1", "diagnosis", "templates dir"} {
		if strings.Contains(res.Error, bad) {
			t.Errorf("error says %q, which points the wrong way: %q", bad, res.Error)
		}
	}
	if res.KilledSignal != 9 {
		t.Errorf("KilledSignal %d, want 9", res.KilledSignal)
	}
	// Self-inflicted, so the cgroup counter (where there is one) did not
	// move: "not an OOM" by the evidence. With no counter, "likely".
	_, counted := capacity.OOMKills()
	if res.OOM == counted {
		t.Errorf("OOM=%v with counter readable=%v: %q", res.OOM, counted, res.Error)
	}
}

// Killed after writing some findings: failed, not done, with what it
// found kept on the result.
func TestNucleiKilledPartWayIsNotAFinishedScan(t *testing.T) {
	fakeNuclei(t, `while [ $# -gt 0 ]; do
  if [ "$1" = "-o" ]; then echo '{"template-id":"x"}' > "$2"; fi
  shift
done
kill -9 $$
`)
	res := Run(t.Context(), Runners["nuclei"],
		map[string]any{"targets": []any{"https://a.acme.example/"}}, t.TempDir())
	if res.Status != "failed" {
		t.Fatalf("status %q, want failed: a killed scan is not a clean one", res.Status)
	}
	if !strings.Contains(res.Error, "did not finish (killed by signal 9") ||
		!strings.Contains(res.Error, "1 finding(s)") {
		t.Errorf("error: %q", res.Error)
	}
	if !strings.Contains(res.Output, "template-id") {
		t.Errorf("partial output dropped: %q", res.Output)
	}
}

// A timeout is this agent's own SIGKILL and is said as a timeout, not
// as a kill from outside.
func TestOwnTimeoutIsNotReportedAsAKill(t *testing.T) {
	r := runCmd(t.Context(), 100_000_000, "sh", "-c", "sleep 5")
	if r.killed != nil {
		t.Errorf("our own timeout recorded as an outside kill: %v", r.killed)
	}
	if r.err == nil || !strings.Contains(r.err.Error(), "timed out") {
		t.Errorf("err %v, want timed out", r.err)
	}
}
