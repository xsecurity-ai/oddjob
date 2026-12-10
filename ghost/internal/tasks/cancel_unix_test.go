//go:build unix

package tasks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The stand-in scanner for the process-group tests. It is this test
// binary, symlinked under another name -- the brokenNuclei pattern, for
// the same reasons -- told by the environment what to be:
//
//	hang        print a line, start a grandchild in its own group (the
//	            one the agent gave it), write both pids, then sleep
//	hang-child  sleep
//
// With stubIgnoreTermEnv set, both ignore SIGTERM, so only the SIGKILL
// at the end of the grace period can stop them.
const (
	stubModeEnv       = "GHOST_TEST_STUB_MODE"
	stubPidsEnv       = "GHOST_TEST_STUB_PIDS"
	stubIgnoreTermEnv = "GHOST_TEST_STUB_IGNORE_TERM"
)

func init() {
	runStub = func() {
		mode := os.Getenv(stubModeEnv)
		if mode == "" {
			return
		}
		if os.Getenv(stubIgnoreTermEnv) == "1" {
			signal.Ignore(syscall.SIGTERM)
		}
		if mode == "hang" {
			fmt.Println("partial-line")
			self, err := os.Executable()
			if err != nil {
				os.Exit(3)
			}
			child := exec.Command(self) // #nosec G204 -- the test binary itself
			child.Env = append(os.Environ(), stubModeEnv+"=hang-child")
			if err := child.Start(); err != nil {
				os.Exit(4)
			}
			pids := fmt.Sprintf("%d %d", os.Getpid(), child.Process.Pid)
			// #nosec G703 -- a path the parent test put in a temp dir it owns
			if err := os.WriteFile(os.Getenv(stubPidsEnv), []byte(pids), 0o600); err != nil {
				os.Exit(5)
			}
		}
		time.Sleep(60 * time.Second)
		os.Exit(0)
	}
}

// gone reports whether pid has exited. A zombie counts: it has, and is
// only waiting for whoever inherited it to reap it.
func gone(pid int) bool {
	if err := syscall.Kill(pid, 0); err == syscall.ESRCH {
		return true
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	f := strings.Fields(string(b))
	return len(f) > 2 && f[2] == "Z"
}

func cancelGroupCase(t *testing.T, ignoreTerm bool) {
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Skipf("cannot find the test binary to stand in for a scanner: %v", err)
	}
	stub := filepath.Join(dir, "stubscan")
	if err := os.Symlink(self, stub); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(dir, "pids")
	t.Setenv(stubModeEnv, "hang")
	t.Setenv(stubPidsEnv, pidFile)
	if ignoreTerm {
		t.Setenv(stubIgnoreTermEnv, "1")
	}
	old := KillGrace
	KillGrace = 500 * time.Millisecond
	t.Cleanup(func() { KillGrace = old })

	ctx, cancel := context.WithCancelCause(t.Context())
	type out struct {
		r    execResult
		took time.Duration
	}
	ch := make(chan out, 1)
	go func() {
		r := runCmd(ctx, time.Minute, stub)
		ch <- out{r: r}
	}()

	var pids []int
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		if b, err := os.ReadFile(pidFile); err == nil && len(b) > 0 { // #nosec G304 -- the test's own temp dir
			for _, f := range strings.Fields(string(b)) {
				n, _ := strconv.Atoi(f)
				pids = append(pids, n)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(pids) != 2 {
		cancel(ErrCancelled)
		t.Fatalf("the stub never reported its pids (%v)", pids)
	}

	start := time.Now()
	cancel(ErrCancelled)
	var o out
	select {
	case o = <-ch:
		o.took = time.Since(start)
	case <-time.After(20 * time.Second):
		t.Fatal("runCmd did not return after the cancel")
	}

	if !o.r.cancelled || !errors.Is(o.r.err, ErrCancelled) {
		t.Errorf("not reported as an operator's cancel: cancelled=%v err=%v",
			o.r.cancelled, o.r.err)
	}
	if o.r.killed != nil {
		t.Errorf("our own stop was attributed as an outside kill: %v", o.r.killed)
	}
	if !strings.Contains(o.r.stdout, "partial-line") {
		t.Errorf("what the child printed before the cancel was lost: %q", o.r.stdout)
	}
	if ignoreTerm && o.took < KillGrace {
		t.Errorf("returned after %s: a child ignoring SIGTERM cannot have "+
			"stopped before the %s grace", o.took, KillGrace)
	}
	for _, pid := range pids {
		ok := false
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			if gone(pid) {
				ok = true
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !ok {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Errorf("pid %d survived the cancel -- the process GROUP was "+
				"not stopped, only its leader", pid)
		}
	}
}

// SIGTERM to the whole group: the scanner AND what it spawned go.
func TestCancelStopsTheChildProcessGroup(t *testing.T) { cancelGroupCase(t, false) }

// A group that ignores SIGTERM is SIGKILLed when the grace runs out.
func TestCancelEscalatesToSIGKILL(t *testing.T) { cancelGroupCase(t, true) }
