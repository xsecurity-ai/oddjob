package tasks

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

// Cancelling a task an operator asked to stop.
//
// The agent gives every task its own context and cancels it with
// ErrCancelled as the CAUSE when Oddjob's heartbeat names the task in
// `cancel`. The cause is what tells an operator's cancel apart from
// everything else that ends a context here -- a task timeout, the
// agent shutting down -- and only the operator's becomes a `cancelled`
// result. The other two keep meaning what they always meant.

// ErrCancelled is the cause the agent cancels a task's context with
// when Oddjob asks for it to stop.
var ErrCancelled = errors.New("cancelled by operator")

// KillGrace is how long a child scanner's process group has between
// SIGTERM and SIGKILL. Long enough for nmap or nuclei to flush what
// they have written; short enough that a wedged child does not hold a
// slot. A var so a test can shorten it.
var KillGrace = 10 * time.Second

// Cancelled reports whether ctx ended because an operator cancelled the
// task, as opposed to a timeout or the agent stopping.
func Cancelled(ctx context.Context) bool {
	return ctx.Err() != nil && errors.Is(context.Cause(ctx), ErrCancelled)
}

// asCancelled turns whatever a runner returned after an operator's
// cancel into the `cancelled` result the server expects.
//
// Partial output is KEPT -- it is the only account of what the stopped
// scan saw, and the server stores it without importing it -- along with
// the tail of stderr. Everything that would make the server treat this
// as something else is cleared: a signal number and the OOM flag would
// requeue it as an OOM kill, which is the opposite of what was asked.
// And the runner's own error (usually "signal: terminated", or "did not
// complete") is a consequence of the cancel, so it is kept only as a
// parenthesis after the reason.
func asCancelled(res Result, ran time.Duration) Result {
	why := fmt.Sprintf("%s after %s", ErrCancelled, ran.Round(time.Second))
	if res.Error != "" {
		why += " (" + firstLine(res.Error) + ")"
	}
	return Result{
		Status:  "cancelled",
		Output:  res.Output,
		Stderr:  res.Stderr,
		Summary: res.Summary,
		// -1: it did not exit on its own, whatever code the child gave
		// on its way down.
		ExitCode: -1,
		Error:    why,
	}
}

// stopGracefully arranges for cmd to be stopped the gentle way when its
// context ends: SIGTERM to its whole process group, then SIGKILL to the
// group after KillGrace if anything in it is still running. Returns a
// function to call once cmd.Run has returned.
//
// The group, not the process: a scanner that forks helpers (nmap's NSE
// threads are in-process, but nuclei's headless templates, git's
// remote helpers and a shell wrapper are not) leaves those behind if
// only the leader is signalled, holding the slot's memory and sending
// packets after the task has been reported stopped.
//
// Used for every context end, the timeout included: a scanner that
// overran its budget is also better asked to flush than killed
// mid-write. Where there are no process groups (Windows) this falls back
// to Process.Kill, which is what exec.CommandContext did before.
func stopGracefully(cmd *exec.Cmd) (finished func()) {
	setProcessGroup(cmd)
	// Read once, here: the watcher below runs on its own goroutine, and
	// a test shortening KillGrace must not race it.
	grace := KillGrace
	done := make(chan struct{})
	cancelled := make(chan struct{}, 1)
	cmd.Cancel = func() error {
		select {
		case cancelled <- struct{}{}:
		default:
		}
		if err := terminateGroup(cmd); err != nil {
			return err
		}
		go func() {
			select {
			case <-done:
			case <-time.After(grace):
				killGroup(cmd)
			}
		}()
		return nil
	}
	// Past the grace and a little more, Wait stops waiting for the
	// child's stdout/stderr to close: a grandchild that inherited them
	// and ignored SIGTERM must not hold this task open for ever.
	cmd.WaitDelay = grace + 5*time.Second
	return func() {
		close(done)
		// The leader has gone; anything it left in the group has not
		// necessarily. Only after a cancel, so an ordinary exit never
		// signals a group that may by now be reused.
		select {
		case <-cancelled:
			killGroup(cmd)
		default:
		}
	}
}
