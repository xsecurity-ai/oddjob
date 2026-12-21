package tasks

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// blockUntilDone is an in-process runner that does nothing until its
// context ends, then reports what a real one usually does on the way
// out: a failure, carrying what it had so far -- and, here, the kill
// fields a confused runner might set, which a cancel must clear.
func blockUntilDone(ctx context.Context, _ map[string]any, _ string) Result {
	<-ctx.Done()
	return Result{Status: "failed", Output: "partial-output",
		Stderr: "tail of stderr", ExitCode: -1,
		Error:        "signal: terminated",
		KilledSignal: 9, OOM: true}
}

// An operator's cancel is reported as `cancelled`, with the partial
// output kept, and NOTHING that would make the server read it as an OOM
// kill or a crash -- either of those requeues the task, which is the
// opposite of what was asked.
func TestRunReportsOperatorCancelAsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	time.AfterFunc(50*time.Millisecond, func() { cancel(ErrCancelled) })

	res := Run(ctx, blockUntilDone, map[string]any{}, t.TempDir())

	if res.Status != "cancelled" {
		t.Fatalf("status %q, want cancelled", res.Status)
	}
	if res.Output != "partial-output" || res.Stderr != "tail of stderr" {
		t.Errorf("partial output not kept: output=%q stderr=%q",
			res.Output, res.Stderr)
	}
	if !strings.HasPrefix(res.Error, "cancelled by operator after ") {
		t.Errorf("error %q does not say it was cancelled by an operator", res.Error)
	}
	if res.OOM || res.KilledSignal != 0 {
		t.Errorf("a cancel must not read as a kill: oom=%v signal=%d",
			res.OOM, res.KilledSignal)
	}
}

// Only the operator's cause counts. A task timeout and the agent
// shutting down both end the context too, and each must keep meaning
// what it meant -- a shutdown is reported as an interruption on the
// next start, and is retried; a cancel is not.
func TestRunOtherContextEndsAreNotCancels(t *testing.T) {
	shut, stop := context.WithCancel(t.Context())
	time.AfterFunc(20*time.Millisecond, stop)
	if r := Run(shut, blockUntilDone, map[string]any{}, t.TempDir()); r.Status == "cancelled" {
		t.Errorf("an agent shutdown was reported as an operator's cancel: %+v", r)
	}

	dl, done := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer done()
	if r := Run(dl, blockUntilDone, map[string]any{}, t.TempDir()); r.Status == "cancelled" {
		t.Errorf("a timeout was reported as an operator's cancel: %+v", r)
	}
	if !errors.Is(context.Cause(dl), context.DeadlineExceeded) || Cancelled(dl) {
		t.Errorf("Cancelled() true for a deadline")
	}
}

// A task with a callback listener does not sit out the callback window
// after a cancel (90 seconds by default), and does not claim `absent`
// for a test it stopped measuring.
func TestRunCancelDoesNotWaitOutTheCallbackWindow(t *testing.T) {
	old := CallbackWindow
	CallbackWindow = 30 * time.Second
	t.Cleanup(func() { CallbackWindow = old })

	ctx, cancel := context.WithCancelCause(t.Context())
	time.AfterFunc(100*time.Millisecond, func() { cancel(ErrCancelled) })
	args := map[string]any{"callback": "tcp", "callback_host": "127.0.0.1",
		"payload": "{{callback_url}}"}
	start := time.Now()
	res := Run(ctx, blockUntilDone, args, t.TempDir())
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("took %s: the cancelled task waited out the callback window", took)
	}
	if res.Status != "cancelled" {
		t.Fatalf("status %q, want cancelled", res.Status)
	}
	if strings.Contains(res.Summary, "callback: absent") {
		t.Errorf("a cancelled callback test claimed `absent`: %q", res.Summary)
	}
}

// An in-process runner -- gobuster, linked as a library -- stops on its
// context, against a server that would otherwise hold every request
// open for half a minute.
func TestCancelStopsInProcessRunner(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancelCause(t.Context())
	time.AfterFunc(300*time.Millisecond, func() { cancel(ErrCancelled) })
	start := time.Now()
	res := Run(ctx, Runners["gobuster"], map[string]any{
		"url": srv.URL, "threads": 2}, t.TempDir())
	if took := time.Since(start); took > 15*time.Second {
		t.Fatalf("gobuster took %s to stop after a cancel", took)
	}
	if res.Status != "cancelled" {
		t.Fatalf("status %q (%s), want cancelled", res.Status, res.Error)
	}
	// Unblock the handlers still holding requests, so Close returns.
	srv.CloseClientConnections()
}
