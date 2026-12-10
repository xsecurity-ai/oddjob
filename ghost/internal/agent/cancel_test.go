package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/blockwatch"
	"github.com/xsecurity-ai/oddjob/ghost/internal/client"
	"github.com/xsecurity-ai/oddjob/ghost/internal/config"
	"github.com/xsecurity-ai/oddjob/ghost/internal/tasks"
)

// fakeOddjob records what an agent sends: task results by id, and the
// body of every heartbeat.
type fakeOddjob struct {
	*httptest.Server
	mu      sync.Mutex
	results map[string]client.Result
	beats   []client.HeartbeatReq
}

func newFakeOddjob(t *testing.T) *fakeOddjob {
	f := &fakeOddjob{results: map[string]client.Result{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/result"):
			var res client.Result
			_ = json.NewDecoder(r.Body).Decode(&res)
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path,
				"/api/ghosts/tasks/"), "/result")
			f.mu.Lock()
			f.results[id] = res
			f.mu.Unlock()
		case r.URL.Path == "/api/ghosts/heartbeat":
			var hb client.HeartbeatReq
			_ = json.NewDecoder(r.Body).Decode(&hb)
			f.mu.Lock()
			f.beats = append(f.beats, hb)
			f.mu.Unlock()
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(f.Close)
	return f
}

// The whole of the ghost's half, end to end through the real dispatch,
// execute and report path: Oddjob's `cancel` stops the task, the result
// goes home as `cancelled` with its partial output, the slot is free
// the moment the task returns, the ids are acked on the next beat and
// on that beat only, and nothing runs the task a second time.
func TestCancelFromOddjobStopsTheTaskAndAcks(t *testing.T) {
	f := newFakeOddjob(t)
	var runs atomic.Int32
	tasks.Runners["test_cancellable"] = func(ctx context.Context,
		_ map[string]any, _ string) tasks.Result {
		runs.Add(1)
		<-ctx.Done()
		return tasks.Result{Status: "failed", Output: "half a scan",
			Error: "signal: terminated", ExitCode: -1}
	}
	t.Cleanup(func() { delete(tasks.Runners, "test_cancellable") })

	a := &Agent{
		cfg:     &config.Config{Server: f.URL, WorkDir: t.TempDir()},
		cli:     client.New(f.URL, "test-key", false),
		running: map[int]string{},
		cap_:    2,
		wake:    make(chan struct{}, 1),
		bw:      blockwatch.New(),
	}
	fin := a.dispatch(t.Context(), client.Task{ID: 41, Kind: "test_cancellable"})

	// Running, holding a slot.
	for deadline := time.Now().Add(5 * time.Second); runs.Load() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the task never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	a.mu.Lock()
	_, held := a.running[41]
	a.mu.Unlock()
	if !held {
		t.Fatal("a running task is not in the running map")
	}

	// 41 is ours; 999 is a task this process does not know -- finished
	// already, or never received. Both are acked; only one is stopped.
	a.onHeartbeat(t.Context(), &client.HeartbeatResp{Cancel: []int{41, 999}})

	select {
	case <-fin:
	case <-time.After(10 * time.Second):
		t.Fatal("the task did not stop after Oddjob cancelled it")
	}

	f.mu.Lock()
	res, ok := f.results["41"]
	f.mu.Unlock()
	if !ok {
		t.Fatal("no result was reported for the cancelled task")
	}
	if res.Status != "cancelled" {
		t.Errorf("status %q, want cancelled", res.Status)
	}
	if res.Output != "half a scan" {
		t.Errorf("partial output not reported: %q", res.Output)
	}
	if !strings.HasPrefix(res.Error, "cancelled by operator after ") {
		t.Errorf("error %q does not say an operator cancelled it", res.Error)
	}
	if res.OOM || res.KilledSignal != 0 {
		t.Errorf("reported as a kill, which the server would requeue: %+v", res)
	}

	// The slot is free: nothing in flight, no cancel func left behind.
	a.mu.Lock()
	running, cancels, busy := len(a.running), len(a.cancels), a.busy
	a.mu.Unlock()
	if running != 0 || cancels != 0 || busy {
		t.Errorf("slot not freed: running=%d cancels=%d busy=%v",
			running, cancels, busy)
	}

	// Acked on the next beat, both ids, and not again after.
	if _, err := a.beat(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.beat(t.Context()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	beats := append([]client.HeartbeatReq(nil), f.beats...)
	f.mu.Unlock()
	if len(beats) != 2 {
		t.Fatalf("%d heartbeats recorded, want 2", len(beats))
	}
	if got := beats[0].CancelAcked; len(got) != 2 || got[0] != 41 || got[1] != 999 {
		t.Errorf("first beat acked %v, want [41 999]", got)
	}
	if len(beats[0].RunningTasks) != 0 {
		t.Errorf("first beat still reports running %v", beats[0].RunningTasks)
	}
	if got := beats[1].CancelAcked; len(got) != 0 {
		t.Errorf("acks resent after the server heard them: %v", got)
	}
	if n := runs.Load(); n != 1 {
		t.Errorf("the runner ran %d times; a cancelled task must not be re-run", n)
	}

	// A repeat of the same cancel -- the server resending before it
	// heard the ack -- is harmless.
	a.applyCancels([]int{41})
	if n := runs.Load(); n != 1 {
		t.Errorf("a repeated cancel started the task again (%d runs)", n)
	}
}

// A beat that does not get through keeps its acks for the next one:
// dropping them would leave the server resending a cancel until its
// timeout closed the task out with the wrong reason.
func TestCancelAcksSurviveAFailedBeat(t *testing.T) {
	a := &Agent{
		cfg:     &config.Config{Server: "http://127.0.0.1:1", WorkDir: t.TempDir()},
		cli:     client.New("http://127.0.0.1:1", "test-key", false),
		running: map[int]string{},
		cap_:    1,
		bw:      blockwatch.New(),
	}
	a.applyCancels([]int{7})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := a.beat(ctx); err == nil {
		t.Skip("something answered on 127.0.0.1:1")
	}
	a.mu.Lock()
	_, kept := a.acks[7]
	a.mu.Unlock()
	if !kept {
		t.Error("an ack was dropped by a heartbeat that never arrived")
	}
}
