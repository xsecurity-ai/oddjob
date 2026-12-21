package shell

// The recording lifecycle: announced, relayed, ended by its own absence.
//
// No browser here. What is worth asserting is the part that can lose a
// person's signup half way through -- that a stream is announced before
// any byte, that a browser already open is not restarted on every
// heartbeat, and that the server dropping it from the desired set ends it.
// Chromium itself is `livedriver`'s own tests, which drive a real one.

import (
	"context"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/identity"
	"github.com/xsecurity-ai/oddjob/ghost/internal/socksrelay"
)

// fakeRecorder is a RecorderConn over a pipe the test drives.
type fakeRecorder struct {
	mu     sync.Mutex
	out    []byte
	closed atomic.Bool
	wrote  chan struct{}
}

func newFakeRecorder() *fakeRecorder {
	return &fakeRecorder{wrote: make(chan struct{}, 1)}
}

func (f *fakeRecorder) Read(p []byte) (int, error) {
	for {
		f.mu.Lock()
		if len(f.out) > 0 {
			n := copy(p, f.out)
			f.out = f.out[n:]
			f.mu.Unlock()
			return n, nil
		}
		f.mu.Unlock()
		if f.closed.Load() {
			return 0, io.EOF
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (f *fakeRecorder) Write(p []byte) (int, error) {
	f.mu.Lock()
	f.out = append(f.out, p...)
	f.mu.Unlock()
	select {
	case f.wrote <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (f *fakeRecorder) Close() error {
	f.closed.Store(true)
	return nil
}

// swapBrowser replaces the browser with a fake, and restores it.
func swapBrowser(t *testing.T, make func() (*fakeRecorder, error)) *atomic.Int32 {
	t.Helper()
	var spawns atomic.Int32
	prev := spawnBrowser
	spawnBrowser = func(context.Context, BrowserSpec) (recorderConn, error) {
		spawns.Add(1)
		f, err := make()
		if err != nil {
			return nil, err
		}
		return f, nil
	}
	t.Cleanup(func() { spawnBrowser = prev })
	return &spawns
}

// browserFrame finds the BROWSER announcement for `stream` in what the
// pipe has carried.
func browserFrame(p *pipe, stream int) bool {
	for _, f := range p.of(socksrelay.BROWSER) {
		if got, err := socksrelay.DecodeBrowser(f); err == nil && got == stream {
			return true
		}
	}
	return false
}

// relayed is everything the pipe carried as DATA, flattened -- what the
// operator's dialog would have been shown.
func relayed(p *pipe) string {
	var b strings.Builder
	for _, f := range p.of(socksrelay.DATA) {
		b.Write(f.Payload)
	}
	return b.String()
}

func TestABrowserIsAnnouncedBeforeAnyByte(t *testing.T) {
	ctx := context.Background()
	m, p, _ := newManager(t)
	swapBrowser(t, func() (*fakeRecorder, error) { return newFakeRecorder(), nil })

	m.ReconcileBrowser(ctx, []BrowserSpec{{Stream: 42, Origin: "https://app.acme.example", AgentID: 7, Key: make([]byte, 32), Nonce: "test-nonce"}})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if browserFrame(p, 42) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no BROWSER frame for stream 42; the pipe carried %d frame(s)", len(p.frames()))
}

func TestARepeatedAskDoesNotRestartTheBrowser(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newManager(t)
	spawns := swapBrowser(t, func() (*fakeRecorder, error) { return newFakeRecorder(), nil })

	want := []BrowserSpec{{Stream: 7, Origin: "https://app.acme.example", AgentID: 7, Key: make([]byte, 32), Nonce: "test-nonce"}}
	m.ReconcileBrowser(ctx, want)
	m.ReconcileBrowser(ctx, want)
	m.ReconcileBrowser(ctx, want)

	if n := spawns.Load(); n != 1 {
		t.Fatalf("a repeated ask started %d browsers; a recording would lose "+
			"whatever the operator had done so far each heartbeat", n)
	}
}

func TestClosingTheJobClosesTheBrowser(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newManager(t)
	var (
		mu  sync.Mutex
		got []*fakeRecorder
	)
	swapBrowser(t, func() (*fakeRecorder, error) {
		f := newFakeRecorder()
		mu.Lock()
		got = append(got, f)
		mu.Unlock()
		return f, nil
	})

	m.ReconcileBrowser(ctx, []BrowserSpec{{Stream: 3, Origin: "https://app.acme.example", AgentID: 7, Key: make([]byte, 32), Nonce: "test-nonce"}})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// The operator closed the dialog: the job drops off the desired set.
	m.ReconcileBrowser(ctx, nil)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		left := len(m.browsers)
		m.mu.Unlock()
		if left == 0 {
			mu.Lock()
			closed := got[0].closed.Load()
			mu.Unlock()
			if !closed {
				t.Fatalf("the browser is forgotten but was never closed -- " +
					"it would keep a signed-in session alive after the " +
					"operator stopped recording")
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("the browser is still tracked after its job ended")
}

func TestABrowserThatWillNotStartSaysWhy(t *testing.T) {
	ctx := context.Background()
	m, p, _ := newManager(t)
	spawns := swapBrowser(t, func() (*fakeRecorder, error) {
		return nil, io.ErrUnexpectedEOF
	})

	m.ReconcileBrowser(ctx, []BrowserSpec{{Stream: 11, Origin: "https://app.acme.example", AgentID: 7, Key: make([]byte, 32), Nonce: "test-nonce"}})

	// The dialog is watching the stream, so the reason has to arrive on
	// it rather than only in this host's log. Both are checked: the
	// stream was bound, and it carried an explanation.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if browserFrame(p, 11) {
			// Every frame on the stream, in order. The FIRST line is
			// `desktop_ready` by contract -- the viewer waits for it --
			// so the refusal is in a later chunk, and searching only
			// the first frame tested the order rather than the report.
			spec := BrowserSpec{Stream: 11, AgentID: 7, Key: make([]byte, 32), Nonce: "test-nonce"}
			for i, f := range p.of(socksrelay.DATA) {
				got, err := identity.Unseal(spec.Key, string(f.Payload), spec.binding("res", i))
				if err == nil && strings.Contains(string(got), `"t":"error"`) &&
					!strings.Contains(string(got), "failed") {
					// Unsealed to plain JSON, which is the point: the
					// dialog can read it.
					if strings.Contains(string(got), "detail") {
						m.ReconcileBrowser(ctx, []BrowserSpec{{Stream: 11, Origin: "https://app.acme.example", AgentID: 7, Key: make([]byte, 32), Nonce: "test-nonce"}})
						if spawns.Load() != 1 {
							t.Fatal("same job started again after a navigation/launch failure")
						}
						return
					}
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("a browser that would not start was not reported on its "+
		"stream; the pipe carried %q", relayed(p))
}

func TestABadSpecIsRefusedBeforeABrowserStarts(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newManager(t)
	spawns := swapBrowser(t, func() (*fakeRecorder, error) { return newFakeRecorder(), nil })

	m.ReconcileBrowser(ctx, []BrowserSpec{
		{Stream: 0, Origin: "https://app.acme.example", AgentID: 7, Key: make([]byte, 32), Nonce: "test-nonce"}, // no job id
		{Stream: 5, Origin: ""}, // no destination
	})
	if n := spawns.Load(); n != 0 {
		t.Fatalf("%d browsers were started for specs that cannot be relayed", n)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.browsers) != 0 {
		t.Fatalf("a refused spec was tracked as a running browser")
	}
}

func TestTheBrowserKeepsTheTunnelUp(t *testing.T) {
	ctx := context.Background()
	m, _, _ := newManager(t)
	swapBrowser(t, func() (*fakeRecorder, error) { return newFakeRecorder(), nil })

	m.ReconcileBrowser(ctx, []BrowserSpec{{Stream: 9, Origin: "https://app.acme.example", AgentID: 7, Key: make([]byte, 32), Nonce: "test-nonce"}})
	// A beat that wants no listeners: the idle check must see the
	// browser and leave the tunnel alone, or a recording dies on the
	// next heartbeat.
	m.Reconcile(ctx, nil)

	m.mu.Lock()
	mux := m.mux
	m.mu.Unlock()
	if mux == nil {
		t.Fatalf("the tunnel was closed while a browser was using it")
	}
}
