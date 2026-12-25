package shell

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/xsecurity-ai/oddjob/ghost/internal/socksrelay"
)

// fakeProc stands in for a login-shell PTY: the test feeds what it
// "prints" on `out`, and captures what is typed at it. A real pty is
// not opened, so the manager's open/relay path is what is under test,
// not creack/pty.
type fakeProc struct {
	mu      sync.Mutex
	out     chan []byte
	closed  bool
	written []byte
	rows    uint16
	cols    uint16
}

func newFakeProc() *fakeProc { return &fakeProc{out: make(chan []byte, 8)} }

func (f *fakeProc) resize(rows, cols uint16) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows, f.cols = rows, cols
	return nil
}

func (f *fakeProc) write(b []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.written = append(f.written, b...)
	return nil
}

func (f *fakeProc) read(b []byte) (int, error) {
	chunk, open := <-f.out
	if !open {
		return 0, io.EOF
	}
	return copy(b, chunk), nil
}

func (f *fakeProc) close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.out)
	}
	return nil
}

func (f *fakeProc) typed() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.written...)
}

// swapSpawn replaces the PTY spawner for one test and restores it, so a
// test never opens a real terminal and the suite stays hermetic.
func swapSpawn(t *testing.T, fn func() (hostShellProc, error)) {
	t.Helper()
	prev := spawnHostShell
	spawnHostShell = fn
	t.Cleanup(func() { spawnHostShell = prev })
}

// The happy path: an asked-for session opens a shell, the shell is
// announced on its stream, and what it prints is relayed home.
func TestHostShellOpensAndRelays(t *testing.T) {
	ctx := context.Background()
	m, p, dials := newManager(t)

	proc := newFakeProc()
	swapSpawn(t, func() (hostShellProc, error) { return proc, nil })

	m.ReconcileHostShells(ctx, []int{42})

	// Announced: a HOSTSHELL frame with an EMPTY reason means opened,
	// and it carries the session id to bind.
	waitFor(t, "the host shell to be announced", func() bool {
		return len(p.of(socksrelay.HOSTSHELL)) == 1
	})
	ann := p.of(socksrelay.HOSTSHELL)[0]
	sid, reason, err := socksrelay.DecodeHostShell(ann)
	if err != nil {
		t.Fatalf("decode announce: %v", err)
	}
	if sid != 42 || reason != "" {
		t.Fatalf("announced sid=%d reason=%q, want 42 and empty", sid, reason)
	}

	// What the shell prints is relayed home as DATA, on the stream the
	// announce bound -- not stream 0, not a new one.
	proc.out <- []byte("$ whoami\nroot\n")
	waitFor(t, "the shell output to be relayed", func() bool {
		for _, f := range p.of(socksrelay.DATA) {
			if string(f.Payload) == "$ whoami\nroot\n" {
				return f.Stream == ann.Stream
			}
		}
		return false
	})

	// One tunnel, kept up for a shell that holds no listener.
	if n := dials.Load(); n != 1 {
		t.Errorf("dialled %d tunnels for one shell", n)
	}
}

// Asked for the same session every beat -- as the server does until it
// sees the shell open -- opens exactly one. Reopening would spawn a new
// shell each heartbeat.
func TestHostShellIsNotReopened(t *testing.T) {
	ctx := context.Background()
	m, p, _ := newManager(t)

	var spawns int32
	swapSpawn(t, func() (hostShellProc, error) {
		atomic.AddInt32(&spawns, 1)
		return newFakeProc(), nil
	})

	m.ReconcileHostShells(ctx, []int{7})
	waitFor(t, "the first announce", func() bool {
		return len(p.of(socksrelay.HOSTSHELL)) == 1
	})
	m.ReconcileHostShells(ctx, []int{7})
	m.ReconcileHostShells(ctx, []int{7})

	if n := atomic.LoadInt32(&spawns); n != 1 {
		t.Errorf("spawned the shell %d times for one session id", n)
	}
}

// A shell that will not start is reported, not swallowed: a HOSTSHELL
// frame on stream 0 (it binds nothing) carrying the reason, so the
// server closes the pending session instead of leaving the operator's
// terminal waiting on a shell that is never coming.
func TestHostShellRefusalIsReported(t *testing.T) {
	ctx := context.Background()
	m, p, _ := newManager(t)

	swapSpawn(t, func() (hostShellProc, error) {
		return nil, errors.New("no shell on this box")
	})

	m.ReconcileHostShells(ctx, []int{9})

	waitFor(t, "the refusal to be reported", func() bool {
		return len(p.of(socksrelay.HOSTSHELL)) == 1
	})
	f := p.of(socksrelay.HOSTSHELL)[0]
	sid, reason, err := socksrelay.DecodeHostShell(f)
	if err != nil {
		t.Fatalf("decode refusal: %v", err)
	}
	if sid != 9 {
		t.Errorf("refusal for sid %d, want 9", sid)
	}
	if f.Stream != 0 {
		t.Errorf("refusal on stream %d, want 0 (it binds nothing)", f.Stream)
	}
	if reason == "" {
		t.Error("a refusal must carry the reason, not just a cross")
	}
	// Nothing was relayed: there is no shell to relay.
	if n := len(p.of(socksrelay.DATA)); n != 0 {
		t.Errorf("relayed %d DATA frames for a shell that never opened", n)
	}
}

// Input from the server reaches the shell. A DATA frame on the bound
// stream is written to the PTY -- this is the operator typing.
func TestHostShellInputReachesTheShell(t *testing.T) {
	ctx := context.Background()
	m, p, _ := newManager(t)

	proc := newFakeProc()
	swapSpawn(t, func() (hostShellProc, error) { return proc, nil })

	m.ReconcileHostShells(ctx, []int{3})
	waitFor(t, "the shell to be announced", func() bool {
		return len(p.of(socksrelay.HOSTSHELL)) == 1
	})
	stream := p.of(socksrelay.HOSTSHELL)[0].Stream

	// The server sends keystrokes down the tunnel on that stream.
	data, err := socksrelay.Encode(socksrelay.DATA, stream, []byte("id\n"))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	p.in <- data

	waitFor(t, "the keystrokes to reach the shell", func() bool {
		return string(proc.typed()) == "id\n"
	})
}

// A browser resize is a control on the same stream, not bytes typed at the
// shell. This is the mux-to-proc half; a real PTY is exercised below too.
func TestHostShellResizeChangesThePTYNotItsInput(t *testing.T) {
	ctx := context.Background()
	m, p, _ := newManager(t)
	proc := newFakeProc()
	swapSpawn(t, func() (hostShellProc, error) { return proc, nil })
	m.ReconcileHostShells(ctx, []int{3})
	waitFor(t, "the shell to be announced", func() bool {
		return len(p.of(socksrelay.HOSTSHELL)) == 1
	})
	stream := p.of(socksrelay.HOSTSHELL)[0].Stream
	resize, err := socksrelay.EncodeResize(stream, 55, 132)
	if err != nil {
		t.Fatal(err)
	}
	p.in <- resize
	waitFor(t, "the PTY to be resized", func() bool {
		proc.mu.Lock()
		defer proc.mu.Unlock()
		return proc.rows == 55 && proc.cols == 132
	})
	if len(proc.typed()) != 0 {
		t.Fatalf("resize became shell input: %q", proc.typed())
	}
}

// A real PTY, not just the fake, is exercised in hostshell_unix_test.go.
