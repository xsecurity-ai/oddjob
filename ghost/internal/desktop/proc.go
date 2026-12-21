//go:build linux

package desktop

// Process and socket plumbing.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// startWrapped starts a process through the trusted prefix, in its own
// process group so the whole tree can be ended at once, with a private
// environment and nothing inherited from the Ghost's own session.
func startWrapped(ctx context.Context, prefix []string, prog string, args, env []string) (*exec.Cmd, error) {
	argv := append(append([]string{}, prefix...), prog)
	cmd := exec.CommandContext(ctx, argv[0], append(argv[1:], args...)...) //nolint:gosec // G204: local administrator's prefix and the resolved Xvfb binary with generated display arguments.
	// PATH is passed because the prefix (aa-exec, a launcher) and Xvfb have
	// to be found; DISPLAY and HOME are not inherited -- an inherited HOME is
	// whatever directory this Ghost was started from, and an inherited
	// DISPLAY is somebody's real desktop.
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	cmd.SysProcAttr = groupAttr()
	// CommandContext defaults to SIGKILL. Give Xvfb a chance to unlink its
	// own display lock and socket, even when the parent cancels first.
	// stopGroup still bounds shutdown and can kill an unresponsive server.
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		if err == syscall.ESRCH {
			return os.ErrProcessDone
		}
		return err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}

// groupAttr puts a child in its own process group, so `stopGroup` can end the
// whole tree it starts (Chromium's zygote, Xvfb's clients).
func groupAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
}

// stopGroup ends a process and everything it started.
//
// SIGTERM, then SIGKILL after a grace period: Chromium's zygote and its
// renderers are mid-commit more often than not, and one killed outright leaves
// a profile lock the next session on this host has to deal with.
func stopGroup(cmd *exec.Cmd, graceSeconds int) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	select {
	case <-done:
		return
	case <-time.After(time.Duration(graceSeconds) * time.Second):
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	<-done
}

// pair is a connected socketpair: the end this process keeps, and the end the
// child is handed.
type pair struct {
	conn  net.Conn
	child *os.File
}

func (p pair) close() {
	if p.conn != nil {
		_ = p.conn.Close()
	}
	if p.child != nil {
		_ = p.child.Close()
	}
}

// socketpair makes two connected AF_UNIX stream sockets, the way socketpair(2)
// does: neither end is a listener, both are ordinary read/write descriptors,
// and nothing on the machine can open either BY NAME.
func socketpair() (pair, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return pair{}, err
	}
	// Close-on-exec on OUR end: the browser and every helper it forks is
	// execed from this process, and an inherited RFB descriptor in the
	// browser would be a second way to read the screen.
	mine := os.NewFile(uintptr(fds[0]), "rfb-local")
	theirs := os.NewFile(uintptr(fds[1]), "rfb-child")
	c, err := net.FileConn(mine)
	_ = mine.Close()
	if err != nil {
		_ = theirs.Close()
		return pair{}, err
	}
	return pair{conn: c, child: theirs}, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// A cookie from a broken RNG is worse than no cookie: fail loudly
		// rather than fall back to something predictable.
		panic("desktop: no system randomness for the X cookie")
	}
	return hex.EncodeToString(b)
}

// copyFile writes `from`'s bytes to `to`, 0600.
//
// The X cookie is the one thing copied rather than linked: it must live in the
// session directory under the name the jail expects, and the host copy stays
// where the X server and x11vnc read it.
func copyFile(from, to string) error {
	b, err := os.ReadFile(from) //nolint:gosec // G304: source is the Xauthority file created by xauth in the private session directory.
	if err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o600) //nolint:gosec // G703: destination is the fixed Xauthority path in that directory, before Chromium starts.
}

// tailWriter keeps the last n bytes written to it.
//
// A browser writes megabytes of component-update and dbus noise before the one
// line that matters, so the useful part is the END, not the beginning. Bounded
// because this lives for the whole session.
type tailWriter struct {
	mu  sync.Mutex
	n   int
	buf []byte
}

func newTailWriter(n int) *tailWriter { return &tailWriter{n: n} }

func (t *tailWriter) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.n {
		t.buf = t.buf[len(t.buf)-t.n:]
	}
	return len(p), nil
}

func (t *tailWriter) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}

// Last is the last line that is not one of the known-noisy ones.
func (t *tailWriter) Last() string {
	last := ""
	for _, line := range strings.Split(t.String(), "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.Contains(l, "dbus") || strings.Contains(l, "SODA") ||
			strings.Contains(l, "scavenger_direct_old_allocation") ||
			strings.Contains(l, "Add _GTK_WORKAREAS") {
			continue
		}
		last = l
	}
	if last == "" {
		return "no output"
	}
	return last
}
