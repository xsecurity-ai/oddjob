//go:build !windows

package shell

import (
	"os"
	"os/exec"
	"sync"

	"github.com/creack/pty"
)

// HostShellSupported reports whether this build can open a login-shell
// PTY on its own box. True on Unix, where creack/pty works; see the
// windows file for the other answer. The agent ANDs this with the
// operator's GHOST_HOST_SHELL switch before telling the server it will
// serve one, so a platform that cannot is never offered a terminal
// that would never connect.
func HostShellSupported() bool { return true }

// hostProc is a login-shell PTY on this Ghost's own box, adapted to the
// Mux as a sink: the operator's keystrokes are written to the pty
// master, and read drains what the shell prints so the manager can
// relay it home. It is the host-shell twin of listener.go's `conn`
// around a caught socket -- somewhere bytes go, somewhere bytes come.
type hostProc struct {
	master *os.File
	cmd    *exec.Cmd
	once   sync.Once
}

func (p *hostProc) write(b []byte) error       { _, err := p.master.Write(b); return err }
func (p *hostProc) read(b []byte) (int, error) { return p.master.Read(b) }

// resize updates the actual kernel terminal, not just xterm's display.
// TIOCSWINSZ also sends SIGWINCH to its foreground process group, so vim,
// less, top and readline redraw at the new size. It holds no lock: the PTY
// driver serialises the ioctl with reads and writes, and waiting for a slow
// shell write would only leave the terminal at the previous size.
func (p *hostProc) resize(rows, cols uint16) error {
	return pty.Setsize(p.master, &pty.Winsize{Rows: rows, Cols: cols})
}

// close ends the shell. The master is closed AND the process killed:
// closing the pty alone leaves a shell reading from a dead terminal,
// and an operator who closed the terminal meant the shell gone, not
// merely detached -- it is OUR process on infrastructure we own and
// must not outlive the session that reports it. Reaped on its own
// goroutine so close does not block on Wait.
func (p *hostProc) close() error {
	p.once.Do(func() {
		_ = p.master.Close()
		if p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		go func() { _ = p.cmd.Wait() }()
	})
	return nil
}

// spawnHostShell starts an interactive login shell under a fresh pty.
//
// creack/pty makes the shell a session leader with the pty as its
// controlling terminal, which is what gives job control -- Ctrl-C
// reaches the foreground process rather than killing the shell -- so
// the terminal behaves like a terminal.
//
// A var, not a plain func, so a test can substitute a fake proc and
// drive the manager's open/pump path without a real terminal.
var spawnHostShell = func() (hostShellProc, error) {
	//nolint:gosec // G204: this is the operator's own login shell on a box they own and already have root on — the whole point of the feature; the name is $SHELL or a literal fallback path, there is no shell interpolation, and the only arg is a literal "-i"
	cmd := exec.Command(loginShell(), "-i")
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	f, err := pty.Start(cmd)
	if err != nil {
		return nil, err
	}
	// A sane size before the browser's first resize, so a full-screen
	// program does not first paint into a 0x0 terminal. Best effort.
	_ = pty.Setsize(f, &pty.Winsize{Rows: 40, Cols: 120})
	return &hostProc{master: f, cmd: cmd}, nil
}

// loginShell is the shell to run: $SHELL where the box set one and it
// exists, then bash, then /bin/sh -- which the Ghost image (Wolfi +
// busybox) always has, so there is always something to fall back to.
func loginShell() string {
	if s := os.Getenv("SHELL"); s != "" {
		//nolint:gosec // G703: Stat only, and the result is just a bool — $SHELL is the ghost operator's own environment, not caller input
		if _, err := os.Stat(s); err == nil {
			return s
		}
	}
	for _, cand := range []string{"/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return "/bin/sh"
}
