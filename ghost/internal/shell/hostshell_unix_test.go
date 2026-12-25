//go:build !windows

package shell

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
)

// A real PTY, not just the fake: a shell and full-screen programs must agree
// with the browser's rows and columns after a TIOCSWINSZ resize.
func TestRealHostShellPTYTracksWindowSize(t *testing.T) {
	if _, err := exec.LookPath("stty"); err != nil {
		t.Skip("stty is not available on this test host")
	}
	cmd := exec.Command("/bin/sh", "-c", "IFS= read -r go; stty size")
	master, err := pty.Start(cmd)
	if err != nil {
		t.Skipf("no PTY on this test host: %v", err)
	}
	proc := &hostProc{master: master, cmd: cmd}
	defer func() { _ = proc.close() }()
	if err := proc.resize(40, 120); err != nil {
		t.Fatalf("initial PTY size: %v", err)
	}
	if _, err := master.Write([]byte("go\n")); err != nil {
		t.Fatalf("release the test command: %v", err)
	}
	timer := time.AfterFunc(4*time.Second, func() { _ = proc.close() })
	defer timer.Stop() // the timeout also unblocks a faulty empty PTY read
	var got []byte
	for reads := 0; reads < 4 && !strings.Contains(string(got), "40 120"); reads++ {
		buf := make([]byte, 128)
		n, err := master.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	if !strings.Contains(string(got), "40 120") {
		t.Fatalf("stty did not see 40x120: %q", got)
	}
}
