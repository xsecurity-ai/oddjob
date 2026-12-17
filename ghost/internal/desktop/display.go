//go:build linux

package desktop

// The display: one Xvfb with a private cookie and no TCP listener, and one RFB
// endpoint whose bytes go down a socketpair and nowhere else.
//
// # Why a socketpair
//
// x11vnc has `-inetd`, stdio in place of a listening socket, and it is the only
// mode here that binds nothing: no 5900 on loopback, no Unix socket in /tmp that
// a second session could open, no port in an `ss` listing that the next operator
// has to wonder about. This file creates the pair, hands one end to the child as
// stdin/stdout and keeps the other, which is what the RFB relay reads.
//
// # What the viewer may do
//
// The viewer is a browser window with a keyboard: it clicks and it types.
// `-noremote` and `-safer` keep it from being more -- they disable x11vnc's own
// remote-command channel, which (driven through an X property) would otherwise
// let anything in the X server steer the VNC process -- and `-nocmds` refuses
// its external-command paths outright. There is no RFB password because the link
// is a pipe this process owns: nothing can connect to a socketpair it did not
// create.

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// display is a running X server and the cookie that reaches it.
type display struct {
	Number int
	// Home is the private directory the cookie lives in, 0700. The jail
	// binds the cookie FILE alone, never this directory.
	Home      string
	Xauth     string
	cmd       *exec.Cmd
	stopFocus func()
}

// startDisplay runs Xvfb on a free display number.
//
// `-nolisten tcp` is the one thing that must never be false of a display
// holding a client's application: an X server reachable on loopback lets any
// process on the Ghost draw into the browser window and read its clipboard.
func startDisplay(ctx context.Context, o Options, mark string) (*display, error) {
	xvfb, err := exec.LookPath("Xvfb")
	if err != nil {
		return nil, fmt.Errorf("no Xvfb on this host: the live browser needs a "+
			"virtual X server and there is none to start (%v)", err)
	}
	xauth, err := exec.LookPath("xauth")
	if err != nil {
		return nil, fmt.Errorf("no xauth on this host: the live browser needs it "+
			"to build a private X cookie (%v)", err)
	}
	num, err := freeDisplay("/tmp/.X")
	if err != nil {
		return nil, err
	}
	d := &display{Number: num, Home: filepath.Join(mark, "x"),
		Xauth: filepath.Join(mark, "x", "Xauthority")}
	if err := os.MkdirAll(d.Home, 0o700); err != nil {
		return nil, err
	}
	// The cookie is written with xauth rather than by hand: the format is not
	// ours to keep, and a hand-built one that a new libXau reads differently
	// is a display answering "no protocol specified" with no clue why.
	cookie := exec.CommandContext(ctx, xauth, "-q", "-f", d.Xauth, "source", "-") //nolint:gosec // G204: resolved local xauth and the session-owned cookie path.
	cookie.Env = []string{"HOME=" + d.Home, "PATH=" + os.Getenv("PATH")}
	secret := randomHex(16)
	cookie.Stdin = strings.NewReader(fmt.Sprintf("add :%d MIT-MAGIC-COOKIE-1 %s\n", num, secret))
	if out, err := cookie.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("could not write the X cookie: %w (%s)", err, firstLine(out))
	}
	args := []string{fmt.Sprintf(":%d", num), "-screen", "0",
		fmt.Sprintf("%dx%dx24", o.w(), o.h()), "-nolisten", "tcp", "-auth", d.Xauth}
	cmd, err := startWrapped(ctx, o.Prefix, xvfb, args,
		[]string{"XAUTHORITY=" + d.Xauth, "HOME=" + d.Home})
	if err != nil {
		return nil, fmt.Errorf("could not start Xvfb: %w", err)
	}
	d.cmd = cmd
	// Wait for the lock FILE the server writes, not for a duration: on a
	// loaded Ghost the server is slower than any number anybody picks, and a
	// browser started early fails with "cannot open display" on a display
	// that is fine a moment later.
	lock := filepath.Join("/tmp", fmt.Sprintf(".X%d-lock", num))
	if !waitForDisplay(ctx, lock, cmd.Process.Pid, d.Number) {
		stopGroup(cmd, 2)
		return nil, fmt.Errorf("display :%d did not come up in Xvfb", num)
	}
	d.stopFocus, err = startDisplayFocus(ctx, fmt.Sprintf("/tmp/.X11-unix/X%d", num), secret)
	if err != nil {
		stopGroup(cmd, 2)
		return nil, fmt.Errorf("could not manage keyboard focus on the private display: %w", err)
	}
	return d, nil
}

func (d *display) stop() {
	if d == nil {
		return
	}
	if d.stopFocus != nil {
		d.stopFocus()
	}
	stopGroup(d.cmd, 3)
}

// vnc is a running RFB endpoint.
type vnc struct {
	conn net.Conn
	cmd  *exec.Cmd
}

// startVNC pairs a socketpair and starts x11vnc (or Xvnc) on its far end.
//
// The returned connection is the ONLY RFB link: bytes written are the viewer's
// RFB speech, bytes read are the display's. Nothing else holds the descriptor,
// which is why no server byte can reach a viewer that has not asked for them.
func startVNC(ctx context.Context, d *display) (*vnc, error) {
	x11vnc, err := exec.LookPath("x11vnc")
	if err != nil {
		return nil, fmt.Errorf("no x11vnc on this host (%v): the live browser "+
			"relays its display through it", err)
	}
	pair, err := socketpair()
	if err != nil {
		return nil, fmt.Errorf("could not make an RFB socketpair: %w", err)
	}
	// `-display` with the screen number this session started, and `-auth`
	// with the cookie it made: NEVER `-display WAIT:` / `-find` / `-auth
	// guess`. Guessing is how a session ends up watching the wrong
	// operator's X server on a box with two.
	args := append(x11vncStdioArgs(),
		"-display", ":"+strconv.Itoa(d.Number), "-auth", d.Xauth)
	cmd := exec.CommandContext(ctx, x11vnc, args...) //nolint:gosec // G204: resolved local x11vnc receives fixed switches and the session's display credentials.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "XAUTHORITY=" + d.Xauth, "HOME=" + d.Home, "LC_ALL=C"}
	cmd.Stdin = pair.child
	cmd.Stdout = pair.child
	// `-q` is passed, so x11vnc closes stderr itself; `-o` would write a log
	// file we have no private place for. A pipe we DRAIN and discard is what
	// is left, and it has to be drained: an unread pipe fills and blocks the
	// child mid-frame.
	stderr, err := cmd.StderrPipe()
	if err != nil {
		pair.close()
		return nil, err
	}
	cmd.SysProcAttr = groupAttr()
	if err := cmd.Start(); err != nil {
		pair.close()
		return nil, fmt.Errorf("x11vnc would not start: %w", err)
	}
	// The child's copy belongs to the child: keeping ours open would hold
	// the socket alive past its death, and the reader would never see EOF.
	_ = pair.child.Close()
	go func() { _, _ = io.Copy(io.Discard, stderr) }()
	return &vnc{conn: pair.conn, cmd: cmd}, nil
}

// x11vncStdioArgs is everything about an x11vnc session that is NOT the
// display: its address is stdio, and its power over the desktop is nil.
//
// `-nofilexfer` is NOT among them: it is not an x11vnc option. File transfer
// is off because it is off by default -- `-permitfiletransfer`,
// `-tightfilexfer` and `-ultrafilexfer` are what turn it on, and none is
// passed.
func x11vncStdioArgs() []string {
	return []string{
		// The documented pair: stdio instead of a listening socket, and
		// quiet -- without `-q`, x11vnc's own note says the viewer sees its
		// banner and aborts.
		"-inetd", "-q",
		"-nopw",  // the link is a socketpair; nothing can connect to it
		"-safer", // -novncconnect -noremote, and no -connect file channel
		"-noremote",
		"-norc",   // a ~/.x11vncrc on this box must not add anything
		"-nocmds", // no system()/popen() of any kind
		// The pointer has to be IN the framebuffer: with shape updates the
		// viewer draws it itself, and a display nobody has a mouse on has
		// no cursor to send.
		"-nocursorshape",
		// Read Xvfb's framebuffer over the local X socket. The MIT-SHM
		// poller allocates host SysV segments that can survive a killed
		// recorder and exhaust the host's segment table.
		"-noshm",
		"-noxdamage",
	}
}

func (v *vnc) stop() {
	if v == nil {
		return
	}
	if v.conn != nil {
		_ = v.conn.Close()
	}
	stopGroup(v.cmd, 3)
}

// freeDisplay finds a display number nothing is using, by lock file AND by
// socket. Never unlink somebody else's files to make a display available:
// a host can accumulate stale Xvfb paths after crashes or past versions.
func freeDisplay(prefix string) (int, error) {
	const first, last = 99, 4095
	const count = last - first + 1
	offset, err := rand.Int(rand.Reader, big.NewInt(count))
	if err != nil {
		return 0, err
	}
	for i := 0; i < count; i++ {
		n := first + (i+int(offset.Int64()))%count
		if _, err := os.Stat(filepath.Join("/tmp", fmt.Sprintf(".X%d-lock", n))); err == nil {
			continue
		}
		if _, err := os.Stat(fmt.Sprintf("%s%d", prefix, n)); err == nil {
			continue
		}
		if _, err := os.Stat(filepath.Join("/tmp/.X11-unix", fmt.Sprintf("X%d", n))); err == nil {
			continue
		}
		return n, nil
	}
	return 0, fmt.Errorf("no free X display number between :%d and :%d", first, last)
}

func waitForDisplay(ctx context.Context, lock string, pid, number int) bool {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if owner, err := os.ReadFile(lock); err == nil { //nolint:gosec // G304: generated Xvfb lock path for the allocated display, checked against the child PID.
			if strings.TrimSpace(string(owner)) != strconv.Itoa(pid) {
				return false
			}
			if info, err := os.Stat(fmt.Sprintf("/tmp/.X11-unix/X%d", number)); err == nil && info.Mode()&os.ModeSocket != 0 {
				return true
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
}
