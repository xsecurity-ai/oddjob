//go:build linux

package desktop

// The browser: Chromium in the jail, on a display, with DevTools on a private
// loopback socket.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/chromedp/cdproto/page"
)

// browser is the sandboxed Chromium.
type browser struct {
	cmd  *exec.Cmd
	done chan struct{}
}

// browserArgs is Chromium's argv.
//
// No headless flag: this window is the point of the feature. Chromium's own
// chrome (address bar, tabs, menus) STAYS -- `--app=` and `--kiosk` are what
// would remove it, and an operator who cannot see the address bar cannot tell
// what they are signed into.
func browserArgs(allowInvalidTLS bool) []string {
	a := []string{
		// Inside bwrap, whose user namespace is already the boundary; the
		// setuid sandbox is not available in the jail and asking for it
		// makes Chromium refuse to start.
		"--no-sandbox",
		"--no-first-run", "--no-default-browser-check",
		// The profile is a per-job directory, bound into the jail. A fresh
		// one per session is what makes "the replay started signed out"
		// true rather than likely.
		"--user-data-dir=/home/oddjob/profile",
		"--disk-cache-dir=/home/oddjob/.cache/chrome",
		"--crash-dumps-dir=/home/oddjob/.cache/crash",
		// The port file lands in the DevTools directory the jail binds, so
		// this process reads the port Chromium chose rather than picking
		// one and hoping it is free.
		"--remote-debugging-port=0",
		"--remote-debugging-address=127.0.0.1",
		"--window-size=1440,900", "--window-position=0,0",
		"--disable-extensions", "--disable-sync", "--disable-component-update",
		"--disable-default-apps", "--no-service-autorun",
		"--password-store=basic", "--use-mock-keychain",
		"--disable-dev-shm-usage",
		"--disable-breakpad",
		// WebRTC must not leak this host's own address: a page that asks
		// for a peer connection would otherwise learn the Ghost's
		// interface list, and the point of a browser on a Ghost is that
		// its egress is the egress the client authorised.
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	}
	if allowInvalidTLS {
		// The plan's word, per session, never a default: see Options.
		a = append(a, "--ignore-certificate-errors")
	}
	// `about:blank`, not the application: the session navigates by CDP once
	// the trace, the observer and the origin gate are in place, so the
	// application's first load is recorded and gated like every other.
	return append(a, "about:blank")
}

// proxyArgs is the origin scoping, exactly as the replay does it: every
// request goes through the origin's proxy, and DNS is answered from inside
// that proxy rather than by this host's resolver.
func proxyArgs(proxy string) []string {
	if proxy == "" {
		return nil
	}
	return []string{
		"--proxy-server=" + proxy,
		"--proxy-bypass-list=<-loopback>",
		"--disable-quic", "--disable-http2",
		"--disable-background-networking",
		"--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
	}
}

// startBrowser runs the browser and waits for the DevTools port file.
//
// The wait is on the FILE Chromium writes (DevToolsActivePort), not a duration
// and not a stdout banner: neither exists reliably once debugging is attached,
// and a number picked here is wrong on a loaded Ghost in the direction that
// matters (it fails a browser that is merely slow).
//
// `sess` is only for `noteBrowserError`: what the browser wrote to stderr is
// often the only account of why it exited, and a session that fails without it
// leaves the operator with "it did not start".
func startBrowser(ctx context.Context, o Options, j Jail, d *display, mark, proxy string,
	allowInvalidTLS bool) (*browser, error) {

	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, ErrNoSandbox
	}
	j.Display = d.Number
	cmdline := append(proxyArgs(proxy), browserArgs(allowInvalidTLS)...)
	// The jail binds ONE display, so the number is carried in the Jail: a
	// jail bound to :101 while Xvfb started :104 is a browser that opens,
	// shows nothing, and reports no error.
	argv := Wrap(o.Prefix, bwrap, JailArgs(j, mark),
		append([]string{j.Binary}, cmdline...)...)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G204: trusted local binaries/prefix and fixed jail, proxy and Chromium switches; no shell.
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, "LC_ALL=C")
	cmd.SysProcAttr = groupAttr()
	// The browser's own last words, kept bounded: a sandbox that refuses a
	// mount and a profile it cannot write both arrive here and nowhere else.
	tail := newTailWriter(8 << 10)
	cmd.Stdout, cmd.Stderr = tail, tail
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("the sandboxed browser would not start: %w", err)
	}
	b := &browser{cmd: cmd, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(b.done) }()
	launch, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if port, _ := devToolsPort(mark); port != "" {
			return b, nil
		}
		select {
		case <-b.done:
			return nil, fmt.Errorf("sandboxed Chromium exited before DevTools opened: %s", tail.Last())
		case <-launch.Done():
			b.stop()
			return nil, fmt.Errorf("sandboxed Chromium did not open DevTools: %w (%s)", launch.Err(), tail.Last())
		case <-tick.C:
		}
	}
}

func (b *browser) stop() {
	select {
	case <-b.done:
		return
	default:
	}
	_ = syscall.Kill(-b.cmd.Process.Pid, syscall.SIGTERM)
	select {
	case <-b.done:
		return
	case <-time.After(2 * time.Second):
	}
	_ = syscall.Kill(-b.cmd.Process.Pid, syscall.SIGKILL)
	<-b.done
}

// devToolsPort reads the port Chromium chose from its own file: the first line
// is the port, the second the browser websocket path.
func devToolsPort(mark string) (port, path string) {
	// The browser writes this file; a symlink in the profile must not
	// redirect the host-side read out of the session directory.
	root, err := os.OpenRoot(mark)
	if err != nil {
		return "", ""
	}
	defer func() { _ = root.Close() }()
	b, err := root.ReadFile("home/profile/DevToolsActivePort")
	if err != nil {
		return "", ""
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 0 {
		return "", ""
	}
	port = strings.TrimSpace(lines[0])
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", ""
	}
	if len(lines) > 1 {
		path = strings.TrimSpace(lines[1])
	}
	return port, path
}

// navigateTo waits for the browser's navigation result, not the document's
// load event. A prompt in a startup script can defer load until the operator
// answers it, and the operator needs the desktop stream in order to do that.
func navigateTo(tab context.Context, origin string) error {
	ctx, cancel := context.WithTimeout(tab, 25*time.Second)
	defer cancel()
	return chromedpRun(ctx, func(ctx context.Context) error {
		_, _, detail, download, err := page.Navigate(origin).Do(ctx)
		if err != nil {
			return err
		}
		if detail != "" {
			return fmt.Errorf("navigation failed: %s", detail)
		}
		if download {
			return fmt.Errorf("the application URL started a download instead of opening a page")
		}
		return nil
	})
}
