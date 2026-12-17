//go:build linux

package desktop

// What the jail can see: the Chrome distribution, the system libraries and
// fonts, CA roots, and the session's own files. Nothing else.
//
// # Why /etc/ssl is not bound wholesale
//
// `/etc/ssl` on most hosts contains `private/` -- the server keys of anything
// TLS-serving from this box. A browser needs CA ROOTS, which are in
// `/etc/ssl/certs`, so that is what is bound, plus the bundle file when the
// distribution keeps one at top level.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Jail is what a native browser runs inside.
type Jail struct {
	// Chrome holds the installed binary and its packaged resources.
	Chrome string
	// Binary is where the browser appears inside the jail.
	Binary string
	// Display is the X display number the jail's socket is bound as.
	Display int
}

// ErrNoSandbox is the answer when bubblewrap cannot build a namespace here.
// Deliberately not a fallback: a browser that can read the Ghost's identity
// file is not a browser this feature may start.
var ErrNoSandbox = errors.New("this host cannot build a bubblewrap sandbox for the browser")

// NewJail resolves the browser's directory.
func NewJail(browser string) (Jail, error) {
	if browser == "" {
		return Jail{}, fmt.Errorf("a native browser needs an explicit Chromium " +
			"binary: set GHOST_BROWSER or install Chrome on PATH")
	}
	resolved, err := exec.LookPath(browser)
	if err != nil {
		return Jail{}, fmt.Errorf("could not find Chromium binary %q: %w", browser, err)
	}
	full, err := filepath.Abs(resolved)
	if err != nil {
		return Jail{}, err
	}
	fi, err := os.Stat(full)
	if err != nil || fi.IsDir() {
		return Jail{}, fmt.Errorf("browser %q is not an executable file", browser)
	}
	// Resolve a launcher symlink: the jail mounts the directory of what it
	// points AT, because that is where the supporting files are.
	if real, err := filepath.EvalSymlinks(full); err == nil {
		full = real
	}
	return Jail{Chrome: filepath.Dir(full), Binary: "/opt/chrome/" + filepath.Base(full)}, nil
}

// SystemBinds are the read-only host paths every jail carries.
//
// A function so a test can assert the list rather than trust a comment.
// Nothing else is bound: no /home, no /tmp, no /root, no /var, no /run, and not
// /etc wholesale -- which would carry the hostname, passwd, ssh config and a
// cloud provider's identity file.
func SystemBinds() [][2]string {
	b := [][2]string{
		{"/usr/bin", "/usr/bin"}, {"/usr/lib", "/usr/lib"},
		{"/usr/share/fonts", "/usr/share/fonts"},
		{"/usr/share/fontconfig", "/usr/share/fontconfig"},
		{"/usr/share/X11", "/usr/share/X11"},
		{"/usr/share/glib-2.0", "/usr/share/glib-2.0"},
		// GTK opens Chromium's native file chooser. Without its icon themes
		// and MIME database, image loading can abort the browser process.
		{"/usr/share/icons", "/usr/share/icons"},
		{"/usr/share/mime", "/usr/share/mime"},
		{"/usr/share/ca-certificates", "/usr/share/ca-certificates"},
		{"/etc/fonts", "/etc/fonts"},
		{"/etc/ssl/certs", "/etc/ssl/certs"},
	}
	for _, extra := range []string{"/usr/lib64", "/usr/share/chromium", "/etc/ssl/cert.pem", "/etc/ssl/ca-bundle.crt"} {
		if _, err := os.Stat(extra); err == nil {
			b = append(b, [2]string{extra, extra})
		}
	}
	return b
}

// Probe reports whether a sandbox can be built here, and why not.
//
// Run through the same prefix the browser will use: the usual failure is a
// userspace policy (Ubuntu's AppArmor rule on unprivileged user namespaces)
// that fails for this binary and succeeds under the distribution's own `chrome`
// profile, so a probe that skipped the prefix would answer a different question
// from the one that matters.
//
// Root is not refused on its own account. What is refused is "no sandbox": if
// bubblewrap builds it here, the browser may run as whoever this process is.
func Probe(ctx context.Context, prefix []string) error {
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return fmt.Errorf("%w: bubblewrap (bwrap) is not installed, and a "+
			"browser without it can read this host's files", ErrNoSandbox)
	}
	args := []string{"--ro-bind", "/usr", "/usr",
		"--symlink", "usr/lib", "/lib",
		"--symlink", "usr/lib64", "/lib64",
		"--symlink", "usr/bin", "/bin",
		"--proc", "/proc", "--dev", "/dev",
		"--unshare-pid", "--unshare-ipc", "--unshare-user",
		"--die-with-parent", "--", "/bin/true"}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := runCombined(cctx, prefix, bwrap, args)
	if err != nil {
		return fmt.Errorf("%w: %v (%s). On Ubuntu, unprivileged user "+
			"namespaces are restricted by AppArmor: set "+
			"GHOST_DISPLAY_PREFIX=\"aa-exec -p chrome --\" and retry",
			ErrNoSandbox, err, firstLine(out))
	}
	return nil
}

// JailArgs builds bubblewrap's argv for one browser.
//
// `mark` is the session's private host directory; inside the jail it is
// /run/oddjob and holds exactly three things, each bound INDIVIDUALLY: the X
// socket, the X authority cookie and the profile. The DevTools port file is NOT
// bound: it is read on the HOST from the profile, which is where Chromium writes
// it.
// Individual binds rather than the directory, because the host directory also
// holds the record of what was typed, which the page's own file picker has no
// business seeing.
//
// The X socket is bound at /tmp/.X11-unix/XN -- the display's OWN number -- and
// DISPLAY is set to match, so `:N` means inside the jail what it means outside.
func JailArgs(j Jail, mark string) []string {
	xdir := "/tmp/.X11-unix"
	num := fmt.Sprint(j.Display)
	a := []string{
		"--die-with-parent",
		"--new-session",
		// Private namespaces: pid, so the host process list is not readable;
		// ipc, so shared memory is this session's; user, so the sandbox can
		// be built without privilege.
		"--unshare-pid", "--unshare-ipc", "--unshare-user",
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--tmpfs", "/root",
		"--tmpfs", "/var",
		"--tmpfs", "/run",
	}
	for _, b := range SystemBinds() {
		a = append(a, "--ro-bind-try", b[0], b[1])
	}
	for _, l := range [][2]string{{"usr/lib", "/lib"}, {"usr/lib64", "/lib64"},
		{"usr/bin", "/bin"}, {"usr/sbin", "/sbin"}} {
		a = append(a, "--symlink", l[0], l[1])
	}
	// Mount Chromium's named assets, not the binary's entire parent. An
	// administrator may have placed the executable directly in their home
	// or in a tools folder alongside unrelated credentials.
	a = append(a, "--dir", "/opt/chrome", "--ro-bind", filepath.Join(j.Chrome, filepath.Base(j.Binary)), j.Binary)
	for _, name := range []string{"chrome", "chromium", "chrome_crashpad_handler", "chrome-sandbox", "chrome_sandbox",
		"chrome_100_percent.pak", "chrome_200_percent.pak", "resources.pak", "icudtl.dat", "v8_context_snapshot.bin",
		"libEGL.so", "libGLESv2.so", "libvk_swiftshader.so", "libvulkan.so.1", "vk_swiftshader_icd.json",
		"locales", "resources", "hyphen-data", "MEIPreload", "WidevineCdm"} {
		if name != filepath.Base(j.Binary) {
			a = append(a, "--ro-bind-try", filepath.Join(j.Chrome, name), filepath.Join("/opt/chrome", name))
		}
	}
	a = append(a,
		"--dir", xdir,
		"--ro-bind", filepath.Join(xdir, "X"+num), filepath.Join(xdir, "X"+num),
		"--dir", "/run/oddjob",
		"--ro-bind", filepath.Join(mark, "Xauthority"), "/run/oddjob/Xauthority",
		// The profile is a directory of the SESSION's, with HOME and the
		// config/cache roots under it, so Chromium's "home" is writable and
		// holds nothing from this host.
		"--bind", filepath.Join(mark, "home"), "/home/oddjob",
		"--setenv", "HOME", "/home/oddjob",
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "XDG_CONFIG_HOME", "/home/oddjob/.config",
		"--setenv", "XDG_CACHE_HOME", "/home/oddjob/.cache",
		"--setenv", "XAUTHORITY", "/run/oddjob/Xauthority",
		"--setenv", "DISPLAY", ":"+num,
		"--chdir", "/home/oddjob",
	)
	return a
}

// Wrap is the full argv: prefix, then bwrap, then the jail and `cmd`.
func Wrap(prefix []string, bwrap string, jailArgs []string, cmd ...string) []string {
	out := make([]string, 0, len(prefix)+1+len(jailArgs)+len(cmd))
	out = append(out, prefix...)
	out = append(out, bwrap)
	out = append(out, jailArgs...)
	out = append(out, "--")
	return append(out, cmd...)
}

// runCombined runs argv and returns its combined output.
func runCombined(ctx context.Context, prefix []string, prog string, args []string) ([]byte, error) {
	argv := append(append([]string{}, prefix...), prog)
	cmd := exec.CommandContext(ctx, argv[0], append(argv[1:], args...)...) //nolint:gosec // G204: local administrator's prefix and bubblewrap's fixed sandbox-probe arguments; no shell.
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	return cmd.CombinedOutput()
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}
