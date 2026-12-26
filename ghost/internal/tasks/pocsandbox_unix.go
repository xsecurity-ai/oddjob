//go:build !windows

package tasks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// sandboxVersion changes when what the cage guarantees changes.
const sandboxVersion = "1"

// What a proof script is confined by, when the Ghost is root (as it is in
// its image):
//
//   - a uid of its own for the length of the run (61000-61063), with no
//     supplementary groups. It owns nothing but the run's directory, so
//     the Ghost's identity, spool and work directory are closed to it;
//   - a clean environment: none of the Ghost's variables;
//   - rlimits on processes, file size, open files, CPU and memory;
//   - its own process group, killed at the deadline, and afterwards every
//     process still running as that uid, and every file it left in the
//     shared temporary directories;
//   - for an `unattended` script, an iptables cage: the target's
//     addresses and the resolvers, nothing else.
//
// What it does NOT do, so nobody believes otherwise: no filesystem or PID
// namespace (the script reads anything world-readable, including other
// processes' command lines); no seccomp; DNS queries leave through the
// resolver, so data can be smuggled out in names; it can send any request
// it likes TO the target; and a script a person approved is not caged.
// A Ghost that is not root (a developer's laptop) runs an approved script
// as itself and refuses unattended ones.
//
// The only capabilities used are SETUID/SETGID (to become the uid) and
// NET_ADMIN (the cage). Everything that touches the uid's files or
// processes is done by a helper running AS that uid, so no CHOWN, KILL or
// DAC_OVERRIDE is needed.

const (
	pocUIDBase = 61000
	pocUIDMax  = pocUIDBase + 63
	// The interpreter's limits. -u is per uid, and the uid is the run's own.
	limitProcesses = 128
	limitFileKB    = 20 * 1024
	limitOpenFiles = 256
	limitMemoryKB  = 1 << 20
)

var (
	pocMu    sync.Mutex
	pocInUse = map[int]bool{}
	// Tests run their targets on loopback.
	cageLoopbackOK = false
)

func asRoot() bool { return os.Geteuid() == 0 }

func ipt(ctx context.Context, argv []string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	full := append([]string{argv[0], "-w", "5"}, argv[1:]...)
	out, err := exec.CommandContext(ctx, full[0], full[1:]...).CombinedOutput() // #nosec G204 -- argv built here
	if err != nil {
		return fmt.Errorf("%s: %w: %s", argv[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func haveIPv6() bool {
	_, err := os.Stat("/proc/net/if_inet6")
	return err == nil
}

// sandboxUnavailable says why this Ghost cannot cage a script, or "".
func sandboxUnavailable(ctx context.Context) string {
	if runtime.GOOS != "linux" {
		return "not Linux"
	}
	if !asRoot() {
		return "the Ghost is not root"
	}
	for _, p := range []string{"bash", "python3"} {
		if _, err := lookInterpreter(p); err != nil {
			return "no " + p
		}
	}
	if _, err := asUID(ctx, pocUIDBase, "true", ""); err != nil {
		return "cannot run as another user (SETUID and SETGID are needed)"
	}
	if err := ipt(ctx, []string{"iptables", "-S", "OUTPUT"}); err != nil {
		return "iptables does not work here (NET_ADMIN is needed)"
	}
	if haveIPv6() {
		if err := ipt(ctx, []string{"ip6tables", "-S", "OUTPUT"}); err != nil {
			return "ip6tables does not work here"
		}
	}
	return ""
}

// Sandbox -> (version, true) when this Ghost can cage an unattended script.
func Sandbox(ctx context.Context) (string, bool) {
	if sandboxUnavailable(ctx) != "" {
		return "", false
	}
	return sandboxVersion, true
}

type sandbox struct {
	uid    int // 0: no separate user (not root)
	remove [][]string
}

func allocUID() (int, error) {
	pocMu.Lock()
	defer pocMu.Unlock()
	for u := pocUIDBase; u <= pocUIDMax; u++ {
		if !pocInUse[u] {
			pocInUse[u] = true
			return u, nil
		}
	}
	return 0, errors.New("no free sandbox uid")
}

func newSandbox(ctx context.Context, host string, caged bool) (*sandbox, error) {
	if !asRoot() {
		if caged {
			return nil, errors.New("the Ghost is not root")
		}
		return &sandbox{}, nil
	}
	uid, err := allocUID()
	if err != nil {
		return nil, err
	}
	box := &sandbox{uid: uid}
	// Whatever a crashed Ghost left under this uid.
	box.sweep()
	if !caged {
		return box, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		box.close()
		return nil, fmt.Errorf("the target %q does not resolve", host)
	}
	t4, t6 := allowedAddresses(ips, cageLoopbackOK)
	if len(t4)+len(t6) == 0 {
		box.close()
		return nil, fmt.Errorf("the target %q has no address a script may be pointed at", host)
	}
	conf, _ := os.ReadFile("/etc/resolv.conf")
	r4, r6 := nameservers(string(conf))
	families := []struct {
		cmd              string
		targets, resolve []string
	}{{"iptables", t4, r4}}
	if haveIPv6() {
		families = append(families, struct {
			cmd              string
			targets, resolve []string
		}{"ip6tables", t6, r6})
	}
	for _, f := range families {
		install, remove := cageRules(f.cmd, uid, f.targets, f.resolve)
		for _, argv := range remove { // stale rules; failure is expected
			_ = ipt(ctx, argv)
		}
		box.remove = append(box.remove, remove...)
		for _, argv := range install {
			if err := ipt(ctx, argv); err != nil {
				box.close()
				return nil, err
			}
		}
	}
	return box, nil
}

func credential(uid int) *syscall.Credential {
	id := uint32(uid) // #nosec G115 -- 61000-61063
	return &syscall.Credential{Uid: id, Gid: id, Groups: []uint32{}}
}

// asUID runs a fixed shell helper as a sandbox uid and returns its stdout.
// A Ghost that cannot drop to the uid fails here; the helper never runs as
// root.
func asUID(ctx context.Context, uid int, script, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	argv := append([]string{"-c", script, "helper"}, args...)
	cmd := exec.CommandContext(ctx, "/bin/sh", argv...) // #nosec G204 -- fixed helpers
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Credential: credential(uid)}
	cmd.Env = []string{"PATH=" + scriptPath}
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(stdin)
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.Output()
	return string(out), err
}

// prepare makes the run's directory and writes the script into it, as the
// user that will run it -> (directory, script path, scratch directory).
func (b *sandbox) prepare(ctx context.Context, name, script string) (string, string, string, error) {
	var dir string
	if b.uid == 0 {
		d, err := os.MkdirTemp("", "ghost-poc-")
		if err != nil {
			return "", "", "", err
		}
		dir = d
		if err := os.Mkdir(filepath.Join(dir, "home"), 0o700); err != nil {
			return "", "", "", err
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o600); err != nil {
			return "", "", "", err
		}
	} else {
		out, err := asUID(ctx, b.uid, `umask 077; d=$(mktemp -d /tmp/ghost-poc-XXXXXXXX) &&
mkdir "$d/home" && cat > "$d/$1" && printf %s "$d"`, script, name)
		if err != nil {
			return "", "", "", err
		}
		dir = out
	}
	return dir, filepath.Join(dir, name), filepath.Join(dir, "home"), nil
}

// discard removes the run's directory.
func (b *sandbox) discard(dir string) {
	if b.uid == 0 {
		_ = os.RemoveAll(dir)
	}
	// Otherwise the sweep in close() removes it, as its owner.
}

// command wraps the interpreter in its limits, as its own user and group.
func (b *sandbox) command(ctx context.Context, limit time.Duration, prog string,
	argv []string) *exec.Cmd {
	// `ulimit` in a shell that then becomes the interpreter: the limits
	// are inherited and nothing of the shell remains. -u only with a
	// dedicated uid, where it counts this run's processes and no others.
	set := fmt.Sprintf("ulimit -c 0; ulimit -f %d; ulimit -n %d; ulimit -t %d; ",
		limitFileKB, limitOpenFiles, int(limit.Seconds())+1)
	if b.uid != 0 {
		set += fmt.Sprintf("ulimit -u %d || exit 125; ulimit -v %d || exit 125; ",
			limitProcesses, limitMemoryKB)
	}
	shell, err := lookInterpreter("bash")
	full := append([]string{prog}, argv...)
	if err == nil {
		full = append([]string{shell, "-c", set + `exec "$@"`, "sandbox"}, full...)
	}
	cmd := exec.CommandContext(ctx, full[0], full[1:]...) // #nosec G204 -- approved proof, fixed interpreter
	attr := &syscall.SysProcAttr{Setpgid: true}
	if b.uid != 0 {
		attr.Credential = credential(b.uid)
	}
	cmd.SysProcAttr = attr
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if b.uid != 0 {
			// Root without CAP_KILL cannot signal another user, so the
			// signal is sent AS that user.
			b.kill()
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	return cmd
}

// kill ends everything still running as this run's uid, including what
// left its process group. `kill -1` as that uid reaches exactly those.
func (b *sandbox) kill() {
	if b.uid == 0 {
		return
	}
	// The helper is killed by its own signal; that is the expected result.
	_, _ = asUID(context.Background(), b.uid, `kill -9 -1 2>/dev/null; :`, "")
}

// sweep removes what this uid left in the shared temporary directories.
func (b *sandbox) sweep() {
	b.kill()
	_, _ = asUID(context.Background(), b.uid,
		`for d in /tmp /var/tmp /dev/shm; do
  [ -d "$d" ] && find "$d" -mindepth 1 -user "$1" -prune -exec rm -rf {} + 2>/dev/null
done; :`, "", strconv.Itoa(b.uid))
}

func (b *sandbox) close() {
	if b.uid == 0 {
		return
	}
	b.sweep()
	// A fresh context: the run's may have expired, and the cage must go.
	for _, argv := range b.remove {
		_ = ipt(context.Background(), argv)
	}
	pocMu.Lock()
	delete(pocInUse, b.uid)
	pocMu.Unlock()
}
