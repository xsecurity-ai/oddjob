package tasks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// Script proofs: python or bash.
//
// The server (app/pocscript.py) only lets one of these reach a Ghost
// when its exact text is approved -- by a person, or by the server's
// validator for its own credential-free scripts, which arrive marked
// `unattended` and are caged -- and checks that again when the task is
// claimed. This file is how it runs:
//
//   - The contract: exit 0 reproduced, 1 not
//     reproduced, anything else -- including a timeout or a missing
//     interpreter -- could not test.
//   - Same reachability check first. A script whose host is down
//     would exit non-zero or, worse, 1, and "fixed" must never be the
//     answer for a host that did not answer.
//   - The target is in POC_TARGET and POC_URL. A stored credential,
//     when the proof uses one, is in POC_SECRET: never written into
//     the script and never on a command line, and scrubbed from the
//     output on the way back.
//   - The sandbox (pocsandbox_unix.go): a throwaway unprivileged uid,
//     a clean environment, a fresh directory, wall-clock, output and
//     resource limits, everything it started killed afterwards, and for
//     an unattended script the finding's host and port only, with caps and
//     method guards (pocguard.go).

// interpreter is the program for each language. A variable so a test
// can point it somewhere that does not exist.
var interpreter = map[string]string{"python": "python3", "bash": "bash"}

// scriptPath is the only PATH a script sees, and the only one its
// interpreter is looked up on -- not the agent's own.
const scriptPath = "/usr/local/bin:/usr/bin:/bin"

// pyWrapper runs a python proof so that an uncaught exception reads
// "could not test" (2), not "not reproduced". Python exits 1 on an
// unhandled exception, and 1 is the contract's "fixed": without this
// a script that crashed on a timeout would close a live finding.
// sys.exit() inside the script still means what it says.
const pyWrapper = `import runpy, sys, traceback
p = sys.argv[1]; sys.argv = sys.argv[1:]
try:
    runpy.run_path(p, run_name="__main__")
except SystemExit:
    raise
except BaseException:
    traceback.print_exc()
    sys.exit(2)
`

func lookInterpreter(name string) (string, error) {
	for _, d := range strings.Split(scriptPath, ":") {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

const scriptOutputLimit = 64 * 1024

// unattendedTimeout is the longest a script nobody read may run.
const unattendedTimeout = 60 * time.Second

func scriptJSON(target, lang string, code int, why, output string) string {
	return recon.JSON(map[string]any{
		"poc": map[string]any{
			"target":    target,
			"language":  lang,
			"exit_code": code,
			"verdict": map[int]string{
				PocReproduced: "reproduced",
				PocFixed:      "not reproduced",
				PocUnknown:    "could not test",
			}[code],
			"why":    why,
			"output": output,
		},
	})
}

func runScriptPoc(ctx context.Context, args map[string]any, lang string) Result {
	script := str(args, "template")
	if strings.TrimSpace(script) == "" {
		return failed("poc: no script was supplied")
	}
	subs := subjects(args, "url", "target")
	if len(subs) == 0 {
		return failed("poc: no target to run against")
	}
	target := subs[0]
	unknown := func(why, summary string) Result {
		return Result{Status: "done", ExitCode: PocUnknown,
			Output:  scriptJSON(target, lang, PocUnknown, why, ""),
			Summary: "poc: could not be tested — " + summary}
	}

	prog, err := lookInterpreter(interpreter[lang])
	if err != nil {
		return unknown(fmt.Sprintf("this Ghost has no %s; update its image "+
			"(the Ghost image ships python3 and bash)", interpreter[lang]),
			"no "+interpreter[lang]+" on this Ghost")
	}

	secret := ""
	if boolArg(args, "needs_secret", false) {
		if TaskSecret == nil {
			return unknown("this proof presents a stored credential and this "+
				"agent has no way to fetch one, so nothing was sent",
				"no way to fetch the credential")
		}
		v, err := TaskSecret(ctx, int64(intArg(args, TaskIDKey, 0)))
		if err != nil || strings.TrimSpace(v) == "" {
			return unknown("the credential this proof presents could not be "+
				"fetched, so nothing was sent", "the credential was not released")
		}
		secret = v
	}

	unattended := boolArg(args, "unattended", false)
	if unattended {
		// Checked before anything is sent: this script was read by
		// nobody, so without its cage it does not run at all.
		if why := sandboxUnavailable(ctx); why != "" {
			return unknown("this Ghost cannot confine an unattended script ("+
				why+"), so nothing was run", "no sandbox on this Ghost")
		}
	}

	target = withScheme(ctx, bare(args, target))
	if why := pocUnreachable(ctx, target); why != "" && !portOpen(ctx, target, args) {
		return unknown(why, target+" did not answer")
	}
	host, port := hostPort(target, args)

	box, err := newSandbox(ctx, host, port, unattended)
	if err != nil {
		return unknown("the sandbox could not be set up, so nothing was run: "+
			err.Error(), "no sandbox")
	}
	defer box.close()

	// Under the system temp dir, not the work dir: the script runs as an
	// unprivileged user, which has to be able to reach it, and the work
	// dir is root's.
	ext := map[string]string{"python": ".py", "bash": ".sh"}[lang]
	dir, path, scratch, err := box.prepare(ctx, "poc"+ext, script)
	if err != nil {
		return unknown("the script could not be written for its user, so "+
			"nothing was run: "+err.Error(), "no working directory")
	}
	defer box.discard(dir)

	limit := timeout(args, PocTimeout)
	wrapper, searchPath := pyWrapper, scriptPath
	if unattended {
		limit = min(limit, unattendedTimeout)
		wrapper = pyGuard + pyWrapper
		bin, err := box.guardScript(ctx, dir)
		if err != nil {
			return unknown("the script's guard could not be written, so nothing "+
				"was run: "+err.Error(), "no guard")
		}
		searchPath = bin + ":" + scriptPath
	}
	rctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	argv := []string{path}
	if lang == "python" {
		argv = []string{"-I", "-B", "-c", wrapper, path}
	}
	cmd := box.command(rctx, limit, prog, argv)
	cmd.Dir = scratch
	env := []string{
		"PATH=" + searchPath,
		"HOME=" + scratch, "TMPDIR=" + scratch,
		"POC_TARGET=" + target, "POC_URL=" + target,
		"POC_HOST=" + host, "POC_PORT=" + port,
		"PYTHONDONTWRITEBYTECODE=1", "PYTHONUNBUFFERED=1",
	}
	if secret != "" {
		env = append(env, "POC_SECRET="+secret)
	}
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout = &capped{b: &out, n: scriptOutputLimit}
	cmd.Stderr = cmd.Stdout
	// A child that keeps the output pipe open must not keep Wait open.
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	box.kill()

	output := redact(tail(out.String(), 8000), secret)
	code := PocUnknown
	why := ""
	var exitErr *exec.ExitError
	switch stopped := box.blocked(); {
	case stopped != "":
		// Whatever it went on to exit with: it tried something a read-only
		// run may not, so it has not tested anything.
		why = "blocked while running: " + stopped + ". A person has to approve this script"
	case errors.Is(rctx.Err(), context.DeadlineExceeded):
		why = fmt.Sprintf("the script ran past %s and was stopped", limit)
	case runErr == nil:
		code = PocReproduced
	case errors.As(runErr, &exitErr) && exitErr.ExitCode() == 1:
		code = PocFixed
	case errors.As(runErr, &exitErr):
		why = fmt.Sprintf("the script exited %d (0 is reproduced, 1 is not "+
			"reproduced; anything else means it could not tell)", exitErr.ExitCode())
	default:
		why = "the script could not be started: " + redact(runErr.Error(), secret)
	}
	summary := map[int]string{
		PocReproduced: "poc: reproduced on " + target,
		PocFixed:      "poc: did not reproduce on " + target,
		PocUnknown:    "poc: could not be tested — " + why,
	}[code]
	return Result{Status: "done", ExitCode: code,
		Output:  scriptJSON(target, lang, code, why, output),
		Summary: redact(summary, secret)}
}

// hostPort is what the script is pointed at, for POC_HOST and POC_PORT.
func hostPort(target string, args map[string]any) (string, string) {
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		return "", ""
	}
	port := u.Port()
	if p := intArg(args, "port", 0); port == "" && p > 0 && p < 65536 {
		port = strconv.Itoa(p)
	}
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Hostname(), port
}

// portOpen says a service that does not speak HTTP is nonetheless there:
// the task names its port and it accepts a connection.
func portOpen(ctx context.Context, target string, args map[string]any) bool {
	if intArg(args, "port", 0) <= 0 {
		return false
	}
	host, port := hostPort(target, args)
	d := net.Dialer{Timeout: 10 * time.Second}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// redact removes a credential from text the result will carry.
func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[redacted]")
}

// capped keeps at most n bytes and discards the rest, so a script that
// prints forever cannot fill the agent's memory.
type capped struct {
	b *bytes.Buffer
	n int
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.n - c.b.Len(); room > 0 {
		if len(p) > room {
			c.b.Write(p[:room])
		} else {
			c.b.Write(p)
		}
	}
	return len(p), nil
}
