package tasks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// Script proofs: python or bash, beside nuclei templates.
//
// The server (app/pocscript.py) only lets one of these reach a Ghost
// when a person has approved its exact text, and checks that again
// when the task is claimed. This file is how it runs:
//
//   - Same contract as a template: exit 0 reproduced, 1 not
//     reproduced, anything else -- including a timeout or a missing
//     interpreter -- could not test.
//   - Same reachability check first. A script whose host is down
//     would exit non-zero or, worse, 1, and "fixed" must never be the
//     answer for a host that did not answer.
//   - The target is in POC_TARGET and POC_URL. A stored credential,
//     when the proof uses one, is in POC_SECRET: never written into
//     the script and never on a command line, and scrubbed from the
//     output on the way back.
//   - It runs as `nobody` (when the Ghost is root, which it is in its
//     image) in a fresh directory under the system temp dir, with
//     HOME and TMPDIR pointing into it, and the whole process group is
//     killed at the deadline. See pocscript_unix.go.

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
			"(0.4.21 or later ships python3 and bash)", interpreter[lang]),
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

	target = withScheme(ctx, bare(args, target))
	if why := pocUnreachable(ctx, target); why != "" {
		return unknown(why, target+" did not answer")
	}

	// Under the system temp dir, not the work dir: the script runs as
	// `nobody`, which has to be able to reach it, and the work dir is
	// root's.
	dir, err := os.MkdirTemp("", "ghost-poc-")
	if err != nil {
		return failed("poc: no working directory: %v", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	scratch := filepath.Join(dir, "home")
	if err := os.Mkdir(scratch, 0o700); err != nil {
		return failed("poc: no scratch directory: %v", err)
	}
	ext := map[string]string{"python": ".py", "bash": ".sh"}[lang]
	path := filepath.Join(dir, "poc"+ext)
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		return failed("poc: could not write the script: %v", err)
	}
	// Hand the directory to the user the script runs as.
	if err := ownForScript(dir, scratch, path); err != nil {
		return failed("poc: could not prepare the script directory: %v", err)
	}

	limit := timeout(args, PocTimeout)
	rctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	argv := []string{path}
	if lang == "python" {
		argv = []string{"-I", "-B", "-c", pyWrapper, path}
	}
	cmd := exec.CommandContext(rctx, prog, argv...) // #nosec G204 -- approved proof, fixed interpreter
	cmd.Dir = scratch
	env := []string{
		"PATH=" + scriptPath,
		"HOME=" + scratch, "TMPDIR=" + scratch,
		"POC_TARGET=" + target, "POC_URL=" + target,
		"PYTHONDONTWRITEBYTECODE=1", "PYTHONUNBUFFERED=1",
	}
	if secret != "" {
		env = append(env, "POC_SECRET="+secret)
	}
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout = &capped{b: &out, n: scriptOutputLimit}
	cmd.Stderr = cmd.Stdout
	isolateScript(cmd)
	runErr := cmd.Run()

	output := redact(tail(out.String(), 8000), secret)
	code := PocUnknown
	why := ""
	var exitErr *exec.ExitError
	switch {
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
