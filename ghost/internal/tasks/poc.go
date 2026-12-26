package tasks

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Running a proof of concept, and saying whether it still reproduces.
//
// A proof is a bash or python script (pocscript.go), run in a sandbox
// (pocsandbox_unix.go). nuclei templates were proofs once; a task that
// still carries one is answered "could not test" and nothing is run.
// nuclei SCANNING is a different task and is unaffected.
//
// # The exit contract
//
//	0  reproduced        the finding is still real
//	1  not reproduced    the script ran and the issue is not there
//	2  could not test    we never got an answer, so this proves nothing
//
// Two and one are the distinction the whole thing turns on. A script
// that could not reach the host found nothing, and reporting that as
// "fixed" would close a live finding on the strength of a network error.
const (
	PocReproduced = 0
	PocFixed      = 1
	PocUnknown    = 2
)

// PocTimeout bounds one proof. A proof is a handful of requests
// against one host; anything past this is stuck rather than slow.
const PocTimeout = 3 * time.Minute

func init() { Runners["poc"] = runPoc }

// TaskIDKey is where the agent puts the id of the task it is running,
// so a runner can name it back to the server. Set by the agent AFTER
// decoding the server's args, so a task cannot claim to be another
// one by putting this in its own arguments.
const TaskIDKey = "_task_id"

// TaskSecret fetches the credential an authenticating proof presents.
// Set by the agent, like Parallelism and AssetsHeld.
//
// **Nil must mean the safe answer, which here is "could not test".**
// A script run without its credential would be refused by the service
// and could read as FIXED.
var TaskSecret func(ctx context.Context, taskID int64) (string, error)

// runPoc runs one proof script at one target.
func runPoc(ctx context.Context, args map[string]any, _ string) Result {
	lang := str(args, "language")
	if lang == "python" || lang == "bash" {
		return runScriptPoc(ctx, args, lang)
	}
	// A nuclei template, from a server or a queue older than script
	// proofs. Not run, and never "not reproduced".
	const why = "this is a legacy nuclei-template proof, which is no longer " +
		"run; ask for a new proof and it will be written as a script"
	return Result{
		Status: "done", ExitCode: PocUnknown,
		Output:  scriptJSON(str(args, "url"), "nuclei", PocUnknown, why, ""),
		Summary: "poc: could not be tested — legacy nuclei template",
	}
}

var scheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// bare undoes a scheme the server only guessed, so withScheme can try both.
func bare(args map[string]any, target string) string {
	if boolArg(args, "scheme_inferred", false) {
		return strings.TrimPrefix(target, "https://")
	}
	return target
}

// withScheme gives a bare "host" or "host:port" a scheme: https if it
// answers there, else http. Without one no request is ever sent, and the
// proof reports that the host did not answer.
func withScheme(ctx context.Context, target string) string {
	if scheme.MatchString(target) {
		return target
	}
	end := strings.IndexAny(target, "/?#")
	if end < 0 {
		end = len(target)
	}
	if host := target[:end]; net.ParseIP(host) != nil && strings.Contains(host, ":") {
		target = "[" + host + "]" + target[end:] // a bare IPv6 literal
	}
	if pocUnreachable(ctx, "https://"+target) == "" {
		return "https://" + target
	}
	return "http://" + target
}

// unverifiedTransport is for reading a host whose certificate cannot be
// checked: inside a client's estate they are routinely self-signed or
// issued for another name. Nothing secret may be sent over it, because
// whoever answers has not shown who they are.
func unverifiedTransport() *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: see above
	}
}

// pocUnreachable -> why the host could not be reached, or "".
//
// Deliberately permissive about WHAT answers. A 403, a 500 and a
// redirect all prove the host is up and talking, and a proof that
// refused to run against anything but a 200 would report "could not
// test" for most of a real estate.
func pocUnreachable(ctx context.Context, target string) string {
	c := &http.Client{
		Timeout: 15 * time.Second,
		// A TLS error is not an absent host.
		Transport: unverifiedTransport(),
		// Not followed: a redirect is an answer. Following it would
		// test whatever it points at, which may be another host.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "the target is not a usable URL: " + err.Error()
	}
	res, err := c.Do(req)
	if err != nil {
		return ("the host did not answer, so the proof was not run and " +
			"this proves nothing either way: " + tail(err.Error(), 200))
	}
	_ = res.Body.Close()
	return ""
}
