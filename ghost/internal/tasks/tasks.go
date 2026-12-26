// Package tasks runs one unit of work and produces something Oddjob
// can read.
//
// The guiding rule: scanners are asked for their NATIVE output format
// — nmap -oX, masscan -oX, nuclei -jsonl — and that is shipped home
// unchanged. Oddjob already has a parser for each. Reformatting here
// would mean two parsers for one format, which drift, and the one that
// drifts is the one nobody is testing.
package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/capacity"
	"github.com/xsecurity-ai/oddjob/ghost/internal/config"
	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
	"github.com/xsecurity-ai/oddjob/ghost/internal/tools"
)

type Result struct {
	Status   string // done | failed | cancelled (see cancel.go)
	Output   string
	Stderr   string
	Summary  string
	ExitCode int
	Error    string
	// Set when a child scanner was killed by a signal rather than
	// exiting, on a failed result only. OOM is the cgroup's evidence
	// that the kernel's OOM killer sent it (or SIGKILL with no counter
	// to say otherwise) -- the server requeues those without spending
	// an attempt. See childexit.go.
	KilledSignal int
	OOM          bool
}

func failed(format string, a ...any) Result {
	return Result{Status: "failed", Error: fmt.Sprintf(format, a...), ExitCode: -1}
}

// Runner executes one task kind.
type Runner func(ctx context.Context, args map[string]any, workDir string) Result

var Runners = map[string]Runner{
	"nmap":    runNmap,
	"masscan": runMasscan,
	// Port discovery with no binary. A CONNECT scan, so not a
	// replacement for masscan's SYN sweep — see portscan.go.
	"portscan": runPortscan,
	"amass":    runAmass,
	"gobuster": runGobuster,
	// Content discovery's sibling: gobuster asks one server what
	// paths it has, this asks one address what SERVERS it has. Same
	// library, same wordlist, different question -- and on a shared
	// address or behind a CDN the default vhost is often a holding
	// page with an entire application hidden behind a Host header.
	"vhost": runVhost,
	// katana, in process. The `gospider` alias it replaced is gone:
	// it was kept so that tasks queued under the old name would not
	// be stranded mid-swap, and not one was ever queued. Keeping a
	// name nothing has ever used is how a tool nobody can run stays
	// installed on every agent.
	"katana": runKatana,
	// A picture of the page, in a real browser. The only task here
	// that reports what a page LOOKS like rather than what it said,
	// and the heaviest thing this agent runs -- see screenshot.go for
	// both, and capacity.kindMemMB for what it costs.
	"screenshot": runScreenshot,
	// A recorded sign-in, replayed in a fresh browser. It reports what
	// the page WAS -- status, whether a credential field is showing,
	// whether a cookie exists -- and the server judges that; see
	// browser.go for why the verdict is not made here.
	"browser_replay": runBrowserReplay,
	// Present so that a recording queued as a task is REFUSED with an
	// explanation rather than reported as "this agent has no runner".
	// A recording is a live browser a person drives over the proxy
	// tunnel, not a unit of queued work.
	"browser_record": runBrowserRecord,
	"nuclei":         runNuclei,
	// Same runner, same binary. A separate KIND so that the server
	// can tell "this URL has had the CVE templates" apart from "this
	// URL has been fingerprinted" -- it dedupes on (kind, subject),
	// so one name would mean whichever ran first suppressed the
	// other. The flags that make them different arrive in `extra`.
	"nuclei_tech": runNuclei,
	// The same runner. The difference is entirely in the flags
	// Oddjob sends: `-id CVE-…` naming only what the corpus
	// already suspects on that host, which turns the run from
	// discovery into confirmation.
	"nuclei_confirm": runNuclei,
	// nuclei in DAST / fuzzing mode: the `-dast` flag runs the fuzzing
	// templates, which mutate parameters and send attack payloads. Its
	// own kind (like nuclei_tech / nuclei_confirm) so dedupe is per
	// (kind, subject); the findings import as `nuclei` like the rest.
	// See runNucleiDAST.
	"nuclei_dast": runNucleiDAST,
	"httpx":       runHTTPX,
	// One operator-edited request, written to a socket verbatim. Not
	// an HTTP client: every runner above is free to use net/http
	// because it composes its own requests, and this one must not,
	// because the request is somebody else's bytes and correcting
	// them is how a replay sends a different test. See replay.go.
	"replay":     runReplay,
	"nslookup":   runNSLookup,
	"reverse_ip": runReverseIP,
	// Bulk DNS through the dnsx LIBRARY: richer than nslookup (CNAME
	// chains, wildcard filtering). Emits the same recon.Lookup JSON, so
	// the server reviews and stores it the same gated way. See dnsx.go.
	"dnsx": runDnsx,
	// TLS/SSL posture, native crypto/tls, no binary. Weak protocols,
	// ciphers and certificates become findings. See testssl.go.
	"testssl": runTestssl,
	// Five checks written here, with no binary: query parameters nothing
	// links to, script injection confirmed in a browser, captured JSON Web
	// Tokens (offline, and against the endpoint they were seen on), GraphQL
	// endpoints, and Windows file shares open to a null session. See
	// webcheck.go for what the web ones share.
	"params":     runParams,
	"xss":        runXSS,
	"jwt":        runJWT,
	"jwt_active": runJWTActive,
	"graphql":    runGraphQL,
	"smb_shares": runSMBShares,
	// Source code analysis: clone a repo, run the tool, ship the
	// native output home. The backend has an importer for each.
	"semgrep":    runSemgrep,
	"trufflehog": runTrufflehog,
	"osv":        runOSV,
	"install":    runInstall,
}

// Kinds is every task kind this build has a runner for, sorted. Sent
// at registration so the server never hands this agent a kind it would
// only fail with "no runner": the server's catalogue and this binary's
// map are two lists that drift whenever one is deployed before the
// other, and the server used to find out by losing three attempts per
// task to old ghosts.
//
// Read at call time, not cached in a var: some runners are added by
// init functions (poc.go), and a package-level copy could be taken
// before they run.
func Kinds() []string {
	out := make([]string, 0, len(Runners))
	for k := range Runners {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------- args
// subjects gathers the thing a task is meant to act on.
//
// Each runner wraps a tool that names its input differently -- nmap has
// targets, amass a domain, gobuster a url, nslookup a query -- and the
// first cut of this file passed that straight through. The result was
// that an operator who had learned the shape for nmap got a hard
// failure from nslookup for saying `targets`, which is the same word
// meaning the same thing. Every runner now takes its native name *and*
// `targets`/`target`, so one habit works across the catalogue and the
// tool-specific name stays available for anyone who prefers it.
func subjects(args map[string]any, names ...string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, n := range append(names, "targets", "target") {
		for _, v := range list(args, n) {
			if v != "" && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

// intOr reads a bound a caller may have sent as a JSON number, which
// decodes as float64, or as a string from a form field.
func intOr(args map[string]any, key string, def int) int {
	switch v := args[key].(type) {
	case float64:
		if v > 0 {
			return int(v)
		}
	case int:
		if v > 0 {
			return v
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// boolOr reads a switch a caller may have sent as a JSON bool, as a
// string from a form field, or as a number. Anything unrecognised
// leaves the default alone: a task that misspells a flag should run
// the way it would have without it, not silently invert it.
func boolOr(args map[string]any, key string, def bool) bool {
	switch v := args[key].(type) {
	case bool:
		return v
	case string:
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			return b
		}
	case float64:
		return v != 0
	}
	return def
}

func str(args map[string]any, key string) string {
	if v, ok := args[key]; ok {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func list(args map[string]any, key string) []string {
	v, ok := args[key]
	if !ok {
		return nil
	}
	switch t := v.(type) {
	case []any:
		var out []string
		for _, x := range t {
			if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	case string:
		return strings.Fields(t)
	}
	return nil
}

// extraArgs are operator-supplied flags. They are split on whitespace
// and passed as separate argv entries — never through a shell. There
// is no shell in this process, so `; rm -rf /` in a target name is an
// odd-looking hostname and nothing more.
func extraArgs(args map[string]any) []string {
	return strings.Fields(str(args, "extra"))
}

// Said on every request that carries one, because an engagement's
// traffic should be attributable from the target's own logs without
// anybody having to ask us who was scanning them.
//
// The contact URL is the point of it: whoever is reading their logs
// at 03:00 can find out what hit them without opening a ticket. The
// Chrome compatibility note is there because a bare tool name is
// enough for some WAFs and CDNs to serve a challenge page instead of
// the site, which turns a scan into a page of nothing that still
// reports as a result.
//
// A project can override it -- see projects.user_agent -- and an
// engagement that must be attributable to the tester rather than to
// the tool normally should.
//
// The version is this build's (config.Version, stamped from the VERSION
// file by -ldflags), not a literal "1.0", so a client's logs say WHICH
// Oddjob reached them and the number tracks the single source of truth.
// A var, not a const, because config.Version is resolved at build time;
// "dev" in a bare `go build` or `go test`, which is honest. The server's
// asset-fetch default (backend/app/routers/web.py) stamps the identical
// number from the same file, so the two agree on the wire.
var defaultUserAgent = "OddJob/" + config.Version + " (+https://oddjob.dev; " +
	"Security Research; Compatible with Chrome/155.0.0.0)"

// userAgent is what this task should call itself on the wire.
//
// The engagement sets it per project and Oddjob fills it in when the
// task is handed over, so that a client's own logs can answer "who
// was scanning us" without anybody having to ask us. Empty means the
// built-in default, which is attributable already.
//
// Sanitised here as well as on the server. The agent is the thing
// that actually writes the header, a CR or LF in it would end the
// header early and start another -- request splitting, against the
// client's own infrastructure -- and "the server checked" is not a
// property this function can verify at the point it matters. Control
// characters are dropped rather than the task refused: the string is
// attribution, and losing a stray byte from it is a far better
// outcome than failing a scan over one.
func userAgent(args map[string]any) string {
	ua := strings.TrimSpace(str(args, "user_agent"))
	if ua == "" {
		return defaultUserAgent
	}
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7F {
			return -1
		}
		return r
	}, ua)
	if clean = strings.TrimSpace(clean); clean == "" {
		return defaultUserAgent
	}
	return clean
}

// headerArgs gives the `-H "User-Agent: x"` pair nuclei takes. httpx,
// linked in, reads the values out of the same pairs (see httpxOptions),
// so the two cannot drift apart on what they send.
func headerArgs(args map[string]any) []string {
	return []string{"-H", "User-Agent: " + userAgent(args)}
}

// Extra headers a task carries, as `-H` flags for nuclei, and for httpx
// through httpxOptions. `headers` holds whatever the task was given --
// a bearer token, a session cookie, an anti-CSRF header -- in the same
// "Name: value" form katana's `headerList` uses. Without this an
// authenticated credential reached the crawler but not the probe and
// the template runs, which is most of what they exist for.
//
// The `cookies` string rides along as its own `-H Cookie: ...` line, so
// a cookie-kind credential on a target authenticates the probe and the
// template run exactly as it does the crawl. katana reads `cookies`
// itself (see headerList) and never calls this, so there is no tool that
// sees the same session twice; httpx and nuclei have no `-cookie` flag
// of their own, which is why the raw header is the only way in.
func extraHeaderArgs(args map[string]any) []string {
	var out []string
	for _, h := range stringsArg(args, "headers") {
		if h = strings.TrimSpace(h); h != "" && strings.Contains(h, ":") {
			out = append(out, "-H", h)
		}
	}
	if c := strings.TrimSpace(str(args, "cookies")); c != "" {
		out = append(out, "-H", "Cookie: "+c)
	}
	return out
}

// nmapUserAgent renders the NSE script argument.
//
// nmap's own default announces the Nmap Scripting Engine, which is
// accurate but is not the engagement's attribution. `--script-args`
// is parsed by nmap itself and splits on commas, so the value is
// quoted and the quoting characters escaped; an unquoted UA with a
// comma in it -- "Mozilla/5.0 (X11; Linux)" has none, but a real
// engagement string like "Acme, authorised test" does -- would be
// read as two arguments and nmap would reject the second.
func nmapUserAgent(args map[string]any) []string {
	ua := userAgent(args)
	esc := strings.ReplaceAll(ua, `\`, `\\`)
	esc = strings.ReplaceAll(esc, `"`, `\"`)
	return []string{"--script-args", `http.useragent="` + esc + `"`}
}

func targets(args map[string]any) []string { return subjects(args) }

// ------------------------------------------------------------- running
type execResult struct {
	stdout, stderr string
	code           int
	err            error
	// killed is set when the child ended on a signal this agent did not
	// send -- not the timeout below, not a cancelled task.
	killed *childKill
	// cancelled: an operator asked for the task to stop and this child
	// was stopped for it. See cancel.go.
	cancelled bool
	// timedOut: the run reached its limit.
	timedOut bool
}

func runCmd(ctx context.Context, limit time.Duration, name string,
	argv ...string) execResult {

	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	// Running a scanner with arguments chosen per task is what a Ghost
	// is, so G204 cannot be designed out of this line. What is true
	// and what is not, written down rather than waved at:
	//
	// `name` is always a string literal at the call site — "nmap",
	// "masscan", "nuclei" and so on — never anything off the wire. The
	// argv slice goes to execve directly: there is no shell, so no
	// argument can become a second command, a pipe or a redirect
	// however it is spelled.
	//
	// The argv CONTENTS, though, include extraArgs(), which is
	// `strings.Fields(args["extra"])` passed through unvalidated from
	// the task. That is deliberate — operators need to hand flags to
	// their own scanners — and it means a server that can task this
	// agent can also pick nmap's flags, `--script` among them. So this
	// is not a boundary that holds against a hostile Oddjob; it is not
	// meant to be. The agent pins one server's key at enrollment and
	// treats tasking from it as trusted, which is the same trust that
	// lets a task say "install nuclei" or "scan this /8".
	//
	// Worth knowing, because `Known` in internal/tools is explicitly a
	// second gate against "one compromised server away from running
	// arbitrary installs". That gate is real for installs and there is
	// no equivalent for scanner flags. Narrowing this would mean an
	// allowlist of permitted flags per tool, which is a product
	// decision, not a lint fix.
	cmd := exec.CommandContext(ctx, name, argv...) //nolint:gosec // G204: name is a literal, no shell; argv intentionally carries operator-supplied flags — see above
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	// SIGTERM to the child's process group when ctx ends, SIGKILL after
	// KillGrace -- see stopGracefully. Before this it was CommandContext's
	// default, an immediate SIGKILL of the leader alone.
	finished := stopGracefully(cmd)
	// Read before the run so a kill can be attributed: the counter is
	// cumulative, and only a rise DURING this child says it was OOM.
	oomBefore, beforeOK := capacity.OOMKills()
	err := cmd.Run()
	finished()

	r := execResult{stdout: out.String(), stderr: errb.String(), err: err}
	// errors.As, not a bare type assertion. cmd.Run() returns the
	// *ExitError unwrapped today, so the assertion happened to work —
	// but the moment anything between here and there wraps it, the
	// assertion stops matching and every tool that exited non-zero is
	// reported with code -1 instead of the code it actually gave. nmap
	// uses its exit codes to distinguish "host down" from "I crashed",
	// and losing that turns a real result into an unexplained failure.
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		r.code = ee.ExitCode()
	} else if err != nil {
		r.code = -1
	}
	// A signal, and not one this agent sent. CommandContext SIGKILLs
	// the child on a timeout or a cancelled task, and that is ours to
	// explain as such -- only a kill with the context still live came
	// from outside, which is where the kernel's OOM killer is.
	if ee != nil && ctx.Err() == nil {
		if sig, name, ok := signalOf(ee.ProcessState); ok {
			after, afterOK := capacity.OOMKills()
			r.killed = &childKill{Signal: sig, Name: name,
				LimitMB: capacity.ContainerMemoryLimitMB(),
				Before:  oomBefore, After: after, Counted: beforeOK && afterOK}
			r.err = errors.New(r.killed.String())
			noteKill(ctx, r.killed)
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		r.err = fmt.Errorf("timed out after %s", limit)
		r.timedOut = true
	}
	// Last, so it wins over the deadline: a cancel that lands as the
	// budget runs out is still the operator's.
	if Cancelled(ctx) {
		r.cancelled = true
		r.err = ErrCancelled
	}
	return r
}

func timeout(args map[string]any, def time.Duration) time.Duration {
	if v, ok := args["timeout_seconds"]; ok {
		if f, ok := v.(float64); ok && f > 0 {
			return time.Duration(f) * time.Second
		}
	}
	return def
}

// outFile stages a tool's -o output. Tools that write XML to a file
// produce cleaner output than the same tool told to write to stdout,
// which interleaves progress chatter on some versions.
func outFile(workDir, kind, ext string) (string, func(), error) {
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return "", func() {}, err
	}
	f, err := os.CreateTemp(workDir, fmt.Sprintf("%s-*.%s", kind, ext))
	if err != nil {
		return "", func() {}, err
	}
	p := Hold(f.Name())
	_ = f.Close()
	return p, func() { _ = os.Remove(p); Release(p) }, nil
}

func readOut(path string) string {
	b, err := os.ReadFile(path) // #nosec G304 G703 — path is ours, from CreateTemp
	if err != nil {
		return ""
	}
	return string(b)
}

// nmapArgv builds the command line. Split out from runNmap because the
// flags have combinations nmap rejects outright, and the only way to
// know we have not reintroduced one is to assert on the argv without
// needing nmap, a network or root.
func nmapArgv(args map[string]any, outPath string, tg []string, rawSockets bool) []string {
	argv := []string{"-oX", outPath}
	// ONE argv element, never split: see checkPorts, which runNmap
	// asks before it gets here.
	ports := str(args, "ports")
	if ports != "" {
		argv = append(argv, "-p", ports)
	}

	// An explicit technique, when the server asked for one. Oddjob
	// tracks which of these has covered which port and only sends work
	// that would learn something new, so "do a -sT here" has to mean
	// exactly that.
	//
	// The trap this exists for: nmap's DEFAULT is -sS whenever it has
	// the privileges for it. Leaving the technique off and hoping for
	// a connect scan gets a syn scan on any root agent, which then
	// records syn coverage and leaves the -sT owed for ever.
	switch str(args, "technique") {
	case "syn":
		// Not degraded to a connect scan. Without raw sockets nmap
		// would quietly run -sT, which is a different scan that is
		// louder on the wire and answers a different question; the
		// caller asked for this one specifically. Refusing lets the
		// server hand it to an agent that can -- see runNmap.
		argv = append(argv, "-sS")
	case "connect":
		argv = append(argv, "-sT")
	case "version":
		// Discovery is left to nmap: -sS where it can, -sT otherwise.
		// Either is fine because -sV is the strongest level either
		// way, and letting it pick keeps the privileged case fast.
		argv = append(argv, "-sV")
	case "udp":
		// The ground nobody covers. Everything else this agent runs
		// is TCP, so SNMP, IPMI, NTP, mDNS and the rest are simply
		// not looked at -- which is exactly why they stay unclaimed.
		//
		// The commonest ports ONLY, and not negotiable upward by
		// accident. A full -sU sweep is both ruinously slow (nmap
		// rate-limits itself against ICMP unreachables) and mostly
		// noise: one 2,051-host sweep produced 42,890 open|filtered
		// rows against 13 genuinely open ports. The importer drops
		// non-open states, so that noise never reaches the database,
		// but the scan still has to be waited for.
		//
		// `--top-ports` and `-p` are mutually exclusive the way -F
		// and -p are, so the top list is only asked for when the
		// caller named no ports of their own.
		argv = append(argv, "-sU")
		if ports == "" {
			argv = append(argv, "--top-ports", UDPTopPorts)
		}
		// -sV on the few that answer. A UDP port with no service
		// behind the number is the same dead end as a TCP one.
		argv = append(argv, "-sV")
	default:
		// No technique named: the behaviour from before this existed.
		if str(args, "profile") == "quick" {
			argv = append(argv, "-T4")
			// -F and -p are mutually exclusive: nmap refuses the pair
			// rather than preferring one, exits 1, and writes an XML
			// file containing a successful-looking run of zero hosts.
			// Only ask for the fast list when no explicit ports were
			// given.
			if ports == "" {
				argv = append(argv, "-F")
			}
		}
		// -sV on BOTH paths, including `quick`.
		//
		// It used to be the else-branch only, so the quick profile
		// reported which ports were open and nothing whatever about
		// them. On the production estate that was 993 of 1,997 nmap
		// runs: the Services view held 2,033 rows carrying 11
		// versions and 49 banners between them, and every SSH service
		// on the estate had a blank product despite SSH announcing
		// itself in its first packet.
		//
		// It is still the cheap profile. -F limits the sweep to
		// nmap's hundred commonest ports and -sV then probes only the
		// ones that ANSWERED, which on a typical host is one or two.
		// A port scan that cannot say what is listening is most of
		// the cost of one that can and a fraction of the value.
		argv = append(argv, "-sV")
		// SYN only when we can actually do it. Asking for -sS without
		// raw sockets makes nmap fall back to a connect scan silently:
		// a different scan, louder on the wire, still labelled -sS in
		// the report.
		if rawSockets && !namesTCPScan(extraArgs(args)) {
			argv = append(argv, "-sS")
		}
	}
	extra := extraArgs(args)
	// Aggressive: what the standing orders ask of a new host (`-sV -O
	// -A`). -A is -O -sV -sC --traceroute; -O is said outright as well
	// so the command line reads as what was asked for.
	//
	// OS detection and traceroute both need raw sockets. Without them
	// nmap does not degrade -- it prints "TCP/IP fingerprinting (for OS
	// scan) requires root privileges. QUITTING!" and exits 1, so the
	// whole scan, ports and all, is lost to the one part it could not
	// do. Unprivileged, the only piece of -A that still runs is -sC,
	// and runNmap says in the summary that the OS was not looked at.
	//
	// Not on a UDP task: the server never asks, and OS detection needs
	// an open TCP port to fingerprint against, which -sU does not find.
	//
	// Never in the `none` or `banner` scripts modes: -A carries -sC, and
	// -sC is the `default` category the operator just said must not run.
	// buildNmapArgv refuses the combination outright; this guard is what
	// keeps nmapArgv itself from adding it should it ever be called
	// without that check.
	mode := nmapScriptsModeOrDefault(args)
	if nmapAggressive(args) && str(args, "technique") != "udp" &&
		mode == ScriptsCurated {
		if rawSockets {
			for _, f := range []string{"-O", "-A"} {
				if !hasFlag(argv, f) && !hasFlag(extra, f) {
					argv = append(argv, f)
				}
			}
		} else if !hasFlag(extra, "-sC", "-A") {
			argv = append(argv, "-sC")
		}
	}
	// Scripts, whenever version detection is on.
	//
	// -sV asks what is listening; the script engine is what turns
	// that answer into something the rest of Oddjob can act on.
	// `pop3-capabilities` on 995 settles that the port is POP3S and
	// not, as the web classifier had been assuming of every TLS
	// port, an https server -- and the importer already stores every
	// script's output per service, so the evidence lands where it is
	// needed without a second scan.
	//
	// Only when the caller has not chosen their own set: a task that
	// says `--script ssl-cert` means that script, and nmap takes the
	// LAST --script on the line, so appending ours would silently
	// replace theirs.
	//
	// `-A` and `-sC` are NOT a choice of scripts in that sense. They
	// add the `default` category, and nmap ADDS categories from -sC to
	// whatever --script names rather than one replacing the other --
	// only a second --script overrides the first. So an aggressive
	// scan keeps the curated set as well; suppressing it would have
	// made the "more thorough" scan drop ssl-enum-ciphers, vuln and
	// the rest. -A implies -sV, so it also counts as version detection.
	//
	// Which set rides with -sV is the task's `scripts` mode (#558):
	//
	//   curated  NSEScripts, as above -- the default, and what every
	//            task meant before the mode existed
	//   none     no --script at all
	//   banner   `--script banner` and nothing else
	//
	// The mode chooses WHICH set, never WHETHER: a syn or connect scan
	// with no -sV runs no scripts in any mode, so `banner` cannot make a
	// scan touch more than the curated default would have.
	//
	// `none` and `banner` exist for rules of engagement that say
	// "version / banner only: no vuln scripts, no login attempts". The
	// curated set carries `vuln`, `mysql-empty-password` and
	// `ms-sql-empty-password`, and before the mode a plain version scan
	// ran all of them with nothing on the API, the MCP docs or the UI
	// saying so. In those modes nothing from NSEScripts is ever added
	// back, whatever else the task says.
	ownScripts := nseEnabled(extra)
	versioned := hasFlag(argv, "-sV", "-A") || hasFlag(extra, "-sV", "-A")
	if !scriptsChosen(extra) && versioned {
		switch mode {
		case ScriptsCurated:
			argv = append(argv, "--script", NSEScripts)
		case ScriptsBanner:
			argv = append(argv, "--script", "banner")
		}
	}
	// The User-Agent only reaches the wire through nmap's http NSE
	// scripts. Adding `--script-args` to a scan running no scripts
	// would be a flag on every command line that changes nothing, so
	// it is added only when something will read it -- which now
	// includes the set selected just above, not only a caller's.
	//
	// Skipped entirely when the caller set their own `--script-args`.
	// nmap takes the last occurrence and silently discards the
	// earlier one, so appending ours would quietly drop whatever
	// they wrote.
	//
	// Not in `banner` mode either. `banner` reads a service's first
	// bytes over a plain connection and sends no HTTP, so nothing would
	// read the argument -- and an operator checking the recorded command
	// line against a banner-only constraint should see exactly
	// `--script banner` and nothing that looks like more.
	if mode == ScriptsCurated && (ownScripts || hasFlag(argv, "--script")) &&
		!hasFlag(extra, "--script-args") {
		argv = append(argv, nmapUserAgent(args)...)
	}
	argv = append(argv, extra...)
	return append(argv, tg...)
}

// splitNmapFamilies separates IPv6 literals and IPv6 ranges, which need
// `nmap -6`, from everything else -- IPv4 literals, IPv4 ranges and
// names, which nmap resolves over IPv4 by default.
func splitNmapFamilies(tg []string) (v4, v6 []string) {
	for _, t := range tg {
		h := strings.Trim(strings.TrimSpace(t), "[]")
		if p, err := netip.ParsePrefix(h); err == nil {
			if p.Addr().Is6() && !p.Addr().Is4In6() {
				v6 = append(v6, h)
				continue
			}
		} else if a, err := netip.ParseAddr(h); err == nil &&
			a.Is6() && !a.Is4In6() {
			v6 = append(v6, h)
			continue
		}
		v4 = append(v4, t)
	}
	return v4, v6
}

// mergeNmapXML folds the <host> records of a second nmap XML document
// into the first, before its <runstats>, so two runs (one per address
// family) import as one scan. With no first document the second is the
// whole answer; with no second there is nothing to add.
func mergeNmapXML(first, second string) string {
	if strings.TrimSpace(first) == "" {
		return second
	}
	var hosts strings.Builder
	rest := second
	for {
		i := strings.Index(rest, "<host ")
		j := strings.Index(rest, "<host>")
		if i < 0 || (j >= 0 && j < i) {
			i = j
		}
		if i < 0 {
			break
		}
		end := strings.Index(rest[i:], "</host>")
		if end < 0 {
			break
		}
		hosts.WriteString(rest[i : i+end+len("</host>")])
		hosts.WriteString("\n")
		rest = rest[i+end+len("</host>"):]
	}
	if hosts.Len() == 0 {
		return first
	}
	at := strings.LastIndex(first, "<runstats>")
	if at < 0 {
		at = strings.LastIndex(first, "</nmaprun>")
	}
	if at < 0 {
		return first + hosts.String()
	}
	return first[:at] + hosts.String() + first[at:]
}

// NSEScripts is the script selection that rides with -sV.
//
// `default` is what -sC runs: the service-identifying scripts, which
// is the category that answers "what protocol is this really" --
// pop3-capabilities, imap-capabilities, smtp-commands, ssh2-enum-algos,
// ftp-syst, mysql-info, rdp-ntlm-info and the rest. Oddjob's importer
// keeps each script's output against the service it ran on, so these
// are what make a service record say more than a port number.
//
// `safe` adds the scripts nmap itself warrants as non-intrusive: they
// do not crash services, do not use significant resources and are not
// designed to be noticed. Cheap breadth.
//
// `ssl-cert` is named although `default` and `safe` both already
// include it. It is the single highest-value script on this
// engagement -- a certificate names every host it is valid for, and
// on a real estate that is the richest source of hostnames there is,
// frequently the only evidence that an address serves something we
// have no name for. Naming it means a future edit to the categories
// cannot drop it silently.
//
// `vuln` is the one to think about before changing. These are
// checks for known vulnerabilities, and nmap does not promise they
// are safe -- some probe for the bug rather than inferring it from a
// banner. On this engagement that is authorised ("full authority to
// test anything in scope"), and it is the category that turns a
// version string into a finding. Two things follow that are NOT
// handled here and are the operator's to watch: appliances are
// supposed to get low-volume fingerprinting only, and a scan with
// `vuln` on is materially slower -- the queue was already moving at
// roughly seven nmap tasks an hour.
//
// `ssl-enum-ciphers` has to be named because it is in NEITHER
// `default` nor `safe` -- nmap files it under `discovery, intrusive`
// -- so until it was named here, Oddjob could say which hosts spoke
// TLS and nothing whatever about whether that TLS was any good. No
// cipher list, no protocol versions, no grade. That was the largest
// genuine gap in the scanning phase.
//
// It costs time: the script offers each cipher suite in turn and a
// host with several ports speaking TLS adds real seconds. It is
// still the cheapest TLS analysis available, because the alternative
// is another binary in the image and another task kind to budget.
//
// `smb-security-mode` and `smb2-security-mode` are likewise named.
// Both ARE in `default`, so they already ran -- naming them is the
// same insurance `ssl-cert` gets, because what they report (SMB
// signing not required, which is what makes a relay attack work) is
// now read as a finding rather than filed as inventory, and a
// category edit must not be able to remove it quietly.
//
// `smb-enum-shares`, `mysql-empty-password` and
// `ms-sql-empty-password` are all `intrusive` and none of them is in
// a category above. Each answers a question with one unambiguous
// answer and no interpretation: what is shared, and whether the
// database admits an empty password. On an internal engagement
// those are usually the first three things anybody wants to know,
// and nothing in Oddjob could answer them.
//
// The empty-password pair ARE authentication attempts. One each,
// against `root` and anonymous -- not a brute force and no lockout
// risk -- but they are the reason this whole set sits under
// `state_changing` in app/roe.py, and an engagement whose ceiling is
// `read_only` refuses the nmap task that would run them.
//
// # What is deliberately NOT here
//
// `smb-enum-users` and `ldap-search` both work and both are
// standard. They are left out because of what they RETURN: a list of
// an organisation's usernames, or a dump of its directory. That is
// somebody's personal data arriving in a database that is backed up,
// searched and exported into reports, to answer a question nobody
// asked yet. An operator who needs them can pass `--script` on a
// single task.
//
// `http-enum` and `http-config-backup` duplicate what the gobuster
// task already does, more slowly and with a worse wordlist.
//
// `snmp-brute` and the other `brute` scripts are credential
// guessing. They belong behind a decision about lockout policy, not
// in the set that rides along with every version scan.
//
// Each addition costs scan time, which is the real budget here: the
// queue was already moving at roughly seven nmap tasks an hour.
// # The protocols that are not HTTP
//
// Four more named, each checked against nmap's own `categories`
// field rather than assumed -- which corrected two guesses: both
// `snmp-processes` and `snmp-win32-software` turn out to be
// `default, safe` and were already running, needing a reader rather
// than a place on this line.
//
// `smtp-open-relay` is the one that was most wrong. Oddjob has had
// a judge for its output since the NSE work landed and the script
// is `discovery, intrusive, external` -- in none of the categories
// above -- so the judge could never once have fired. A reader with
// nothing to read is the same bug as data with no reader, seen from
// the other side.
//
// What it does, because `external` deserves saying: MAIL FROM and
// RCPT TO, sixteen combinations, and never DATA. No message is
// delivered even when the relay IS open. The envelope names nmap's
// default test domain, which will appear in the client's mail logs.
//
// `dns-zone-transfer` is AXFR, which is the oldest finding in DNS
// and is still there often enough to be worth one request.
//
// `ntp-monlist` is the amplification check: a server answering it
// is a server somebody else can point at a victim. `discovery,
// intrusive`, so it was not running either.
//
// `ssh-auth-methods` reports what the server will accept. `none` is
// a critical finding and nothing else here could see it.
//
// Not added: `snmp-win32-users`, for the same reason
// `smb-enum-users` is not -- it returns an organisation's usernames
// into a database that is backed up, searched and exported, to
// answer a question nobody has asked yet. And nothing for SOAP:
// nmap has no SOAP script worth the name, and web services are
// nuclei's job.
const NSEScripts = "default,safe,vuln,ssl-cert,ssl-enum-ciphers," +
	"smb-security-mode,smb2-security-mode,smb-enum-shares," +
	"mysql-empty-password,ms-sql-empty-password," +
	"smtp-open-relay,dns-zone-transfer,ntp-monlist,ssh-auth-methods"

// explainExec turns an EPERM from exec into the sentence that
// actually helps.
//
// `fork/exec /usr/bin/nmap: operation not permitted` says nothing
// about capabilities, and the obvious readings are all wrong: the
// process is root, the file is 0755, AppArmor and seccomp are off,
// and every other binary in the image execs. It cost an afternoon.
//
// The cause is that the nmap PACKAGE ships the binary with file
// capabilities, and the kernel refuses to exec a file whose
// capabilities it cannot grant from the bounding set. Drop
// CAP_NET_BIND_SERVICE -- which no reasonable person adds to a
// scanner's cap list, because nothing here binds a low port -- and
// nmap stops being executable at all.
//
// Matched on the message rather than on errno because what reaches
// here is already a formatted string: the exec happens inside
// os/exec and the typed error is wrapped by the time a Result is
// built.
func explainExec(detail string) string {
	d := strings.ToLower(detail)
	if !strings.Contains(d, "operation not permitted") ||
		!strings.Contains(d, "exec") {
		return detail
	}
	return detail + " — this is almost always a FILE CAPABILITY on the " +
		"binary, not a file mode: the package ships nmap with " +
		"cap_net_bind_service among others, and the kernel will not exec " +
		"a file whose capabilities are outside the container's bounding " +
		"set. Add --cap-add=NET_BIND_SERVICE (it is not for binding a " +
		"port; it is for being allowed to run the binary at all). Being " +
		"root does not help, and neither does disabling AppArmor or " +
		"seccomp."
}

// UDPTopPorts is how many of nmap's commonest UDP ports a `udp` task
// sweeps when the caller names none.
//
// A hundred. It was twenty -- DNS, DHCP, TFTP, NTP, NetBIOS, SNMP, SMB,
// IKE, syslog, RIP, IPP, SSDP and SQL Server browse -- which left out
// services that do turn up on an external estate and that nothing else
// here looks for: IPMI (623), mDNS (5353), OpenVPN (1194), RADIUS
// (1812/1813), NAT-T (4500), SIP (5060), memcached, NFS and the
// portmapper. The kitchen sink's `full` profile is the thorough option
// by definition, and twenty was not.
//
// Still a top list and not a sweep. A full -sU is both ruinously slow
// and mostly noise (see the `udp` branch of nmapArgv for the 42,890
// open|filtered rows), and nothing about that changed. A hundred stays
// bounded because nmap rate-limits UDP against the target's ICMP
// port-unreachable replies -- most hosts allow about one a second --
// and retransmits to the silent ports in parallel rather than one at a
// time, so the pass costs roughly minutes per host, not hours.
//
// The server keeps the same number for its UI preview and docs (see
// frontend/src/components/ghostTasking.ts, UDP_TOP_PORTS); change both.
const UDPTopPorts = "100"

// The values of an nmap task's `scripts` argument (#558). The server
// keeps the same list in backend/app/nmapscripts.py and refuses a bad
// value before it queues; the agent checks again because it is the
// thing that actually puts packets on the client's network.
const (
	ScriptsCurated = "curated"
	ScriptsNone    = "none"
	ScriptsBanner  = "banner"
)

// nmapScriptsMode reads the task's `scripts` argument. Absent or blank
// is `curated`, which is what a task from a server that predates the
// argument means. An unrecognised value is an error rather than a
// fallback to curated: a typo in "banner" must not quietly run `vuln`.
func nmapScriptsMode(args map[string]any) (string, error) {
	switch m := strings.ToLower(str(args, "scripts")); m {
	case "":
		return ScriptsCurated, nil
	case ScriptsCurated, ScriptsNone, ScriptsBanner:
		return m, nil
	default:
		return "", fmt.Errorf("unknown scripts mode %q: one of %s, %s, %s",
			m, ScriptsCurated, ScriptsNone, ScriptsBanner)
	}
}

// nmapScriptsModeOrDefault is nmapScriptsMode for nmapArgv, which has no
// error to return. An unrecognised mode is treated as `none` -- the
// most restrictive answer, never the curated set -- and
// buildNmapArgv refuses it before nmapArgv is reached anyway.
func nmapScriptsModeOrDefault(args map[string]any) string {
	m, err := nmapScriptsMode(args)
	if err != nil {
		return ScriptsNone
	}
	return m
}

// enablesScripts reports whether one nmap argument turns the script
// engine on, or names scripts to run.
//
// Wider than nseEnabled on purpose, because this one is a gate and
// that one only decides whether a User-Agent is worth sending. nmap
// parses its options with getopt_long_only, so `-script banner` is as
// good as `--script banner`; and it accepts the -s scan types run
// together, so `-sCV` -- a common way of writing "-sC -sV" -- turns
// on the `default` category just as `-sC` does.
func enablesScripts(a string) bool {
	if a == "-A" || a == "--A" {
		return true
	}
	name := strings.TrimLeft(a, "-")
	if name != a && (name == "script" || strings.HasPrefix(name, "script=")) {
		return true
	}
	// -s followed by scan-type letters only: -sC, -sCV, -sVC, -sSCV.
	if strings.HasPrefix(a, "-s") && !strings.HasPrefix(a, "--") && len(a) > 2 {
		letters := a[2:]
		allLetters := true
		for _, r := range letters {
			if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
				allLetters = false
				break
			}
		}
		if allLetters && strings.ContainsRune(letters, 'C') {
			return true
		}
	}
	return false
}

// nmapScriptsRefusal says why this task cannot run under its scripts
// mode, or nil.
//
// In `none` and `banner` the operator has said which scripts may run,
// so anything else that would select scripts is a contradiction, and
// a contradiction is refused rather than resolved -- either way of
// resolving it silently breaks one of the two instructions:
//
//   - `aggressive`: -A is -sC, the `default` category;
//   - an `extra` naming --script, -sC (alone or run together, -sCV)
//     or -A. Merging it would put back exactly what the mode exists to
//     keep off the wire; dropping it would run a scan other than the
//     one the command line was written for.
//
// The server refuses the same combinations before it queues (see
// backend/app/nmapscripts.py), so on a current server this only fires
// for a task that reached the agent some other way. It is checked here
// anyway because the agent is what runs nmap.
func nmapScriptsRefusal(args map[string]any) error {
	mode, err := nmapScriptsMode(args)
	if err != nil {
		return err
	}
	if mode == ScriptsCurated {
		return nil
	}
	if nmapAggressive(args) {
		return fmt.Errorf("scripts=%s cannot be combined with aggressive: "+
			"-A runs nmap's default scripts", mode)
	}
	for _, a := range extraArgs(args) {
		if enablesScripts(a) {
			return fmt.Errorf("scripts=%s refuses %q in extra: it would run "+
				"scripts the mode excludes; use scripts=curated to choose "+
				"your own", mode, a)
		}
	}
	return nil
}

// buildNmapArgv is nmapArgv behind the scripts-mode check, and is what
// runNmap calls. Kept as a wrapper so the many argv tests can go on
// asserting on nmapArgv directly.
func buildNmapArgv(args map[string]any, outPath string, tg []string,
	rawSockets bool) ([]string, error) {
	if err := nmapScriptsRefusal(args); err != nil {
		return nil, err
	}
	return nmapArgv(args, outPath, tg, rawSockets), nil
}

// nmapAggressive reports whether the task asked for `-O -A` on top of
// the version scan. The standing orders set it on every TCP scan of a
// new host; a ghost built before it existed ignores the key.
func nmapAggressive(args map[string]any) bool {
	return boolOr(args, "aggressive", false)
}

// scriptsChosen reports whether the caller named their own scripts --
// an explicit `--script`, which replaces ours because nmap honours only
// the last one. `-A`/`-sC` do not count: they combine with --script.
func scriptsChosen(extra []string) bool {
	return hasFlag(extra, "--script")
}

// nseEnabled reports whether these arguments turn the script engine
// on at all. `-A` implies `-sC`, which is why it counts. This decides
// whether a User-Agent is worth sending, NOT whether the caller chose
// the scripts -- that is scriptsChosen.
func nseEnabled(extra []string) bool {
	for _, a := range extra {
		if a == "-A" || a == "-sC" || a == "--script" ||
			strings.HasPrefix(a, "--script=") {
			return true
		}
	}
	return false
}

// namesTCPScan reports whether `extra` already picks a TCP scan type.
// nmap takes exactly one, so the runner's own -sS must then stay out.
func namesTCPScan(extra []string) bool {
	// Bundled too: "-sTV" is a connect scan with version detection.
	for i, a := range extra {
		if a == "-s" && i+1 < len(extra) { // nmap also takes "-s T"
			a += extra[i+1]
		}
		if tcpScanFlag.MatchString(a) {
			return true
		}
	}
	return false
}

var tcpScanFlag = regexp.MustCompile(`^-s[A-Za-z]*[STAWMNFXI][A-Za-z]*$`)

// hasFlag reports whether any of `flags` appears in `extra`, bare or
// as `--flag=value`. Variadic because tools spell the same option two
// ways -- nuclei takes both `-c` and `-concurrency` -- and checking
// only one of them means an operator who wrote the long form gets
// silently overridden.
func hasFlag(extra []string, flags ...string) bool {
	for _, a := range extra {
		for _, flag := range flags {
			if a == flag || strings.HasPrefix(a, flag+"=") {
				return true
			}
		}
	}
	return false
}

// needsRawSockets reports whether this task cannot run unprivileged.
//
// Only -sS. -sT is the ordinary connect() syscall and -sV is probing
// over normal connections on top of whatever discovery ran, so an
// unprivileged agent can do both -- and, under Oddjob's ordering,
// therefore produces STRONGER coverage than a privileged one running
// the default -sS.
func needsRawSockets(args map[string]any) bool {
	// -sU is as privileged as -sS: nmap has to build the datagrams
	// and read the ICMP unreachables that are the whole signal. An
	// unprivileged -sU does not quietly downgrade to something
	// weaker, it fails -- so refusing here gives the server a chance
	// to hand the task to an agent that can run it, instead of
	// burning three attempts on one that cannot.
	t := str(args, "technique")
	return t == "syn" || t == "udp"
}

// --------------------------------------------------------------- nmap
func runNmap(ctx context.Context, args map[string]any, workDir string) Result {
	tg := targets(args)
	if len(tg) == 0 {
		return failed("nmap needs `targets`")
	}
	if err := checkPorts(str(args, "ports")); err != nil {
		return failed("nmap: %v", err)
	}
	// Before anything else that could start a scan: a contradiction in
	// the scripts mode is the operator's to resolve, not ours.
	if err := nmapScriptsRefusal(args); err != nil {
		return failed("nmap: %v", err)
	}
	if tools.Path("nmap") == "" {
		return failed("nmap is not installed on this agent")
	}
	// An explicit -sS this agent cannot perform is refused rather than
	// quietly downgraded. nmap would run a connect scan instead and
	// report success, and Oddjob would record syn coverage for a scan
	// that never happened -- which suppresses the real one for good.
	if needsRawSockets(args) {
		if ok, advice := tools.RawSocketCapable(); !ok {
			return failed("a -sS scan needs raw sockets: %s", advice)
		}
	}
	path, cleanup, err := outFile(workDir, "nmap", "xml")
	if err != nil {
		return failed("staging output: %v", err)
	}
	defer cleanup()

	raw, _ := tools.RawSocketCapable()

	// nmap scans ONE address family per run: an IPv6 literal without
	// -6 is refused ("Error: you must use -6 to scan IPv6"), and with
	// -6 every IPv4 target is. So the targets are split, each family
	// gets its own run, and the second run's hosts are folded into the
	// first's XML -- the importer sees one scan, as it would have if
	// nmap could do both at once. Names stay in the IPv4 run unless they
	// have only IPv6 addresses.
	v4, v6 := splitNmapFamilies(tg)
	// A name with only an IPv6 address fails to resolve in the IPv4 run.
	only6, both := nameFamilies(ctx, v4)
	if len(only6) > 0 {
		v4 = slices.DeleteFunc(v4, func(t string) bool { return slices.Contains(only6, t) })
		v6 = append(v6, only6...)
	}
	type leg struct {
		targets []string
		ipv6    bool
	}
	legs := []leg{}
	if len(v4) > 0 {
		legs = append(legs, leg{v4, false})
	}
	if len(v6) > 0 {
		legs = append(legs, leg{v6, true})
	}
	var r execResult
	var xml string
	for i, l := range legs {
		out := path
		if i > 0 {
			out = path + ".v6"
		}
		argv, aerr := buildNmapArgv(args, out, l.targets, raw)
		if aerr != nil {
			return failed("nmap: %v", aerr)
		}
		if l.ipv6 {
			argv = append([]string{"-6"}, argv...)
		}
		rr := runCmd(ctx, timeout(args, nmapBudget(args)), "nmap", argv...)
		x := readOut(out)
		if i == 0 {
			r, xml = rr, x
			continue
		}
		_ = os.Remove(out)
		xml = mergeNmapXML(xml, x)
		// Either leg failing fails the task: half a scan reported as
		// done is "we looked and found nothing" for the half that
		// never ran.
		if rr.code != 0 || rr.err != nil {
			// The first leg's time limit still happened, and the server
			// queues what is left on the strength of it.
			if r.timedOut && !rr.cancelled && rr.killed == nil {
				rr.timedOut, rr.err = true, r.err
			}
			r = rr
		} else {
			r.stderr += rr.stderr
		}
	}

	// nmap exits 0 for a scan that ran, even when nothing was up.
	// Non-zero means it did not run — a bad flag, a refused target, a
	// permission problem. Reporting that as `done` turns "we never
	// looked" into "we looked and found nothing", which is the one
	// mistake that makes a coverage report actively misleading.
	if r.code != 0 || r.err != nil {
		detail := firstLine(r.stderr)
		// The timeout outranks whatever nmap last warned about: the server
		// reads it to queue what is left.
		if r.killed != nil || r.timedOut || (detail == "" && r.err != nil) {
			detail = r.err.Error()
		}
		return Result{Status: "failed", Output: xml, Stderr: tail(r.stderr, 4000),
			ExitCode: r.code,
			Error:    fmt.Sprintf("nmap did not complete: %s", explainExec(detail))}
	}
	priv, advice := tools.RawSocketCapable()
	sum := fmt.Sprintf("nmap over %d target(s)", len(tg))
	if len(v6) > 0 {
		sum += fmt.Sprintf(" (%d over IPv6)", len(v6))
	}
	if v := ipv6State.Load(); len(both) > 0 && (v == nil || v.OK) {
		// Without working IPv6 the guard in ipv6.go has said it already.
		sum += fmt.Sprintf(" — %s: the IPv6 side of %d name(s), scanned over IPv4 only; "+
			"scan their IPv6 addresses to cover it: %s", noIPv6Mark, len(both), someOf(both))
	}
	if !priv {
		sum += " — unprivileged, connect scan: " + advice
	}
	if note := aggressiveNote(args, priv); note != "" {
		sum += " — " + note
	}
	// Said in the summary as well as visible in the XML's command line,
	// so an operator checking a banner-only engagement does not have to
	// open the scan file to see which scripts ran.
	if m := nmapScriptsModeOrDefault(args); m != ScriptsCurated {
		sum += " — scripts: " + m
	}
	return Result{Status: "done", Output: xml, Stderr: tail(r.stderr, 4000),
		Summary: sum, ExitCode: r.code}
}

// aggressiveNote says what an aggressive scan could not do, so a host
// with no OS recorded reads as "not looked at", not "could not tell".
func aggressiveNote(args map[string]any, raw bool) string {
	if !nmapAggressive(args) || raw || str(args, "technique") == "udp" {
		return ""
	}
	return "aggressive scan without root: OS detection and traceroute " +
		"skipped (-O needs raw sockets); ran -sV -sC only"
}

// nmapBudget is the default wall-clock limit for one nmap run. OS
// detection adds probe rounds per host, so an aggressive scan gets an
// hour more than the two a plain one has always had. A server-set
// `timeout_seconds` still wins.
func nmapBudget(args map[string]any) time.Duration {
	if nmapAggressive(args) {
		return 3 * time.Hour
	}
	return 2 * time.Hour
}

// ------------------------------------------------------------ masscan

// resolveMasscanTargets turns a list of subjects into the IP addresses and
// CIDR ranges that masscan actually accepts. Masscan has its own TCP/IP
// stack and does no DNS: a hostname on its command line is an "unknown
// command-line parameter", which is how every masscan task queued from a
// name in the SCAN NEW RANGES dialog used to die. IPs and CIDRs pass
// through untouched; names are resolved here, on the agent, where the
// resolver the engagement trusts is running. A name that resolves to
// nothing is reported rather than dropped: silently scanning one fewer
// target than was asked for is a coverage gap that reads as "no ports".
func resolveMasscanTargets(ctx context.Context, tg []string) ([]string, []string) {
	resolved := make([]string, 0, len(tg))
	unresolved := make([]string, 0)
	seen := map[string]struct{}{}
	for _, t := range tg {
		t = strings.Trim(t, "[]")
		// Already an IP literal or a CIDR: masscan takes it as-is.
		if net.ParseIP(t) != nil || strings.Contains(t, "/") {
			if _, ok := seen[t]; !ok {
				seen[t] = struct{}{}
				resolved = append(resolved, t)
			}
			continue
		}
		// A hostname: resolve it. Both A and AAAA: a name with only an
		// AAAA record is still a target.
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, t)
		if err != nil || len(ips) == 0 {
			unresolved = append(unresolved, t)
			continue
		}
		for _, ip := range ips {
			lit := ip.String()
			if _, ok := seen[lit]; !ok {
				seen[lit] = struct{}{}
				resolved = append(resolved, lit)
			}
		}
	}
	return resolved, unresolved
}

func runMasscan(ctx context.Context, args map[string]any, workDir string) Result {
	tg := targets(args)
	if len(tg) == 0 {
		return failed("masscan needs `targets`")
	}
	if err := checkPorts(str(args, "ports")); err != nil {
		return failed("masscan: %v", err)
	}
	if tools.Path("masscan") == "" {
		return failed("masscan is not installed on this agent")
	}
	if ok, advice := tools.RawSocketCapable(); !ok {
		// masscan does not degrade; it builds its own packets or it
		// does nothing. Refusing beats a confusing crash.
		return failed("masscan needs raw sockets: %s", advice)
	}
	ports := str(args, "ports")
	if ports == "" {
		ports = "80,443,8080,8443"
	}
	rate := str(args, "rate")
	if rate == "" {
		rate = "1000"
	}

	// Masscan takes IPs and CIDRs only. Names are resolved here; the
	// ones that do not resolve are said in the result rather than
	// silently dropped.
	ipTargets, unresolved := resolveMasscanTargets(ctx, tg)
	if len(ipTargets) == 0 {
		return failed("masscan: no targets resolved to an address (%s)",
			strings.Join(tg, ", "))
	}
	note := ""
	if len(unresolved) > 0 {
		note = fmt.Sprintf(" (unresolved: %s)", strings.Join(unresolved, ", "))
	}
	// masscan needs an IPv6 source address and router MAC given by hand,
	// and without them reports nothing. The built-in connect scan does
	// the IPv6 addresses instead.
	ipTargets, v6 := splitNmapFamilies(ipTargets)
	var six v6Sweep
	if len(v6) > 0 {
		six = sweep6(ctx, args, v6, ports, rate)
		note += six.note
		if len(ipTargets) == 0 {
			if six.untested {
				return failed("masscan:%s", six.note)
			}
			return Result{Status: "done", Output: six.xml(""),
				Summary: fmt.Sprintf("masscan task with IPv6 addresses only%s", six.note)}
		}
	}

	path, cleanup, err := outFile(workDir, "masscan", "xml")
	if err != nil {
		return failed("staging output: %v", err)
	}
	defer cleanup()

	argv := []string{"-oX", path, "-p", ports, "--rate", rate}
	argv = append(argv, extraArgs(args)...)
	argv = append(argv, ipTargets...)

	r := runCmd(ctx, timeout(args, 4*time.Hour), "masscan", argv...)
	xml := readOut(path)
	// Same reasoning as nmap: a scan that did not run is not a scan
	// that found nothing.
	if r.code != 0 || r.err != nil {
		detail := firstLine(r.stderr)
		if r.killed != nil || (detail == "" && r.err != nil) {
			detail = r.err.Error()
		}
		return Result{Status: "failed", Output: six.xml(xml), Stderr: tail(r.stderr, 4000),
			ExitCode: r.code,
			Error:    fmt.Sprintf("masscan did not complete: %s", detail)}
	}
	return Result{Status: "done", Output: six.xml(xml), Stderr: tail(r.stderr, 4000),
		Summary: fmt.Sprintf("masscan %s at %s/s over %d address(es)%s",
			ports, rate, len(ipTargets), note), ExitCode: r.code}
}

// -------------------------------------------------------------- amass
// The implementation moved to amass.go, which drives the v4 library in
// process instead of shelling out to whatever binary the host had. The
// task contract is unchanged: one domain, `mode`, and a JSON result of
// names under that zone.
func runAmass(ctx context.Context, args map[string]any, workDir string) Result {
	return runAmassLib(ctx, args, workDir)
}

// -------------------------------------------------------------- nuclei

// Parallelism reports how many tasks this agent may run at once.
//
// A scanner sizing itself has to know it is sharing the host: three
// nuclei each sized as though they owned the box is exactly how a
// shared-core e2-micro reached a load average of 26 and dropped out
// of the fleet. Set by the agent once it has measured; 1 until then,
// which is the safe direction to be wrong in.
var Parallelism = func() int { return 1 }

// Where ghost/Dockerfile puts the nuclei template corpus.
//
// An override exists because an agent installed by hand -- `go
// install`, brew, choco -- has no image and therefore no bundled
// templates, and should be able to point at wherever it put them.
//
// Read per call rather than once at init: the environment is a
// runtime fact (an operator can set GHOST_NUCLEI_TEMPLATES in the
// agent's unit file without rebuilding), and tests need to redirect
// it with t.Setenv between cases.
func nucleiTemplates() string {
	return envOr("GHOST_NUCLEI_TEMPLATES", "/opt/nuclei-templates")
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// nucleiArgv builds the command line and reports how it was paced.
//
// Split out of runNuclei for the same reason nmapArgv is: the flags
// are the part worth asserting on, and asserting on them through a
// subprocess means a test that can only check what a stub happened
// to echo back. The first version of the pacing test did exactly
// that and could not tell "the operator's flag won" from "nothing
// was computed".
func nucleiArgv(ctx context.Context, tg []string,
	args map[string]any, path string) ([]string, string) {
	// `-irr` puts the request and the response in the JSONL.
	//
	// Without it nuclei says a template matched and not what was sent
	// or what came back, which makes a finding something to take on
	// trust rather than something to show. Medium-and-above findings
	// need a runnable proof; the exchange is where that starts.
	argv := []string{"-jsonl", "-o", path, "-silent", "-duc", "-irr"}
	// The templates, from the image rather than from $HOME.
	//
	// `-duc` above disables the update check, which also disables the
	// first-run install -- so without this nuclei has no templates at
	// all and exits 1 saying so. That is how 193 CVE scans came back
	// "done, 0 findings" against a live estate having sent nothing.
	// Named explicitly so the failure, if the path is ever wrong, is
	// a missing directory rather than a silent fallback to an empty
	// default.
	tmplDir := nucleiTemplates()
	if _, err := os.Stat(tmplDir); err == nil {
		argv = append(argv, "-t", tmplDir)
	}
	argv = append(argv, headerArgs(args)...)
	argv = append(argv, extraHeaderArgs(args)...)
	for _, t := range tg {
		argv = append(argv, "-u", t)
	}
	extra := extraArgs(args)
	argv = append(argv, extra...)
	// Sized against THIS host, right now.
	//
	// nuclei's defaults are `-c 25` and `-rl 150` per process, which
	// is a reasonable guess for a workstation and flattens a
	// shared-core cloud instance. The agent is the only side that can
	// know which it is -- Oddjob knows the engagement's appetite, not
	// whether the scanner is a 32-core server or a quarter of a vCPU
	// -- so the number comes from cores, free memory and what the CPU
	// is doing at this moment.
	//
	// An operator who names either flag wins outright, PER FLAG: a
	// person who has looked at the box should not have to argue with
	// a heuristic, and overriding one should not silently discard the
	// other.
	paced := ""
	if p := capacity.Pace(ctx, Parallelism()); p.Concurrency > 0 {
		if !hasFlag(extra, "-c", "-concurrency") {
			argv = append(argv, "-c", strconv.Itoa(p.Concurrency))
		}
		if !hasFlag(extra, "-rl", "-rate-limit") {
			argv = append(argv, "-rl", strconv.Itoa(p.RateLimit))
		}
		paced = "; paced to " + p.Reason
	}
	return argv, paced
}

// templateDiagnosis turns a bare "no templates provided for scan" into
// something an operator can act on without SSHing to the agent.
//
// The failure is a state of THIS host -- where the binary lives, which
// template directory it was pointed at (and by what), whether that
// directory exists, and how many templates are in it -- so only the
// agent can report it. The message travels home in the task's error
// field, which is exactly where an operator looks when a scan says
// "did not run".
func templateDiagnosis() string {
	var b strings.Builder
	b.WriteString("; diagnosis: ")
	if p := tools.Path("nuclei"); p != "" {
		b.WriteString("nuclei at " + p)
	} else {
		b.WriteString("nuclei NOT on PATH")
	}
	tmplDir := nucleiTemplates()
	if v := os.Getenv("GHOST_NUCLEI_TEMPLATES"); v != "" {
		b.WriteString(", templates dir from GHOST_NUCLEI_TEMPLATES=" + v)
	} else {
		b.WriteString(", templates dir is the built-in " + tmplDir)
	}
	if _, err := os.Stat(tmplDir); err == nil {
		n := countYaml(tmplDir)
		if n > 0 {
			fmt.Fprintf(&b, ", %d yaml files there -- the directory exists; check that it holds the corpus nuclei wants", n)
		} else {
			b.WriteString(", but it contains no yaml files -- an empty or half-fetched template directory")
		}
	} else if os.IsNotExist(err) {
		b.WriteString("; the directory does not exist on this host -- a hand-installed agent has no baked templates, point GHOST_NUCLEI_TEMPLATES at a real corpus")
	} else {
		fmt.Fprintf(&b, "; %v", err)
	}
	return b.String()
}

// countYaml counts *.yaml files under dir. A template corpus is
// thousands of small files, so a full walk is cheap enough for an
// error path that runs once per failed task. The walk's error is
// assigned to _ on purpose: a directory that vanished between the
// Stat and the walk still yields whatever it counted, and the
// diagnosis has already said the directory exists.
func countYaml(dir string) int {
	n := 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".yaml") {
			n++
		}
		return nil
	})
	return n
}

// nucleiDiagnosis is the templates diagnosis when the failure could be
// about templates, and nothing otherwise -- see wantsTemplateDiagnosis.
func nucleiDiagnosis(r execResult) string {
	if !wantsTemplateDiagnosis(r) {
		return ""
	}
	return templateDiagnosis()
}

// killedPartWay is a scanner that was killed after it had already
// written some findings. Failed, not done: "done" would say the whole
// template set was run and the rest of the estate is clean, and the
// templates it never reached say nothing of the kind. The output rides
// along so what it did find is kept on the task (and can be imported
// by hand), and the failure is retried like any other kill.
func killedPartWay(kind string, r execResult, out string) Result {
	return Result{Status: "failed", Output: out, Stderr: tail(r.stderr, 4000),
		ExitCode: r.code,
		Error: fmt.Sprintf("%s did not finish (%s) after writing %d finding(s); "+
			"the partial output is kept on the task", kind, exitDesc(r),
			countLines(out))}
}

func runNuclei(ctx context.Context, args map[string]any, workDir string) Result {
	tg := targets(args)
	if len(tg) == 0 {
		return failed("nuclei needs `targets`")
	}
	if tools.Path("nuclei") == "" {
		return failed("nuclei is not installed on this agent")
	}
	path, cleanup, err := outFile(workDir, "nuclei", "jsonl")
	if err != nil {
		return failed("staging output: %v", err)
	}
	defer cleanup()
	// `-irr` puts the request and the response in the JSONL.
	//
	// Without it nuclei says a template matched and not what was sent
	// or what came back, which makes a finding something to take on
	// trust rather than something to show. Medium-and-above findings
	// need a runnable proof; the exchange is where that starts.
	argv, paced := nucleiArgv(ctx, tg, args, path)
	r := runCmd(ctx, timeout(args, 2*time.Hour), "nuclei", argv...)
	out := readOut(path)
	// A scanner that could not start has not examined anything.
	//
	// nuclei exits 0 whether or not it matched, so a non-zero code
	// means it did not run -- no templates, a bad flag, a target it
	// would not accept. Reporting that as `done` with zero findings
	// says "we looked and the estate is clean", which is a statement
	// about a client that nothing here is entitled to make. The
	// operator gets "this did not run" instead, and the URL stays
	// eligible to be tasked again.
	if r.code != 0 && out == "" {
		return failed("nuclei did not run (%s): %s%s",
			exitDesc(r), tail(r.stderr, 400), nucleiDiagnosis(r))
	}
	// Killed part-way: what it wrote is real, but the templates it never
	// reached were not run, so this is not a finished scan -- see
	// killedPartWay.
	if r.killed != nil {
		return killedPartWay("nuclei", r, out)
	}
	return Result{Status: "done", Output: out, Stderr: tail(r.stderr, 4000),
		// The pacing rides in the summary rather than a log line.
		// This package does not log, and the ghost's global logger
		// is not dependable anyway -- katana kills it on first use.
		// An operator looking at a slow scan needs to see what it
		// was told to do, where they are already looking.
		Summary: fmt.Sprintf("nuclei over %d target(s), %d finding(s)%s",
			len(tg), countLines(out), paced),
		ExitCode: r.code}
}

// runNucleiDAST runs nuclei in DAST (fuzzing) mode.
//
// nuclei is run as a BINARY here, not a library — the `nuclei` runner
// shells out to the installed binary (go install / brew / choco), so DAST
// is simply the binary's own `-dast` flag rather than a library call. The
// flag enables the fuzzing templates, which take a URL (ideally with
// parameters), mutate those parameters and send attack payloads — SQLi,
// XSS, SSTI, command injection and the like. That is an ACTIVE, injecting
// technique, which is why app/roe.py classifies `nuclei_dast` as
// state_changing and the scope gate and ROE ceiling both apply to it.
//
// Everything else is exactly the nuclei runner: same argv builder, same
// pacing, same "exit non-zero with no output means it did not run, so do
// not report a client clean" rule. The result imports as `nuclei`.
// nucleiDASTArgv is nucleiArgv plus `-dast`. Split out so a test can
// assert the fuzzing flag is present exactly once — added unless the
// caller already put it in `extra`, so a task that spells it out is not
// handed the flag twice.
func nucleiDASTArgv(ctx context.Context, tg []string,
	args map[string]any, path string) ([]string, string) {
	argv, paced := nucleiArgv(ctx, tg, args, path)
	if !hasFlag(extraArgs(args), "-dast") {
		argv = append(argv, "-dast")
	}
	return argv, paced
}

func runNucleiDAST(ctx context.Context, args map[string]any, workDir string) Result {
	tg := targets(args)
	if len(tg) == 0 {
		return failed("nuclei_dast needs `targets`")
	}
	if tools.Path("nuclei") == "" {
		return failed("nuclei is not installed on this agent")
	}
	path, cleanup, err := outFile(workDir, "nuclei", "jsonl")
	if err != nil {
		return failed("staging output: %v", err)
	}
	defer cleanup()
	argv, paced := nucleiDASTArgv(ctx, tg, args, path)
	r := runCmd(ctx, timeout(args, 2*time.Hour), "nuclei", argv...)
	out := readOut(path)
	// As in runNuclei: nuclei exits 0 whether or not it matched, so a
	// non-zero code with no output means it did not run — not that the
	// estate is clean. The URL stays eligible to be tasked again.
	if r.code != 0 && out == "" {
		return failed("nuclei_dast did not run (%s): %s%s",
			exitDesc(r), tail(r.stderr, 400), nucleiDiagnosis(r))
	}
	if r.killed != nil {
		return killedPartWay("nuclei_dast", r, out)
	}
	return Result{Status: "done", Output: out, Stderr: tail(r.stderr, 4000),
		Summary: fmt.Sprintf("nuclei -dast over %d target(s), %d finding(s)%s",
			len(tg), countLines(out), paced),
		ExitCode: r.code}
}

// runHTTPX lives in httpx.go: httpx is linked in, not shelled out to.

// ------------------------------------------------------------- lookups
func runNSLookup(ctx context.Context, args map[string]any, _ string) Result {
	qs := subjects(args, "queries", "query", "names", "name")
	if len(qs) == 0 {
		return failed("nslookup needs `targets` (or `query`/`queries`)")
	}
	out := make([]*recon.Lookup, 0, len(qs))
	resolved := 0
	for _, q := range qs {
		l := recon.NSLookup(ctx, q)
		if l.Error == "" {
			resolved++
		}
		out = append(out, l)
	}
	return Result{Status: "done", Output: recon.JSON(out),
		Summary: fmt.Sprintf("resolved %d of %d", resolved, len(qs))}
}

func runReverseIP(ctx context.Context, args map[string]any, _ string) Result {
	ips := subjects(args, "ips", "ip", "addresses", "address")
	if len(ips) == 0 {
		return failed("reverse_ip needs `targets` (or `ip`/`ips`)")
	}
	// Names the project already holds, for forward confirmation. DNS
	// cannot be asked "what points here"; it can only be asked
	// "where does this name point", so the only honest way to answer
	// the first question with DNS alone is to try the names we know.
	// Deliberately NOT subjects(): that folds in `targets`, which for
	// this task kind IS the list of addresses. Resolving an address
	// forward returns itself, and an address has dots in it, so every
	// IP would have been confirmed as its own "domain".
	candidates := append(list(args, "candidates"), list(args, "known_names")...)
	// Resolved once for the whole batch, not once per address: the
	// first cut did the latter and turned 1,500 names over 2,661
	// addresses into four million queries.
	index := recon.BuildNameIndex(ctx, candidates)

	out := make([]*recon.ReverseIP, 0, len(ips))
	total, partial := 0, false
	for _, ip := range ips {
		r := recon.ReverseIPLookup(ctx, ip, index)
		total += len(r.Domains)
		partial = partial || r.Partial
		out = append(out, r)
	}
	sum := fmt.Sprintf("%d domain(s) across %d address(es)", total, len(ips))
	if partial {
		sum += " — at least one source did not answer, so this is a floor"
	}
	return Result{Status: "done", Output: recon.JSON(out), Summary: sum}
}

// ------------------------------------------------------------ install
func runInstall(ctx context.Context, args map[string]any, _ string) Result {
	want := list(args, "tools")
	if len(want) == 0 {
		return failed("install needs a `tools` list")
	}
	reports := tools.Ensure(ctx, want, tools.Privileged())
	ok, bad := 0, 0
	for _, r := range reports {
		if r.Action == "failed" || r.Action == "unavailable" {
			bad++
		} else {
			ok++
		}
	}
	status := "done"
	if ok == 0 {
		status = "failed"
	}
	return Result{
		Status:  status,
		Output:  recon.JSON(reports),
		Summary: fmt.Sprintf("%d ready, %d could not be installed", ok, bad),
	}
}

// --------------------------------------------------------------- util
// hostnamesUnder keeps the lines that are actually names in the zone.
//
// Two filters, and the second is the one that matters: a line has to
// LOOK like a hostname, and it has to be under the domain we asked
// about. Tools print banners, counts, timings and apologies, and
// anything that survives this ends up in somebody's inventory as a
// host they will later try to scan.
func hostnamesUnder(lines []string, domain string) []string {
	domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
	seen := map[string]bool{}
	var out []string
	for _, l := range lines {
		n := strings.ToLower(strings.Trim(strings.TrimSpace(l), "."))
		// amass -nocolor still emits "name (FQDN) --> record --> value"
		// for some sources; the name is the first field.
		if i := strings.IndexAny(n, " \t"); i > 0 {
			n = n[:i]
		}
		if n == "" || !isHostname(n) {
			continue
		}
		if domain != "" && n != domain &&
			!strings.HasSuffix(n, "."+domain) {
			// A neighbouring zone is somebody else's estate. Dropped
			// here rather than relied on being refused later.
			continue
		}
		// Deduplicated AFTER normalising, not before: uniqueLines sees
		// raw text, so WWW.EXAMPLE.COM and www.example.com reach here
		// as two lines and would be counted as two names.
		if seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

// isHostname is deliberately strict: letters, digits, hyphen and dot,
// at least one dot, no leading or trailing separator, labels within
// length. Anything looser lets a sentence through.
func isHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

func countLines(s string) int {
	n := 0
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// firstLine is what a person needs: tools put the actual reason on
// line one and a paragraph of usage after it.
func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i > 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n:]
}

func firstExisting(paths ...string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// Decode turns the server's JSON args into a map.
func Decode(raw json.RawMessage) map[string]any {
	m := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	return m
}

// ---------------------------------------------------------- code analysis
// Source code scanners: clone a repo (or scan a path), run the tool,
// ship the native output home. The backend has an importer for each
// format (SARIF for semgrep/osv, native JSON for trufflehog).

// strOr reads a string arg with a default.
func strOr(args map[string]any, key, def string) string {
	if v, ok := args[key].(string); ok && v != "" {
		return v
	}
	return def
}

// cloneRepo clones a git repository into workDir and returns the local path.
// Shallow by default (depth 1); full history when depth is 0.
func cloneRepo(ctx context.Context, url, branch, workDir string, depth int) (string, error) {
	// A URL beginning with "-" would be read by git as an OPTION, and
	// `--upload-pack=<cmd>` / `-u <cmd>` run a program of the caller's
	// choosing. The `--` below already ends option parsing; refusing
	// it here as well says why instead of failing inside git.
	if strings.HasPrefix(url, "-") || strings.HasPrefix(branch, "-") {
		return "", fmt.Errorf("refusing repo url/branch that starts with '-'")
	}
	dir := filepath.Join(workDir, "repo")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("mkdir: %w", err)
	}
	var argv []string
	if depth > 0 {
		argv = append(argv, "--depth", strconv.Itoa(depth))
	}
	if branch != "" && branch != "main" && branch != "master" {
		argv = append(argv, "--branch", branch)
	}
	argv = append(argv, "--single-branch", "--", url, ".")
	// "git" is a literal and there is no shell; the url and branch are
	// task arguments, kept out of option position by the check above
	// and the `--`. Same trust model as runCmd -- see the note there.
	cmd := exec.CommandContext(ctx, "git", argv...) //nolint:gosec // G204: see above
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git clone: %w: %s", err, tail(string(out), 400))
	}
	return dir, nil
}

func runSemgrep(ctx context.Context, args map[string]any, workDir string) Result {
	repoURL := strOr(args, "repo_url", "")
	if repoURL == "" {
		tg := subjects(args, "target")
		if len(tg) > 0 {
			repoURL = tg[0]
		}
	}
	if repoURL == "" {
		return failed("semgrep needs `repo_url` or `target`")
	}
	if tools.Path("semgrep") == "" {
		return failed("semgrep is not installed on this agent")
	}
	branch := strOr(args, "branch", "")
	config := strOr(args, "config", "auto")
	depth := intOr(args, "depth", 1)

	dir, err := cloneRepo(ctx, repoURL, branch, workDir, depth)
	if err != nil {
		return failed("clone: %v", err)
	}

	outPath := filepath.Join(workDir, "semgrep.sarif")
	argv := []string{"scan", "--sarif", "--output", outPath, "--config", config, dir}
	r := runCmd(ctx, timeout(args, 2*time.Hour), "semgrep", argv...)
	out := readOut(outPath)
	if r.code != 0 && out == "" {
		return failed("semgrep did not run (%s): %s", exitDesc(r), tail(r.stderr, 400))
	}
	n := countLines(out)
	return Result{Status: "done", Output: out, Stderr: tail(r.stderr, 4000),
		Summary:  fmt.Sprintf("semgrep on %s: %d line(s) of SARIF", repoURL, n),
		ExitCode: r.code}
}

func runTrufflehog(ctx context.Context, args map[string]any, workDir string) Result {
	repoURL := strOr(args, "repo_url", "")
	if repoURL == "" {
		tg := subjects(args, "target")
		if len(tg) > 0 {
			repoURL = tg[0]
		}
	}
	if repoURL == "" {
		return failed("trufflehog needs `repo_url` or `target`")
	}
	if tools.Path("trufflehog") == "" {
		return failed("trufflehog is not installed on this agent")
	}
	branch := strOr(args, "branch", "")
	fullHistory := boolOr(args, "full_history", false)
	depth := intOr(args, "depth", 1)
	if fullHistory {
		depth = 0
	}

	dir, err := cloneRepo(ctx, repoURL, branch, workDir, depth)
	if err != nil {
		return failed("clone: %v", err)
	}

	outPath := filepath.Join(workDir, "trufflehog.json")
	// Scan the local directory with full git history when requested.
	var argv []string
	if fullHistory {
		argv = append(argv, "git", "--json", "--fail", "--no-update", "--only-verified", dir)
	} else {
		argv = append(argv, "filesystem", "--json", "--fail", "--no-update", dir)
	}
	r := runCmd(ctx, timeout(args, 2*time.Hour), "trufflehog", argv...)
	out := readOut(outPath)
	if out == "" {
		// Trufflehog writes to stdout when no output file is set.
		out = r.stdout
	}
	if r.code != 0 && out == "" {
		return failed("trufflehog did not run (%s): %s", exitDesc(r), tail(r.stderr, 400))
	}
	n := countLines(out)
	return Result{Status: "done", Output: out, Stderr: tail(r.stderr, 4000),
		Summary:  fmt.Sprintf("trufflehog on %s: %d line(s)", repoURL, n),
		ExitCode: r.code}
}

func runOSV(ctx context.Context, args map[string]any, workDir string) Result {
	repoURL := strOr(args, "repo_url", "")
	if repoURL == "" {
		tg := subjects(args, "target")
		if len(tg) > 0 {
			repoURL = tg[0]
		}
	}
	if repoURL == "" {
		return failed("osv needs `repo_url` or `target`")
	}
	if tools.Path("osv-scanner") == "" {
		return failed("osv-scanner is not installed on this agent")
	}
	branch := strOr(args, "branch", "")
	depth := intOr(args, "depth", 1)

	dir, err := cloneRepo(ctx, repoURL, branch, workDir, depth)
	if err != nil {
		return failed("clone: %v", err)
	}

	outPath := filepath.Join(workDir, "osv.sarif")
	argv := []string{"scan", "--format", "sarif", "--output", outPath, dir}
	r := runCmd(ctx, timeout(args, 2*time.Hour), "osv-scanner", argv...)
	out := readOut(outPath)
	if r.code != 0 && out == "" {
		return failed("osv-scanner did not run (%s): %s", exitDesc(r), tail(r.stderr, 400))
	}
	n := countLines(out)
	return Result{Status: "done", Output: out, Stderr: tail(r.stderr, 4000),
		Summary:  fmt.Sprintf("osv-scanner on %s: %d line(s) of SARIF", repoURL, n),
		ExitCode: r.code}
}

var _ = filepath.Join
