package tasks

import (
	"context"
	_ "embed"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/OJ/gobuster/v3/libgobuster"

	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// Content discovery, in this process.
//
// It used to shell out to a `gobuster` binary and read a wordlist off
// the host, which meant two ways to fail before a single request was
// sent: no binary, or no wordlist. Both were common. An agent dropped
// onto a host inside a client's network has whatever that host has,
// and "install dirb first" is not something the agent can do for
// itself from in there.
//
// # The embedded wordlist
//
// SecLists' `Discovery/Web-Content/common.txt`, 4,751 entries,
// embedded verbatim. MIT licensed, which this repository's Apache-2.0
// can carry with the notice kept -- see LICENSE-THIRD-PARTY.
//
// dirb's list of the same name is the other obvious candidate and is
// GPLv2. Taking that one would be a licence problem for every
// downstream user of a public Apache-2.0 repository, which is why it
// is not here.
//
// A wordlist on the host still wins when one is named or found: it
// may be longer, and somebody chose it for this engagement. The
// embedded one is a floor, so that an agent on a host with nothing
// installed still does something useful rather than reporting a
// clean zero.

//go:embed wordlists/common.txt
var builtinWordlist string

// wordlistPath returns a file for gobuster to read, and whether it is
// the built-in one.
//
// libgobuster takes a PATH rather than a reader, and its only
// alternative is "-" for stdin, which would mean swapping os.Stdin
// out from under a process that runs several tasks at once. Writing
// the embedded list to the task's own work directory is less clever
// and cannot race.
func wordlistPath(args map[string]any, workDir string) (string, bool, error) {
	base, builtin, err := baseWordlist(args, workDir)
	if err != nil {
		return "", false, err
	}
	extra := stringsArg(args, "extra_words")
	if len(extra) == 0 {
		return base, builtin, nil
	}
	// The project's own paths, APPENDED. Never substituted: an
	// operator adding three paths means "also these", and reading it
	// as "only these" would quietly turn a 4,751-entry sweep into a
	// three-request one that still reports as content discovery.
	merged, err := appendWords(base, extra, workDir)
	if err != nil {
		return "", false, err
	}
	return merged, builtin, nil
}

// appendWords writes base + extra to a new file, without duplicates.
//
// Deduplicated against the base list rather than blindly concatenated:
// a project whose extra paths overlap SecLists would otherwise request
// each twice, which is wasted traffic at a client and makes the found
// list repeat itself.
func appendWords(base string, extra []string, workDir string) (string, error) {
	b, err := os.ReadFile(base) // #nosec G304 -- a path this package chose
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", base, err)
	}
	seen := make(map[string]struct{}, 8192)
	for _, line := range strings.Split(string(b), "\n") {
		if w := strings.TrimSpace(line); w != "" {
			seen[w] = struct{}{}
		}
	}
	var add []string
	for _, w := range extra {
		w = strings.TrimSpace(strings.TrimPrefix(w, "/"))
		if w == "" {
			continue
		}
		if _, dup := seen[w]; dup {
			continue
		}
		seen[w] = struct{}{}
		add = append(add, w)
	}
	if len(add) == 0 {
		return base, nil
	}
	// Inside the task's own work directory, under a constant name.
	// `workDir` is chosen by the agent for this task, never by the
	// server or the target, and the filename is a literal -- so there
	// is nothing here for a traversal to come from.
	out := filepath.Join(workDir, "gobuster-wordlist.txt")
	body := string(b)
	if !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	body += strings.Join(add, "\n") + "\n"
	// #nosec G703 -- see the note on `out` above
	if err := os.WriteFile(out, []byte(body), 0o600); err != nil {
		return "", fmt.Errorf("staging the merged wordlist: %w", err)
	}
	return out, nil
}

// stringsArg reads a list of strings from task args. JSON gives
// []any, and a caller constructing args in Go gives []string.
func stringsArg(args map[string]any, key string) []string {
	switch v := args[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func baseWordlist(args map[string]any, workDir string) (string, bool, error) {
	if w := str(args, "wordlist"); w != "" {
		if _, err := os.Stat(w); err != nil {
			return "", false, fmt.Errorf("wordlist %s: %w", w, err)
		}
		return w, false, nil
	}
	// A list the host happens to have is better than the built-in one:
	// it is longer, and somebody chose it for this engagement.
	if p := firstExisting(
		"/usr/share/seclists/Discovery/Web-Content/common.txt",
		"/usr/share/dirb/wordlists/common.txt",
		"/usr/share/wordlists/dirb/common.txt",
		"/opt/homebrew/share/dirb/wordlists/common.txt",
	); p != "" {
		return p, false, nil
	}
	p := filepath.Join(workDir, "gobuster-builtin.txt")
	if err := os.WriteFile(p, []byte(builtinWordlist), 0o600); err != nil {
		return "", false, fmt.Errorf("staging the built-in wordlist: %w", err)
	}
	return p, true, nil
}

// runGobuster walks a site's paths.
func runGobuster(ctx context.Context, args map[string]any, workDir string) Result {
	us := subjects(args, "url", "urls")
	if len(us) == 0 {
		return failed("gobuster needs `targets` (or `url`)")
	}
	if len(us) > 1 {
		return failed(
			"gobuster takes one url per task; got %d — queue one task each",
			len(us))
	}
	url := strings.TrimRight(us[0], "/")

	list, builtin, err := wordlistPath(args, workDir)
	if err != nil {
		return failed("%v", err)
	}

	parsed, err := neturl.Parse(url)
	if err != nil || parsed.Host == "" {
		return failed("%q is not a usable url", url)
	}
	extensions := extensionList(args)
	cl := siteClient(args, true)
	delay := time.Duration(intArg(args, "delay_ms", 0)) * time.Millisecond
	threads := intArg(args, "threads", 10)
	g := &guard{
		// Everything except 404. The interesting answers are the unexpected
		// ones: a 401 or a 403 on /admin says it exists, and gobuster's own
		// default list of 200,204,301,302,307 hides exactly those.
		absent:  func(status int) bool { return status == http.StatusNotFound },
		delay:   delay,
		threads: threads,
		fetch: func(ctx context.Context, name string) (*answer, error) {
			name = strings.TrimPrefix(name, "/")
			u := *parsed
			u.Path = strings.TrimSuffix(u.Path, "/") + "/" + name
			a, err := ask(ctx, cl, args, u, "")
			if err != nil {
				return nil, err
			}
			a.name, a.full, a.stem = name, name, stemOf(name)
			return a, nil
		},
	}

	which := list
	kind := map[bool]string{true: "built-in", false: "host"}[builtin]
	if builtin {
		which = "built-in (SecLists common.txt)"
	}
	// `found` stays: it is the shape the summary and any older reader
	// expect, and dropping it would strand results already delivered.
	out := map[string]any{"url": url, "wordlist": which,
		"found": []string{}, "hits": []hit{}}
	notTested := func(why string) Result {
		out["not_found_filter"] = g.report()
		out["not_tested"] = why
		return Result{Status: "done", Output: recon.JSON(out),
			Summary: "gobuster: " + url + " could not be tested",
			Error:   notTestedMark + why}
	}

	root, err := g.probe(ctx, "")
	if err != nil {
		return failed("gobuster: unable to connect to %s: %v", url, plainError(err))
	}
	forms := []string{"/"}
	sample := extensions
	if len(sample) == 0 {
		sample = commonExtensions(list, 3)
	}
	for _, e := range sample[:min(maxExtensions, len(sample))] {
		forms = append(forms, "."+e)
	}
	why, err := g.calibrate(ctx, forms)
	if err != nil {
		return failed("gobuster: %v", plainError(err))
	}
	if why != "" {
		return notTested(why)
	}
	// The front page answering as a nonexistent one does is ordinary for a
	// single-page app or an API, whose other paths still differ. It settles
	// the matter only for the answers no path is served behind.
	var blank *missRule
	if !g.absent(root.status) {
		blank = g.known(root)
	}
	if blank != nil && refusesAll(root) {
		return notTested(fmt.Sprintf("every path, the front page included, "+
			"gets the same answer (%s)", blank))
	}

	total, stderr, runErr := (&sweep{name: "directory enumeration",
		extensions: extensions, guard: g}).run(ctx, &libgobuster.Options{
		Threads: threads, Wordlist: list, NoProgress: true, Quiet: true,
		Delay: delay})
	if blank != nil && runErr == nil && ctx.Err() == nil && g.stopped == nil &&
		g.filtered > 0 && g.filtered == g.answered {
		return notTested(fmt.Sprintf("all %d paths tried, and the front page, "+
			"got the same answer as one that does not exist (%s)",
			g.answered, blank))
	}

	// Structured, not gobuster's formatted line: "show me the 403s" has to be
	// a question the inventory can answer.
	paths := make([]string, 0, len(g.hits))
	hits := make([]hit, 0, len(g.hits))
	for _, r := range g.hits {
		p := strings.TrimSpace(r.name)
		if p == "" {
			continue
		}
		hits = append(hits, hit{Path: p, Status: r.status, Size: r.size,
			Method: "GET", Server: r.header.Get("Server"),
			ContentType: r.header.Get("Content-Type"),
			Redirect:    r.header.Get("Location")})
		paths = append(paths, p)
	}
	sort.Strings(paths)
	sort.Slice(hits, func(i, j int) bool { return hits[i].Path < hits[j].Path })

	// Each discovered path gets ONE follow-up fetch so the Web view's
	// packet pane has an exchange to draw. gobuster reports the status
	// and size but never the bytes; without this the row's packet is
	// empty. Bounded by `capture_limit` so a catch-all host answering
	// every word cannot turn one task into thousands of requests. Not
	// after an early stop: the site now answers everything alike, so what
	// it would send back is not what was found.
	if g.stopped == nil {
		captureHits(ctx, hits, parsed, args)
	}

	if runErr != nil && len(paths) == 0 {
		return failed("gobuster: %v", runErr)
	}

	out["found"], out["hits"] = paths, hits
	if len(g.rules) > 0 || g.stopped != nil {
		out["not_found_filter"] = g.report()
	}
	res := Result{
		Status: "done",
		Stderr: tail(strings.Join(stderr, "\n"), 4000),
		Summary: fmt.Sprintf("gobuster: %d path(s) on %s, %s wordlist%s",
			len(paths), url, kind, g.left()),
	}
	if g.stopped != nil {
		res.Error = g.partly(total, len(paths), "paths")
		out["stopped_early"] = res.Error
	}
	res.Output = recon.JSON(out)
	return res
}

// refusesAll says this answer means no path at all is served here: another
// host does it, a password comes first, or the server is not coping.
func refusesAll(a *answer) bool {
	return a.target != "" && !a.followed || a.status >= 500 ||
		a.status == http.StatusUnauthorized ||
		a.status == http.StatusTooManyRequests
}

// stemOf is a path without its extension or trailing slash, which is how a
// page often names what it could not find.
func stemOf(name string) string {
	name = strings.TrimSuffix(name, "/")
	if i := strings.LastIndexByte(name, '.'); i > strings.LastIndexByte(name, '/')+1 {
		return name[:i]
	}
	return name
}

// extensionList reads the task's extensions in the order given, which is the
// order they are sampled in.
func extensionList(args map[string]any) []string {
	var out []string
	for _, e := range strings.Split(str(args, "extensions"), ",") {
		e = strings.TrimPrefix(strings.TrimSpace(e), ".")
		if e != "" && !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

// hit is one path content discovery found, and what the server said
// about it.
//
// The status is the whole point: a 200 and a 403 on /admin are
// different findings, and the second is often the more interesting
// one. It was being rendered into a string and lost.
type hit struct {
	Path        string `json:"path"`
	Method      string `json:"method,omitempty"`
	Status      int    `json:"status,omitempty"`
	Size        int64  `json:"size,omitempty"`
	Server      string `json:"server,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Redirect    string `json:"redirect,omitempty"`

	// The captured exchange, base64 so an arbitrary response body (a
	// gzip, a PNG) survives JSON intact rather than being mangled into
	// U+FFFD by the marshaller -- the same reasoning, and the same
	// shape, as replay's `raw_b64`/`response_b64`. The importer decodes
	// these into the `request`/`response` columns the packet endpoint
	// reads. Empty when the follow-up fetch failed or was over the cap;
	// the row is still kept, with the status gobuster already recorded.
	RequestB64  string `json:"request_b64,omitempty"`
	ResponseB64 string `json:"response_b64,omitempty"`
	// Set when the response was cut at the cap, so the viewer does not
	// present a truncated body as the whole exchange.
	Truncated bool `json:"truncated,omitempty"`
}

// gobusterRespCap bounds how much of each follow-up response is kept,
// matching the backend's RESP_CAP (importers/burphistory.py). The
// stored column is tens of kilobytes anyway, and a ghost runs on hosts
// as small as 458 MB -- reading a hostile multi-megabyte body into
// memory 500 times over is exactly what this prevents.
const gobusterRespCap = 48 * 1024

// captureHits enriches each discovered path with its real HTTP
// exchange, fetched from inside the client's estate.
//
// # Why a second request
//
// libgobuster makes the discovery request with its own internal client
// and does not surface the raw bytes, so there is nothing to tee. The
// enrichment is one more request per hit, with the verb gobuster used,
// reusing replay's `sendRaw` -- the engagement's established raw-capture
// primitive -- so the bytes stored are the server's actual request line,
// header casing and framing, not a re-rendering of parsed fields.
//
// # Same stance as replay
//
//   - TLS validation off: certificates inside a client's estate are
//     routinely self-signed or expired, as gobuster's own discovery
//     request already assumes.
//   - Redirects are NOT followed. The first response is the evidence;
//     its status and any Location are captured as-is. Auto-following
//     would turn one authorised request into a chain of them.
//   - The task's own discovery credentials are sent but redacted out of
//     the STORED request (katana's redactAuth), so the datastore does
//     not accumulate the engagement's Cookie/Authorization on every row.
//
// # Bounded
//
// Only the first `capture_limit` hits are fetched (default 500). Every
// hit here is already a keeper -- gobuster blacklists 404, so the result
// channel never carried one -- so there is no status to re-check; the
// only question is how many to spend a request on.
func captureHits(ctx context.Context, hits []hit, parsed *neturl.URL, args map[string]any) {
	// An explicit off switch: content discovery still runs and reports
	// its paths and statuses, it just does not spend a second request
	// enriching each one. `intArg` folds 0 into its default, so a count
	// of zero cannot express "none" -- this flag is how an operator does.
	if !boolArg(args, "capture", true) {
		return
	}
	limit := intArg(args, "capture_limit", 500)
	if limit <= 0 {
		return
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	host := parsed.Hostname()
	port := 0
	if p := parsed.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	if port == 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	ua := userAgent(args)
	cookies := str(args, "cookies")
	user := str(args, "username")
	pass := str(args, "password")
	timeout := time.Duration(intArg(args, "timeout_s", 10)) * time.Second

	for i := range hits {
		if i >= limit {
			break
		}
		// A ghost told to stop mid-task stops here too, rather than
		// working through the rest of the list against a client's host.
		if ctx.Err() != nil {
			return
		}
		method := hits[i].Method
		if method == "" {
			method = http.MethodGet
		}
		raw := rawRequest(method, host, port, scheme, hits[i].Path, ua, cookies, user, pass)
		_, body, _, err := sendRaw(ctx, rawDest{
			host: host, port: port, tls: scheme == "https", sni: host,
			// Off on purpose, as above; the whole engagement's tooling
			// talks to self-signed certificates.
			verify:  false,
			timeout: timeout, cap: gobusterRespCap,
		}, raw)
		if err != nil {
			// The path was discovered but the enrichment fetch did not
			// land (the host now refusing, a timeout). Leave the bytes
			// empty rather than invent them; gobuster's status stands.
			continue
		}
		hits[i].RequestB64 = base64.StdEncoding.EncodeToString(
			[]byte(redactAuth(string(raw))))
		hits[i].ResponseB64 = base64.StdEncoding.EncodeToString(body)
		hits[i].Truncated = len(body) >= gobusterRespCap
	}
}

// rawRequest builds the bytes of one HTTP/1.1 request for a discovered
// path. The verb is gobuster's, so a future non-GET discovery captures
// the method it actually used. `Connection: close` because sendRaw reads
// exactly one response off the socket and does not reuse it.
func rawRequest(method, host string, port int, scheme, path, ua, cookies, user, pass string) []byte {
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	// The Host header carries the port only when it is not the scheme's
	// default, matching what a browser sends.
	hostHdr := host
	if (scheme == "https" && port != 443) || (scheme == "http" && port != 80) {
		hostHdr = net.JoinHostPort(host, strconv.Itoa(port))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, path)
	fmt.Fprintf(&b, "Host: %s\r\n", hostHdr)
	if ua != "" {
		fmt.Fprintf(&b, "User-Agent: %s\r\n", ua)
	}
	if cookies != "" {
		fmt.Fprintf(&b, "Cookie: %s\r\n", cookies)
	}
	// Authenticated discovery, when the task carries credentials -- the
	// same username/password gobuster's own requests used. Redacted out
	// of the stored copy by captureHits.
	if user != "" || pass != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		fmt.Fprintf(&b, "Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("Accept: */*\r\n")
	b.WriteString("Connection: close\r\n\r\n")
	return []byte(b.String())
}
