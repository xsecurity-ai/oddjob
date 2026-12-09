package tasks

import (
	"context"
	_ "embed"
	"fmt"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/OJ/gobuster/v3/gobusterdir"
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
	// A lead re-run (the server's app/leads.py): ONLY the words the
	// project learned since this origin was last swept. Here, and not
	// a merge with the base list, because sending the 4,751 words this
	// origin already answered is the full re-run the server went out
	// of its way not to ask for.
	if boolArg(args, "lead_words_only", false) {
		return leadOnlyWordlist(stringsArg(args, "lead_words"), workDir)
	}
	base, builtin, err := baseWordlist(args, workDir)
	if err != nil {
		return "", false, err
	}
	extra := append(stringsArg(args, "extra_words"), stringsArg(args, "lead_words")...)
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

// leadOnlyWordlist writes just the given words, cleaned and
// deduplicated, to the task's own work directory.
//
// The same cleaning as appendWords, plus refusing anything that could
// step outside the origin the task names: gobuster joins the word onto
// the URL, so a word is a path under it and nothing else.
func leadOnlyWordlist(words []string, workDir string) (string, bool, error) {
	seen := map[string]struct{}{}
	var keep []string
	for _, w := range words {
		w = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(w), "/"))
		if w == "" || strings.Contains(w, "..") || strings.Contains(w, "://") ||
			strings.ContainsAny(w, " \t\r\n?#") {
			continue
		}
		if _, dup := seen[w]; dup {
			continue
		}
		seen[w] = struct{}{}
		keep = append(keep, w)
	}
	if len(keep) == 0 {
		return "", false, fmt.Errorf("lead_words_only with no usable lead_words")
	}
	// #nosec G703 -- constant name in the agent's own work directory
	out := filepath.Join(workDir, "gobuster-leads.txt")
	if err := os.WriteFile(out, []byte(strings.Join(keep, "\n")+"\n"), 0o600); err != nil {
		return "", false, fmt.Errorf("staging the lead words: %w", err)
	}
	return out, false, nil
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

	global := &libgobuster.Options{
		Threads:    intArg(args, "threads", 10),
		Wordlist:   list,
		NoProgress: true,
		Quiet:      true,
		Delay:      time.Duration(intArg(args, "delay_ms", 0)) * time.Millisecond,
	}
	parsed, err := neturl.Parse(url)
	if err != nil || parsed.Host == "" {
		return failed("%q is not a usable url", url)
	}
	ua := userAgent(args)
	// Set through the embedded structs by name rather than as promoted
	// fields: promoted fields in a struct literal need go1.27 and this
	// module is go1.26.
	// Started from the library's own initialiser, which allocates the
	// parsed Sets. Building the struct literally leaves them nil and
	// gobuster refuses with "StatusCodes and StatusCodesBlacklist are
	// both not set" -- it checks the SET, not the string.
	dirOpts := gobusterdir.NewOptions()
	*dirOpts = gobusterdir.OptionsDir{
		StatusCodesParsed:          dirOpts.StatusCodesParsed,
		StatusCodesBlacklistParsed: dirOpts.StatusCodesBlacklistParsed,
		ExtensionsParsed:           dirOpts.ExtensionsParsed,
		ExcludeLengthParsed:        dirOpts.ExcludeLengthParsed,
		HTTPOptions: libgobuster.HTTPOptions{
			BasicHTTPOptions: libgobuster.BasicHTTPOptions{
				UserAgent: ua,
				Timeout:   time.Duration(intArg(args, "timeout_s", 10)) * time.Second,
				// A client's estate, not a lab. Certificates inside an
				// internal network are routinely self-signed or expired,
				// and refusing them means discovering nothing on the
				// hosts most worth looking at.
				NoTLSValidation: true,
			},
			URL:            parsed,
			FollowRedirect: true,
			Method:         http.MethodGet,
			// Authenticated discovery, when the task carries credentials.
			// Empty strings leave gobuster's own defaults alone.
			Username: str(args, "username"),
			Password: str(args, "password"),
			Cookies:  str(args, "cookies"),
		},
		Extensions: str(args, "extensions"),
		// Everything except 404. A blacklist rather than an allowlist
		// because the interesting answers are the unexpected ones: a 401
		// or a 403 on /admin says it exists, and gobuster's own default
		// allowlist of 200,204,301,302,307 hides exactly those.
		StatusCodesBlacklist: "404",
	}
	black, err := libgobuster.ParseCommaSeparatedInt(dirOpts.StatusCodesBlacklist)
	if err != nil {
		return failed("status blacklist: %v", err)
	}
	dirOpts.StatusCodesBlacklistParsed = black
	if dirOpts.Extensions != "" {
		ext, err := libgobuster.ParseExtensions(dirOpts.Extensions)
		if err != nil {
			return failed("extensions: %v", err)
		}
		dirOpts.ExtensionsParsed = ext
	}

	logger := libgobuster.NewLogger(false)
	plugin, err := gobusterdir.New(global, dirOpts, logger)
	if err != nil {
		return failed("gobuster setup: %v", err)
	}
	g, err := libgobuster.NewGobuster(global, plugin, logger)
	if err != nil {
		return failed("gobuster setup: %v", err)
	}

	// Drained in the background. The channels are unbuffered, so a
	// reader that is not running blocks the scan rather than merely
	// losing output.
	// Structured, not the formatted line. `ResultToString` renders
	// "/admin (Status: 200) [Size: 1234]" and that is what used to be
	// stored -- the status and the size were present, as prose, in a
	// text blob nothing could query. The Web view's Status column was
	// empty for every path content discovery found, and "show me the
	// 403s" was not a question the inventory could answer.
	found := make(chan gobusterdir.Result, 256)
	errs := make(chan string, 64)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case r, ok := <-g.Progress.ResultChan:
				if !ok {
					return
				}
				if res, ok2 := r.(gobusterdir.Result); ok2 {
					select {
					case found <- res:
					default: // full: the summary is a count, not a log
					}
				}
			case e, ok := <-g.Progress.ErrorChan:
				if !ok {
					return
				}
				select {
				case errs <- e.Error():
				default:
				}
			case <-g.Progress.MessageChan:
				// Progress chatter. Drained so it cannot block.
			case <-ctx.Done():
				return
			}
		}
	}()

	runErr := g.Run(ctx)
	// Run closes ResultChan itself on the way out. Closing it here as
	// well panics with "close of closed channel" -- which the live
	// test caught and no amount of reading the signature would have.
	// The drain goroutine exits on that close; `done` is how we know
	// it has finished writing before the slices are read.
	<-done
	close(found)
	close(errs)

	paths := make([]string, 0, len(found))
	hits := make([]hit, 0, len(found))
	for r := range found {
		p := strings.TrimSpace(r.Path)
		if p == "" {
			continue
		}
		h := hit{Path: p, Status: r.StatusCode, Size: r.Size, Method: "GET"}
		if r.Header != nil {
			h.Server = r.Header.Get("Server")
			h.ContentType = r.Header.Get("Content-Type")
			h.Redirect = r.Header.Get("Location")
		}
		hits = append(hits, h)
		paths = append(paths, p)
	}
	sort.Strings(paths)
	sort.Slice(hits, func(i, j int) bool { return hits[i].Path < hits[j].Path })
	var stderr []string
	for s := range errs {
		stderr = append(stderr, s)
	}

	if runErr != nil && len(paths) == 0 {
		return failed("gobuster: %v", runErr)
	}

	which := list
	kind := map[bool]string{true: "built-in", false: "host"}[builtin]
	if builtin {
		which = "built-in (SecLists common.txt)"
	}
	if boolArg(args, "lead_words_only", false) {
		// Said, so a result with three paths reads as three words
		// tried rather than a full sweep that found almost nothing.
		which = fmt.Sprintf("lead words only (%d)", len(stringsArg(args, "lead_words")))
		kind = which
	}
	return Result{
		Status: "done",
		Output: recon.JSON(map[string]any{
			// `found` stays: it is the shape the summary and any
			// older reader expect, and dropping it would strand
			// results already delivered under it.
			"url": url, "wordlist": which, "found": paths, "hits": hits}),
		Stderr: tail(strings.Join(stderr, "\n"), 4000),
		Summary: fmt.Sprintf("gobuster: %d path(s) on %s, %s wordlist",
			len(paths), url, kind),
	}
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
}
