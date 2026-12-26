package tasks

import (
	"context"
	"fmt"
	"net/http"
	neturl "net/url"
	"sort"
	"strings"
	"time"

	"github.com/OJ/gobuster/v3/libgobuster"

	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// Virtual host discovery, in this process.
//
// The same library and the same wordlist machinery as content
// discovery next door -- gobustervhost is gobusterdir's sibling in a
// module this agent already builds against, so this adds no
// dependency and no second binary.
//
// # What it answers that nothing else here does
//
// Every other web task asks one server what paths it has. This asks
// one ADDRESS what servers it has. On a shared IP, and behind every
// CDN and reverse proxy, the response depends on the Host header and
// the default vhost is frequently a holding page with nothing behind
// it. An estate can have an entire application reachable only by
// asking for it by name -- same address, same port, same TLS, and
// invisible to a scan that only ever sends the name it already knew.
//
// # The false positive this is built around
//
// A wildcard vhost answers everything. Point one at an address and
// every word in the list "exists", which is thousands of findings
// and none of them real. So the answer to a name that cannot exist is
// learned first, and anything matching it is left out and said out
// loud in the output. notfound.go does both, and is shared with
// content discovery: comparing the response length alone, as this
// used to, fails on a server that echoes the name or redirects to it.

// runVhost sweeps Host headers against one url.
func runVhost(ctx context.Context, args map[string]any, workDir string) Result {
	us := subjects(args, "url", "urls")
	if len(us) == 0 {
		return failed("vhost needs `targets` (or `url`)")
	}
	if len(us) > 1 {
		return failed(
			"vhost takes one url per task; got %d — queue one task each",
			len(us))
	}
	url := strings.TrimRight(us[0], "/")
	parsed, err := neturl.Parse(url)
	if err != nil || parsed.Host == "" {
		return failed("%q is not a usable url", url)
	}

	// The domain the words are appended to. Taken from the url unless
	// the caller names one, because the interesting case is exactly
	// when they differ: sweeping `*.acme.example` against an address
	// that answers to something else entirely is how a shared host is
	// found.
	domain := str(args, "domain")
	if domain == "" {
		domain = parsed.Hostname()
		if _, v6 := addr6(domain); v6 {
			// word.2001:db8::1 is not a name, so there is nothing to sweep.
			return failed("vhost of an IPv6 address needs `domain`: the names to try end in it")
		}
	}

	list, builtin, err := wordlistPath(args, workDir)
	if err != nil {
		return failed("%v", err)
	}

	// Redirects are NOT followed, unlike content discovery. A vhost that
	// redirects is itself the answer: `intranet` sending a 301 to an
	// internal name is the finding.
	cl := siteClient(args, false)
	delay := time.Duration(intArg(args, "delay_ms", 0)) * time.Millisecond
	threads := intArg(args, "threads", 10)
	base := *parsed
	base.Path = strings.TrimSuffix(base.Path, "/") + "/"
	g := &guard{
		// No status means "no such host" on its own: an application that
		// answers 404 at its root is still an application.
		absent:  func(int) bool { return false },
		delay:   delay,
		threads: threads,
		fetch: func(ctx context.Context, name string) (*answer, error) {
			host := ""
			if name != "" {
				host = name + "." + domain
			}
			a, err := ask(ctx, cl, args, base, host)
			if err != nil {
				return nil, err
			}
			a.name, a.full, a.stem = host, host, name
			if name == "" {
				a.full = parsed.Hostname()
			}
			return a, nil
		},
	}

	// The site already known at this address, twice, so that whatever
	// changes on every load is not taken for a new host.
	var home []*answer
	for range 2 {
		a, err := g.probe(ctx, "")
		if err != nil {
			return failed("vhost: unable to connect to %s: %v", url, plainError(err))
		}
		home = append(home, a)
	}
	why, err := g.calibrate(ctx, nil)
	if err != nil {
		return failed("vhost: %v", plainError(err))
	}
	which := list
	if builtin {
		which = "built-in (SecLists common.txt)"
	}
	out := map[string]any{
		"url": url, "domain": domain, "wordlist": which,
		"found": []string{}, "hits": []vhostHit{},
	}
	if why != "" {
		out["not_found_filter"] = g.report()
		out["not_tested"] = why
		return Result{Status: "done", Output: recon.JSON(out),
			Summary: "vhost: " + url + " could not be tested",
			Error:   notTestedMark + why}
	}
	wildcard := g.wildcard()
	if rules, ok := learn(home); ok && !g.match(home[0]) {
		g.rules = append(g.rules, rules...)
	}

	total, stderr, runErr := (&sweep{name: "VHOST enumeration", guard: g}).run(
		ctx, &libgobuster.Options{Threads: threads, Wordlist: list,
			NoProgress: true, Quiet: true, Delay: delay})

	names := make([]string, 0, len(g.hits))
	hits := make([]vhostHit, 0, len(g.hits))
	dropped := 0
	for _, r := range g.hits {
		if !validVhostName(r.name) {
			dropped++
			continue
		}
		hits = append(hits, vhostHit{Vhost: r.name, Status: r.status,
			Size: r.size, Server: r.header.Get("Server"),
			ContentType: r.header.Get("Content-Type"),
			Redirect:    r.header.Get("Location")})
		names = append(names, r.name)
	}
	sort.Strings(names)
	sort.Slice(hits, func(i, j int) bool { return hits[i].Vhost < hits[j].Vhost })

	if runErr != nil && len(names) == 0 {
		return failed("vhost: %v", runErr)
	}

	out["found"], out["hits"] = names, hits
	out["not_found_filter"] = g.report()
	if dropped > 0 {
		out["dropped"] = dropped
	}
	sum := fmt.Sprintf("vhost: %d name(s) on %s", len(names), url)
	if dropped > 0 {
		sum += fmt.Sprintf(", %d dropped (not valid hostnames)", dropped)
	}
	// Reported, not just acted on. An operator reading "0 found"
	// needs to know whether that was a clean result or a wildcard
	// that swallowed the run.
	if wildcard != nil {
		out["wildcard"] = map[string]any{
			"answers": true, "status": wildcard.status, "size": wildcard.size,
		}
		sum += fmt.Sprintf(" — wildcard answers %d at %d bytes, excluded",
			wildcard.status, wildcard.size)
	}
	res := Result{Status: "done", Summary: sum,
		Stderr: tail(strings.Join(stderr, "\n"), 4000)}
	if g.stopped != nil {
		res.Error = g.partly(total, len(names), "names")
		out["stopped_early"] = res.Error
	}
	res.Output = recon.JSON(out)
	return res
}

// wildcard is the answer a name that does not exist gets, when it is one.
// A 400, 404 or 421 is the server refusing an unknown Host, which is the
// correct behavior and the opposite of a wildcard.
func (g *guard) wildcard() *missRule {
	for _, r := range g.rules {
		switch r.status {
		case http.StatusBadRequest, http.StatusNotFound,
			http.StatusMisdirectedRequest:
		default:
			return r
		}
	}
	return nil
}

// validVhostName says whether a swept "name" is a hostname at all.
//
// The wordlist supplies DIRECTORY words as well as names -- SecLists'
// common.txt has `.git/logs/` and `.bash_history` in it, because the
// same list feeds content discovery next door -- and with
// `AppendDomain: true` those become `".git/logs/.media.acme.example"`,
// which is not a name: no resolver accepts it, no certificate will
// ever cover it, and stored as a hostname it becomes a bucket findings
// accumulate in. The backend importer applies the same rule to what
// arrives, so a sweep run by an older agent cannot re-introduce them;
// this check keeps the output honest at the source.
//
// Mirrors `validate_host` in app/hosts.py: lowercase labels of
// alnum/hyphen/underscore, alnum or underscore at each end, no label
// over 63 characters, nothing over 253 overall.
func validVhostName(n string) bool {
	if n == "" || len(n) > 253 || strings.ContainsAny(n, "/\\ \t") {
		return false
	}
	for _, label := range strings.Split(n, ".") {
		if !validLabel(label) {
			return false
		}
	}
	return true
}

func validLabel(l string) bool {
	if l == "" || len(l) > 63 {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' || c == '_':
			if i == 0 || i == len(l)-1 {
				return false // labels end in alnum or underscore
			}
		default:
			return false
		}
	}
	return true
}

// vhostHit is one name the address answered to, and what it said.
type vhostHit struct {
	Vhost       string `json:"vhost"`
	Status      int    `json:"status,omitempty"`
	Size        int64  `json:"size,omitempty"`
	Server      string `json:"server,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Redirect    string `json:"redirect,omitempty"`
}
