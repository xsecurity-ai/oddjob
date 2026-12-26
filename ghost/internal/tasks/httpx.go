package tasks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/goflags"
	customport "github.com/projectdiscovery/httpx/common/customports"
	"github.com/projectdiscovery/httpx/runner"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

// httpx, in this process.
//
// It was a binary the agent found on PATH, which failed the ways
// gobuster and gospider did before they were linked in: not installed,
// installed at a different version from the one the importer was
// written against, or -- the case `tools.mustMention` exists for --
// the Python HTTP library's CLI of the same name winning the PATH and
// answering every task with nothing.
//
// Pinned at v1.12.0, the version the image already built. v1.13 needs
// Go 1.27.4 and the agent stays on 1.26.
//
// # What is asked
//
// Everything httpx can answer from the exchange it already made, plus
// the handful of probes that cost one cheap, read-only request each:
//
//	free     status, length, type, title, server, method, ip, cname, cdn,
//	         response time, line/word counts, body+header hashes,
//	         wappalyzer tech, CPE, WordPress plugins/themes, websocket,
//	         FQDNs named in the body, the certificate (tls-grab reads
//	         the handshake that already happened), the redirect chain
//	one more favicon (a GET), JARM (ten handshakes), HTTP/2 (one request)
//
// The binary run had title/status/server only because httpx's JSON
// writer happens to fill them; it never asked for the certificate, so
// the importer's `tls` branch -- the richest source of hostnames in
// the ingest -- never fired from an agent run.
//
// # What is NOT asked, unless the task says so
//
//   - `-asn`: v1.12 resolves it through ProjectDiscovery's hosted
//     service, so every address would be sent to a third party. The
//     server reads GeoLite2-ASN locally instead.
//   - `-tls-probe` / `-csp-probe`: they send requests to every name in
//     the certificate or the CSP header, which on a shared certificate
//     is hundreds of hosts nobody cleared.
//   - following redirects OFF the host: same reason. Same-host
//     redirects are followed (http -> https, / -> /login), which is
//     what makes the status and title describe the page rather than
//     the 301 in front of it.
//   - extra methods (`-x`), paths, ports, the pipeline and vhost probes:
//     each is more traffic of a kind a client would notice, and vhost
//     has its own task.
//   - screenshots: there is a screenshot task with its own browser
//     handling and its own storage; httpx's would be a second, worse
//     copy of it.
//
// # Output
//
// The JSONL httpx itself would write, so a file uploaded by hand and a
// task result go through one importer -- with three changes. The
// exchange is carried as `request` / `response` (headers and body
// together, capped), not as httpx's `raw_header` + `body`; the
// credentials the task carried are redacted out of the request; and
// each hop of a redirect chain carries its own capped exchange.

// Process-wide, because `customport.Ports` is.
//
// httpx keeps `-ports` in a package global, not on its options. Two
// tasks in this process at once would each see the other's ports, so
// a run that sets ports takes the write lock and puts the map back
// empty afterwards, and every other run takes the read lock so it
// never starts while a port list is installed.
var httpxPortsMu sync.RWMutex

// One wappalyzer for the life of the agent. Building it parses the
// whole fingerprint corpus, which is a measurable spike on the
// smallest boxes in the fleet and is the same answer every time.
var (
	wapOnce sync.Once
	wapInst *wappalyzer.Wappalyze
	wapErr  error
)

func sharedWappalyzer() (*wappalyzer.Wappalyze, error) {
	wapOnce.Do(func() { wapInst, wapErr = wappalyzer.New() })
	return wapInst, wapErr
}

// httpxSettings is the part of a task that is not httpx's own options:
// how much of each exchange to carry, and the ports, which have to be
// installed process-wide rather than on the options.
type httpxSettings struct {
	maxBody int
	budget  int
	ports   []string
	filter  httpxFilter
}

// httpxOptions builds the runner options for a task.
//
// Split out from runHTTPX because the options ARE the behaviour, and
// a test of them through a live scan could only check what one
// response happened to contain. Building Options directly also means
// nothing defaults the way the CLI does: every zero below that would
// silently change what httpx does is set explicitly (see
// MaxResponseBodySizeToRead and HostMaxErrors in particular).
func httpxOptions(args map[string]any, targets []string) (*runner.Options, httpxSettings, error) {
	set := httpxSettings{
		// The same two numbers katana carries a crawl's bodies under,
		// for the same reason: the agent holds the whole result in
		// memory and encodes it once, and the fleet's smallest box
		// has been OOM-killed for less.
		maxBody: intOr(args, "max_body", 1024*1024),
		budget:  intOr(args, "body_budget", 32*1024*1024),
	}
	fingerprint := boolOr(args, "fingerprint", true)
	o := &runner.Options{
		InputTargetHost: goflags.StringSlice(targets),
		// Never read stdin. The agent's stdin is whatever its service
		// manager gave it, and httpx treats a non-terminal stdin as a
		// target list.
		DisableStdin:       true,
		DisableStdout:      true,
		DisableUpdateCheck: true,
		NoColor:            true,
		Silent:             true,

		Threads:   intOr(args, "threads", 50),
		RateLimit: intOr(args, "rate", 150),
		Timeout:   intOr(args, "timeout_s", 10),
		// The CLI's default. Zero would mean "skip the host after its
		// first error", which reads as a dead host.
		HostMaxErrors: 30,
		MaxRedirects:  10,
		// Zero here reads NO body at all: no title, no tech, no
		// hashes, and nothing for the exchange. The same trap katana's
		// BodyReadSize is.
		MaxResponseBodySizeToRead: max(4*1024*1024, set.maxBody),
		MaxResponseBodySizeToSave: max(4*1024*1024, set.maxBody),

		// What the response already says.
		StatusCode:          true,
		ContentLength:       true,
		OutputContentType:   true,
		Location:            true,
		ExtractTitle:        true,
		OutputServerHeader:  true,
		OutputMethod:        true,
		OutputIP:            true,
		OutputCName:         true,
		OutputCDN:           "true",
		OutputResponseTime:  true,
		OutputLinesCount:    true,
		OutputWordsCount:    true,
		OutputWebSocket:     true,
		TechDetect:          true,
		CPEDetect:           true,
		WordPress:           true,
		ExtractFqdn:         true,
		Hashes:              "md5,mmh3,sha256,simhash",
		ResponseInStdout:    true,
		ChainInStdout:       true,
		FollowHostRedirects: true,
		// Without this httpx drops a failed target before OnResult, and
		// the task ends with no output and no reason (#44).
		Probe: true,
		// The certificate off the handshake httpx already made.
		TLSGrab: true,

		// One extra request each.
		Favicon:    fingerprint,
		Jarm:       fingerprint,
		HTTP2Probe: boolOr(args, "http2", true),
		// Off unless asked: see the note at the top of the file.
		Pipeline: boolOr(args, "pipeline", false),
		VHost:    boolOr(args, "vhost", false),

		// Our header decides the User-Agent, never a random one.
		RandomAgent: false,
	}
	switch strings.ToLower(str(args, "follow_redirects")) {
	case "", "host":
	case "none", "off", "false":
		o.FollowHostRedirects = false
	case "all", "true":
		// Explicitly asked for: may leave the host, and so the scope.
		o.FollowHostRedirects = false
		o.FollowRedirects = true
	default:
		return nil, set, fmt.Errorf("follow_redirects must be host, none or all, not %q",
			str(args, "follow_redirects"))
	}

	// The same headers nuclei is given, from the same two functions,
	// so the probe and the template run cannot drift apart on what
	// they authenticate with. They build `-H value` pairs; the values
	// are what the library takes.
	for _, hv := range [][]string{headerArgs(args), extraHeaderArgs(args)} {
		for i := 1; i < len(hv); i += 2 {
			o.CustomHeaders = append(o.CustomHeaders, hv[i])
		}
	}

	if err := applyHTTPXExtra(o, &set, extraArgs(args)); err != nil {
		return nil, set, err
	}
	return o, set, nil
}

// applyHTTPXExtra reads the `extra` string a task carries.
//
// The binary took it verbatim. A library has no command line, and
// httpx's own parser reads os.Args and calls os.Exit on a bad flag --
// it would end the agent, not the task. So the flags an operator can
// reasonably mean are mapped by hand, the ones the agent already sets
// are accepted and ignored (old tasks still carry `-json -irr` and
// friends), and anything else fails the task by name. Quietly
// ignoring an unknown flag would run a scan other than the one asked
// for and report it as that one.
func applyHTTPXExtra(o *runner.Options, set *httpxSettings, extra []string) error {
	val := func(i *int, flag string) (string, error) {
		if *i+1 >= len(extra) {
			return "", fmt.Errorf("httpx %s needs a value", flag)
		}
		*i++
		return extra[*i], nil
	}
	num := func(i *int, flag string) (int, error) {
		v, err := val(i, flag)
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("httpx %s wants a number, not %q", flag, v)
		}
		return n, nil
	}
	// httpx's own filters drop an answer without a word -- see
	// httpxresult.go.
	ranges := func(i *int, flag string) ([][2]int, error) {
		v, err := val(i, flag)
		if err != nil {
			return nil, err
		}
		r, err := intRanges(v)
		if err != nil {
			return nil, fmt.Errorf("httpx %s: %w", flag, err)
		}
		return r, nil
	}
	words := func(i *int, flag string, into *[]string) error {
		v, err := val(i, flag)
		if err == nil {
			*into = append(*into, strings.Split(v, ",")...)
		}
		return err
	}
	regex := func(i *int, flag string, into *[]*regexp.Regexp) error {
		v, err := val(i, flag)
		if err != nil {
			return err
		}
		re, err := regexp.Compile(v)
		if err != nil {
			return fmt.Errorf("httpx %s: %w", flag, err)
		}
		*into = append(*into, re)
		return nil
	}
	for i := 0; i < len(extra); i++ {
		flag := extra[i]
		name := strings.TrimLeft(flag, "-")
		// `-flag=value`, which goflags accepts and the CLI was given.
		if k, v, ok := strings.Cut(name, "="); ok {
			name = k
			extra = append(extra[:i+1], append([]string{v}, extra[i+1:]...)...)
		}
		var err error
		var s string
		switch name {
		// Already on, or meaningless without a command line.
		case "json", "j", "jsonl", "irr", "include-response", "silent",
			"duc", "disable-update-check", "cname", "td", "tech-detect",
			"title", "sc", "status-code", "cl", "content-length", "ct",
			"content-type", "server", "web-server", "ip", "cdn", "rt",
			"response-time", "lc", "line-count", "wc", "word-count",
			"method", "location", "tls-grab", "favicon", "jarm", "nc",
			"no-color", "include-chain", "efqdn", "extract-fqdn", "cpe",
			"wp", "wordpress", "ws", "websocket", "fhr",
			"follow-host-redirects", "http2", "probe", "irh",
			"include-response-header", "v", "verbose", "stats",
			"no-stdin", "s", "stream":
			if name == "http2" {
				o.HTTP2Probe = true
			}
		case "p", "ports":
			if s, err = val(&i, flag); err == nil {
				set.ports = append(set.ports, s)
			}
		case "path", "paths":
			if s, err = val(&i, flag); err == nil {
				if o.RequestURIs != "" {
					s = o.RequestURIs + "," + s
				}
				o.RequestURIs = s
			}
		case "x":
			o.Methods, err = val(&i, flag)
		case "mc", "match-code":
			set.filter.matchCode, err = ranges(&i, flag)
		case "fc", "filter-code":
			set.filter.dropCode, err = ranges(&i, flag)
		case "ml", "match-length":
			set.filter.matchLen, err = ranges(&i, flag)
		case "fl", "filter-length":
			set.filter.dropLen, err = ranges(&i, flag)
		case "ms", "match-string":
			err = words(&i, flag, &set.filter.matchText)
		case "fs", "filter-string":
			err = words(&i, flag, &set.filter.dropText)
		case "mr", "match-regex":
			err = regex(&i, flag, &set.filter.matchRe)
		case "fe", "filter-regex":
			err = regex(&i, flag, &set.filter.dropRe)
		case "er", "extract-regex":
			if s, err = val(&i, flag); err == nil {
				o.OutputExtractRegexs = append(o.OutputExtractRegexs, s)
			}
		case "ep", "extract-preset":
			if s, err = val(&i, flag); err == nil {
				o.OutputExtractPresets = append(o.OutputExtractPresets,
					strings.Split(s, ",")...)
			}
		case "hash":
			o.Hashes, err = val(&i, flag)
		case "t", "threads":
			o.Threads, err = num(&i, flag)
		case "rl", "rate-limit":
			o.RateLimit, err = num(&i, flag)
		case "timeout":
			o.Timeout, err = num(&i, flag)
		case "retries":
			o.Retries, err = num(&i, flag)
		case "maxr", "max-redirects":
			o.MaxRedirects, err = num(&i, flag)
		case "fr", "follow-redirects":
			o.FollowRedirects, o.FollowHostRedirects = true, false
		case "maxhr", "max-host-error":
			o.HostMaxErrors, err = num(&i, flag)
		case "ldp", "leave-default-ports":
			o.LeaveDefaultPorts = true
		case "nf", "no-fallback":
			o.NoFallback = true
		case "nfs", "no-fallback-scheme":
			o.NoFallbackScheme = true
		case "pa", "probe-all-ips":
			o.ProbeAllIPS = true
		case "sni", "sni-name":
			o.SniName, err = val(&i, flag)
		case "vhost":
			o.VHost = true
		case "pipeline":
			o.Pipeline = true
		case "tls-probe":
			o.TLSProbe = true
		case "csp-probe":
			o.CSPProbe = true
		case "asn":
			o.Asn = true
		default:
			return fmt.Errorf("httpx flag %q is not supported by the linked runner%s",
				flag, httpxFlagHint(name))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// httpxFlagHint says what to use instead, for the refused flags people
// send most.
func httpxFlagHint(name string) string {
	switch name {
	case "H", "header":
		return ": send headers in the task's `headers`"
	case "l", "list", "u", "target":
		return ": the task's `targets` are the list"
	case "o", "output", "oa", "sr", "srd", "store-response":
		return ": the task's result is the output"
	case "ss", "screenshot":
		return ": use a screenshot task"
	case "proxy", "http-proxy", "random-agent":
		return ": the project decides how its traffic is sent"
	}
	return ""
}

// URLs are taken out of a reason: they repeat the target and can carry a
// token. Relative ones too (a bad Location header), so this goes by shape:
// anything quoted (url.Error uses %q, escapes and all), anything with a
// scheme, a bare path, and anything with a query.
var urlInError = regexp.MustCompile(
	`"(?:\\.|[^"\\])*"|[a-z]+://\S+|\B/\S+|\S*\?\S*`)

var asNumber = regexp.MustCompile(`(?i)^AS\d+$`)

// httpxReason is a failure fit for the task summary.
func httpxReason(err error) string {
	s := urlInError.ReplaceAllString(err.Error(), "<url>")
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

// httpxFailures is the three commonest reasons, with their counts.
func httpxFailures(why map[string]int) string {
	keys := make([]string, 0, len(why))
	for k := range why {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if why[keys[i]] != why[keys[j]] {
			return why[keys[i]] > why[keys[j]]
		}
		return keys[i] < keys[j]
	})
	var out []string
	for _, k := range keys[:min(3, len(keys))] {
		out = append(out, fmt.Sprintf("%s (x%d)", k, why[k]))
	}
	return strings.Join(out, "; ")
}

// httpxHop is one exchange of a redirect chain.
type httpxHop struct {
	URL        string `json:"request-url,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	Location   string `json:"location,omitempty"`
	Request    string `json:"request,omitempty"`
	Response   string `json:"response,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
}

// httpxLine is httpx's own JSON for a result, with the exchange in the
// shape the importer and the web store take.
//
// The outer fields SHADOW the embedded ones of the same JSON name:
// encoding/json takes the shallower field, so `body`, `raw_header`,
// `header`, `request` and `chain` come from here and httpx's copies
// are never written. That is what keeps one body from being carried
// twice -- once raw, once inside `response`.
type httpxLine struct {
	runner.Result
	Body      string         `json:"body,omitempty"`
	RawHeader string         `json:"raw_header,omitempty"`
	Header    map[string]any `json:"header,omitempty"`
	Request   string         `json:"request,omitempty"`
	Response  string         `json:"response,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
	// The exchange was not carried because the task's budget was
	// spent. Distinct from Truncated: a truncated body is part of the
	// page, a skipped one is none of it.
	BodySkipped bool       `json:"body_skipped,omitempty"`
	Chain       []httpxHop `json:"chain,omitempty"`
}

// httpxBudget is what a task has left to spend on exchanges.
type httpxBudget struct {
	maxBody, left            int
	captured, trunc, skipped int
}

// take caps one side of an exchange and charges it to the budget.
// -> (kept, truncated, skipped).
func (b *httpxBudget) take(s string) (string, bool, bool) {
	if s == "" {
		return "", false, false
	}
	if b.left <= 0 {
		b.skipped++
		return "", false, true
	}
	cut := false
	if len(s) > b.maxBody {
		s, cut = s[:b.maxBody], true
		b.trunc++
	}
	b.left -= len(s)
	b.captured++
	return s, cut, false
}

// joinResponse puts a status line, headers and body back together as
// one exchange side, the form every other importer stores.
func joinResponse(headers, body string) string {
	if headers == "" {
		return body
	}
	if body == "" {
		return headers
	}
	if !strings.HasSuffix(headers, "\n\n") && !strings.HasSuffix(headers, "\r\n\r\n") {
		headers += "\r\n"
	}
	return headers + body
}

// toHTTPXLine converts one result. Pure, so the shape the server
// receives is asserted without a network.
func toHTTPXLine(r runner.Result, b *httpxBudget) httpxLine {
	line := httpxLine{Result: r}
	// The request httpx dumped carries every header that was sent,
	// which for an authenticated task is the operator's own session.
	// Kept, with the value replaced -- see redactAuth.
	req := r.Request
	// After a redirect httpx's top-level `request` is still the FIRST
	// one (GET /) while the response is the LAST (the 200 at /home),
	// which would store a pair that never happened. The last hop's
	// request is the one that response answers. Seen on a live run,
	// not guessed.
	if n := len(r.Chain); n > 1 && r.Chain[n-1].Request != "" {
		req = r.Chain[n-1].Request
	}
	resp := joinResponse(r.RawHeaders, r.ResponseBody)
	// A body cut short by the read limit is truncated whether or not
	// the cap below touches it.
	readCut := r.Response != nil && r.Response.ContentLength > len(r.Response.Data) &&
		len(r.Response.Data) > 0
	var cut1, cut2, skip1, skip2 bool
	line.Request, cut1, skip1 = b.take(redactAuth(req))
	line.Response, cut2, skip2 = b.take(resp)
	line.Truncated = cut1 || cut2 || readCut
	line.BodySkipped = skip1 || skip2
	for i, h := range r.Chain {
		hop := httpxHop{URL: h.RequestURL, StatusCode: h.StatusCode, Location: h.Location}
		// The last hop IS the top-level exchange, which carries the
		// body; the chain's copy has headers only. Carrying it twice
		// would spend the budget on a worse duplicate.
		if i < len(r.Chain)-1 {
			var c1, c2 bool
			hop.Request, c1, _ = b.take(redactAuth(h.Request))
			hop.Response, c2, _ = b.take(h.Response)
			hop.Truncated = c1 || c2
		}
		line.Chain = append(line.Chain, hop)
	}
	return line
}

func runHTTPX(ctx context.Context, args map[string]any, _ string) Result {
	tg := targets(args)
	if len(tg) == 0 {
		return failed("httpx needs `targets`")
	}
	tg, unread := httpxTargets(ctx, tg)
	opts, set, err := httpxOptions(args, tg)
	if err != nil {
		return failed("%v", err)
	}
	if len(tg) == 0 {
		return failed("httpx: no target could be read: %s", httpxFailures(unread))
	}
	if err := tempWritable(); err != nil {
		return failed("httpx needs a writable temp folder on this Ghost: %v", err)
	}
	if opts.TechDetect || opts.CPEDetect {
		w, err := sharedWappalyzer()
		if err != nil {
			return failed("httpx setup: wappalyzer: %v", err)
		}
		opts.Wappalyzer = w
	}

	var (
		mu    sync.Mutex
		lines []string
		alive int
		bad   int
		why   = map[string]int{}
		lost  int
		// Answers the task's own filters removed.
		filtered int
		// Every input something came back for.
		heard = map[string]bool{}
	)
	bud := &httpxBudget{maxBody: set.maxBody, left: set.budget}
	opts.OnResult = func(r runner.Result) {
		mu.Lock()
		defer mu.Unlock()
		heard[r.Input] = true
		if r.Err != nil {
			why[httpxReason(r.Err)]++
			lost++
			return
		}
		if set.filter.drops(r) {
			filtered++
			return
		}
		js, err := json.Marshal(toHTTPXLine(r, bud))
		if err != nil {
			bad++
			return
		}
		lines = append(lines, string(js))
		alive++
	}
	if err := opts.ValidateOptions(); err != nil {
		return failed("httpx options: %v", err)
	}

	// See httpxPortsMu.
	if len(set.ports) > 0 {
		httpxPortsMu.Lock()
		defer httpxPortsMu.Unlock()
		defer func() { customport.Ports = map[int]string{} }()
		for _, p := range set.ports {
			if err := opts.CustomPorts.Set(p); err != nil {
				return failed("httpx -ports %q: %v", p, err)
			}
		}
	} else {
		httpxPortsMu.RLock()
		defer httpxPortsMu.RUnlock()
	}

	hr, err := runner.New(opts)
	if err != nil {
		return failed("httpx setup: %v", err)
	}
	defer hr.Close()

	deadline := timeout(args, 60*time.Minute)
	cctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		hr.RunEnumeration()
	}()
	stopped := ""
	select {
	case <-done:
	case <-cctx.Done():
		// Interrupt stops new work; the probes in flight finish (each
		// is bounded by the request timeout) and what was found is
		// kept, exactly as the binary's partial output file was.
		hr.Interrupt()
		<-done
		stopped = fmt.Sprintf(", stopped after %s", deadline)
	}

	mu.Lock()
	defer mu.Unlock()
	out := strings.Join(lines, "\n")
	if out != "" {
		out += "\n"
	}
	sum := fmt.Sprintf("httpx over %d target(s), %d alive, %d exchange(s) carried",
		len(tg), alive, bud.captured)
	if bud.trunc > 0 {
		sum += fmt.Sprintf(", %d truncated at %d bytes", bud.trunc, set.maxBody)
	}
	if bud.skipped > 0 {
		sum += fmt.Sprintf(", %d not carried (budget of %d bytes spent)", bud.skipped, set.budget)
	}
	if lost > 0 {
		sum += fmt.Sprintf(", %d gave no answer: %s", lost, httpxFailures(why))
	}
	if filtered > 0 {
		sum += fmt.Sprintf(", %d answered and were left out by the task's match or filter flags", filtered)
	}
	if len(unread) > 0 {
		sum += ", not probed: " + httpxFailures(unread)
	}
	silent := 0
	for _, t := range tg {
		_, err := netip.ParsePrefix(t)
		// A range or a network number is reported under its addresses.
		if !heard[t] && err != nil && !asNumber.MatchString(t) {
			silent++
		}
	}
	if silent > 0 && stopped == "" {
		sum += fmt.Sprintf(", %s: %d target(s) httpx returned nothing for", notTestedMark, silent)
	}
	if bad > 0 {
		sum += fmt.Sprintf(", %d result(s) could not be encoded", bad)
	}
	if alive+lost+filtered+bad == 0 {
		// Not one answer and not one error: the probe did not happen, and
		// "done" would say that it did.
		return failed("%s%s: nothing is known about the target(s)", sum, stopped)
	}
	return Result{Status: "done", Output: out, Summary: sum + stopped}
}
