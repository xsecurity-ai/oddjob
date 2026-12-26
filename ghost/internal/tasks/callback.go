package tasks

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/callback"
	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// Out-of-band callbacks: holding a port open while a payload runs.
//
// A task asks for one by setting `callback` to `tcp` or `udp`. The
// agent binds a port before the tool starts, rewrites the task's own
// arguments so the payload points at it, runs the tool, waits, and
// reports what arrived.
//
// # The placeholders
//
// Anywhere in the task's other arguments -- a raw request body, a
// nuclei variable, a header, a URL -- these are replaced. That
// includes inside replay's base64 `raw_b64`, which is decoded,
// substituted and re-encoded:
//
//	{{callback}}        host:port, which is what a payload usually wants
//	{{callback_host}}   the address on its own
//	{{callback_port}}   the port on its own
//	{{callback_url}}    http://host:port/<token>, for the common case
//
// Substitution rather than a fixed argument because there is no one
// place a callback address goes: an SSRF wants it in a query
// parameter, an XXE in a DTD, a log4j probe inside a `${jndi:...}`,
// and a header injection in a header. The task says where; the agent
// says what.
//
// `{{callback_url}}` carries a per-task token so that two tests
// running at once on one Ghost can be told apart by which path was
// requested -- the listener keeps whatever arrived, and with one port
// shared by nothing that is still the only discriminator there is.

// CallbackWindow is how long to keep listening after the tool exits.
//
// Out-of-band is out of band: the request that triggers it returns
// immediately and the connection arrives when something downstream
// gets round to it -- a queued job, a retry, a crawler picking the URL
// up minutes later. Closing the port the instant the tool exits is
// how a real finding is missed, which is the one outcome this whole
// package exists to avoid.
// A var, not a const, so a test can shorten it. Nothing in the agent
// writes to it: an operator wanting a longer wait sets `callback_wait_s`
// on the task, which is read per run below.
var CallbackWindow = 90 * time.Second

// callbackWindow is the window for one run: the task's own
// `callback_wait_s` if it gave one, else the default.
//
// Per task because the right wait is a property of what is being
// tested. A reflected SSRF answers in milliseconds; a payload that
// lands in a log a batch job reads is minutes away, and the operator
// who wrote it knows which.
func callbackWindow(args map[string]any) time.Duration {
	if n := intOr(args, "callback_wait_s", 0); n > 0 {
		if n > 900 {
			n = 900 // a quarter hour, past which a task is a stuck task
		}
		return time.Duration(n) * time.Second
	}
	return CallbackWindow
}

type callbackRun struct {
	l       *callback.Listener
	proto   string
	token   string
	nonce   string
	probed  bool
	why     string
	skipped string
	// How many placeholders were replaced. Zero means the payload
	// never named this listener.
	substituted int
}

// wantsCallback reads the `callback` argument. "" means no.
func wantsCallback(args map[string]any) string {
	switch v := args["callback"].(type) {
	case bool:
		if v {
			return "tcp"
		}
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		if s == "tcp" || s == "udp" {
			return s
		}
		if s == "true" || s == "yes" {
			return "tcp"
		}
	}
	return ""
}

// openCallback binds a port and rewrites `args` to point at it.
//
// Never fatal. A task that asked for a callback and could not get a
// port still runs -- the payload simply goes without one and the
// result says so. Refusing to run would turn a missing capability
// into a missing scan, and the operator asked for the scan.
func openCallback(ctx context.Context, args map[string]any) *callbackRun {
	proto := wantsCallback(args)
	if proto == "" {
		return nil
	}
	// The address a target should be told to reach, which is the one
	// an external observer sees -- not an interface address, which on
	// a NATed host names nothing from the other side.
	host := callbackHost6(args)
	if host == "" {
		host = recon.OutboundAddress(ctx, str(args, "public_ip_url")).IP
	}
	if h := str(args, "callback_host"); h != "" {
		// An operator override, for the case the Ghost sits behind a
		// forward you arranged yourself and the address it can see is
		// not the one the target should use.
		host = h
	}
	if host == "" {
		return &callbackRun{proto: proto,
			skipped: "this agent does not know its own outbound address, " +
				"so there is nothing to tell a target to connect to"}
	}
	l, err := callback.Open(ctx, proto, host)
	if err != nil {
		return &callbackRun{proto: proto,
			skipped: "no port could be bound for a callback: " + err.Error()}
	}
	r := &callbackRun{l: l, proto: proto, token: randToken(10)}
	// Bracketed on its own too: a payload writes {{callback_host}} into a
	// URL far more often than anywhere else.
	r.substituted = substituteCallback(args, l.Address(), bracket6(host), l.Port, r.token)
	return r
}

// callbackHost6 is this host's IPv6 address when every subject is an
// IPv6 address: a target with no IPv4 cannot connect back to one.
func callbackHost6(args map[string]any) string {
	v := ipv6State.Load()
	if v == nil || !v.OK || v.Outbound == "" {
		return ""
	}
	n := 0
	for _, key := range subjectKeys {
		for _, s := range list(args, key) {
			if _, ok := addr6(subjectHost(s)); !ok {
				return ""
			}
			n++
		}
	}
	if n == 0 {
		return ""
	}
	return v.Outbound
}

// The placeholders, in one list so substituting and counting cannot
// disagree about what one is.
var callbackPlaceholders = []string{
	"{{callback}}", "{{callback_host}}", "{{callback_port}}", "{{callback_url}}",
}

// substituteCallback rewrites every string in `args`, in place, and
// returns how many placeholders it replaced.
//
// Walks maps and slices because a task's arguments are arbitrary
// JSON: nuclei's variables are a map, and a header list is a slice.
// Replacing only top-level strings would silently leave `{{callback}}`
// in the one place it was actually written.
//
// The count is returned because zero is a result in itself: a task
// that asked for a callback and named it nowhere sends a payload that
// cannot reach the listener, and the silence that follows is not
// `absent`. See `report`.
func substituteCallback(args map[string]any, addr, host string, port int, token string) int {
	pairs := []string{
		"{{callback}}", addr,
		"{{callback_host}}", host,
		"{{callback_port}}", strconv.Itoa(port),
		"{{callback_url}}", "http://" + addr + "/" + token,
	}
	rep := strings.NewReplacer(pairs...)
	n := 0
	f := func(s string) string {
		for _, p := range callbackPlaceholders {
			n += strings.Count(s, p)
		}
		return rep.Replace(s)
	}
	for k, v := range args {
		if k == "callback" {
			continue
		}
		if k == "raw_b64" {
			// A replay's request travels base64-encoded (see replay.go
			// and the server's note on why), so the placeholder is not
			// in any string this walk can see -- it was, until this
			// branch, sent to the target as the literal bytes
			// `{{callback_url}}` and reported as a clean `absent`.
			if s, ok := v.(string); ok {
				var c int
				args[k], c = substituteRawB64(s, rep.Replace)
				n += c
				continue
			}
		}
		args[k] = walkStrings(v, f)
	}
	return n
}

func walkStrings(v any, f func(string) string) any {
	switch t := v.(type) {
	case string:
		return f(t)
	case []any:
		for i := range t {
			t[i] = walkStrings(t[i], f)
		}
		return t
	case map[string]any:
		for k := range t {
			t[k] = walkStrings(t[k], f)
		}
		return t
	}
	return v
}

// substituteRawB64 substitutes inside a base64-encoded raw HTTP
// request and re-encodes it.
//
// Binary-safe: the request is handled as bytes, and the placeholders
// are ASCII, so a body holding NUL or invalid UTF-8 is untouched
// outside the placeholders themselves. A request with no placeholder
// -- or one that is not valid base64, which replay then refuses in
// its own words -- is returned exactly as it came, encoding and all.
//
// One header is corrected, and only when it was already right. The
// operator cannot know the substituted length when they write the
// request: the port and the token do not exist until the listener is
// bound. So a `Content-Length` that matched the body before
// substitution is updated to match it after, or the target reads a
// truncated callback URL (or waits for bytes that never come). A
// Content-Length that did NOT match was written that way on purpose
// -- replay exists to send requests a parser would correct -- and is
// left exactly as it was, as is any request with more than one.
func substituteRawB64(s string, f func(string) string) (string, int) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return s, 0
	}
	n := 0
	for _, p := range callbackPlaceholders {
		n += bytes.Count(raw, []byte(p))
	}
	if n == 0 {
		return s, 0
	}
	head, sep, body := splitRawRequest(raw)
	newHead := []byte(f(string(head)))
	newBody := []byte(f(string(body)))
	if len(newBody) != len(body) {
		newHead = fixContentLength(newHead, len(body), len(newBody))
	}
	out := make([]byte, 0, len(newHead)+len(sep)+len(newBody))
	out = append(append(append(out, newHead...), sep...), newBody...)
	return base64.StdEncoding.EncodeToString(out), n
}

// splitRawRequest splits at the first blank line, CRLF or bare LF,
// whichever comes first. No blank line means it is all head.
func splitRawRequest(raw []byte) (head, sep, body []byte) {
	i, w := bytes.Index(raw, []byte("\r\n\r\n")), 4
	if j := bytes.Index(raw, []byte("\n\n")); j >= 0 && (i < 0 || j < i) {
		i, w = j, 2
	}
	if i < 0 {
		return raw, nil, nil
	}
	return raw[:i], raw[i : i+w], raw[i+w:]
}

// fixContentLength rewrites the request's single Content-Length from
// `was` to `now`, if and only if it said `was`. Anything else -- no
// header, two of them, a value that already disagreed -- is left
// alone, because then it is the operator's, not ours.
func fixContentLength(head []byte, was, now int) []byte {
	lines := bytes.Split(head, []byte("\n"))
	at := -1
	for i, ln := range lines {
		if i == 0 {
			continue // the request line
		}
		name, _, ok := bytes.Cut(ln, []byte(":"))
		if ok && strings.EqualFold(string(name), "content-length") {
			if at >= 0 {
				return head
			}
			at = i
		}
	}
	if at < 0 {
		return head
	}
	ln := lines[at]
	cr := bytes.HasSuffix(ln, []byte("\r"))
	name, val, _ := bytes.Cut(bytes.TrimSuffix(ln, []byte("\r")), []byte(":"))
	if v, err := strconv.Atoi(strings.TrimSpace(string(val))); err != nil || v != was {
		return head
	}
	// Keep the operator's spelling of the name and the space after the
	// colon, if there was one.
	lead := val[:len(val)-len(bytes.TrimLeft(val, " \t"))]
	nl := append(append(append([]byte{}, name...), ':'), lead...)
	nl = append(nl, strconv.Itoa(now)...)
	if cr {
		nl = append(nl, '\r')
	}
	lines[at] = nl
	return bytes.Join(lines, []byte("\n"))
}

// A per-task path, so two tests running at once on one Ghost can be
// told apart by which URL was requested. Not a secret and not trying
// to be: it distinguishes, it does not authenticate.
func randToken(n int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// A predictable token still distinguishes two tasks on one
		// host, which is all this is for.
		return fmt.Sprintf("t%d", time.Now().UnixNano())
	}
	for i := range b {
		b[i] = alpha[int(b[i])%len(alpha)]
	}
	return string(b)
}

// ProbeCallback asks Oddjob to dial a port this agent just bound,
// before the payload goes out.
//
// Set by the agent, like Parallelism and AssetsHeld. Nil means there
// is nobody to ask, and the run then reports `unknown` rather than
// claiming a clean result it cannot support.
var ProbeCallback func(ctx context.Context, port int, proto string) (
	nonce string, sent bool, detail string, err error)

func (r *callbackRun) prove(ctx context.Context) {
	if r == nil || r.l == nil || ProbeCallback == nil {
		if r != nil && r.l != nil {
			r.why = "nothing was available to test reachability from outside"
		}
		return
	}
	nonce, sent, detail, err := ProbeCallback(ctx, r.l.Port, r.proto)
	if err != nil {
		r.why = "the reachability probe could not be run: " + err.Error()
		return
	}
	r.nonce = nonce
	if !sent {
		r.why = detail
		return
	}
	// Sent is not received. A UDP datagram leaves whether or not
	// anything is listening, and even a TCP connect proves the path
	// rather than the delivery -- so the listener has to have SEEN
	// the nonce. Give it a moment: the probe and this check race.
	for i := 0; i < 20; i++ {
		if r.l.Take(nonce) {
			r.probed = true
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	r.why = "the probe was sent but never arrived at the listener"
}

// report closes the port and describes what happened, in the three
// states that are actually distinguishable.
func (r *callbackRun) report(ctx context.Context, window time.Duration) map[string]any {
	if r == nil {
		return nil
	}
	if r.l == nil {
		return map[string]any{
			"proto": r.proto, "state": "unknown", "why": r.skipped,
		}
	}
	hits := r.l.WaitFor(ctx, window)
	r.l.Close()
	// Anything of ours that arrived late still is not a finding.
	if r.nonce != "" {
		r.l.Take(r.nonce)
		hits = r.l.Hits()
	}

	state, why := "absent", "the port was reachable and nothing connected"
	switch {
	case len(hits) > 0:
		state, why = "found", "a connection arrived on the callback port"
	case Cancelled(ctx):
		// Stopped before the window closed, so the silence covers only
		// part of the time the payload was given. Not `absent`.
		state = "unknown"
		why = "the task was cancelled before the callback window closed, " +
			"so this test did not finish measuring"
	case r.substituted == 0:
		// Checked before reachability: a port the world can reach is
		// still a port the payload never pointed at, and the silence
		// is then a fact about the task, not about the target.
		state = "unknown"
		why = "no {{callback}} placeholder was found in the task's " +
			"arguments, so the payload never named this listener and " +
			"this test measured nothing"
	case !r.probed:
		// The important one. Silence on a port nothing could reach is
		// not evidence, and reporting it as `absent` would be the
		// tool claiming a result it did not measure.
		state = "unknown"
		why = "the callback port could not be proved reachable from " +
			"outside, so this test measured nothing: " + r.why
	}
	return map[string]any{
		"proto": r.proto, "port": r.l.Port, "advertised": r.l.Address(),
		"token": r.token, "reachable": r.probed,
		"state": state, "why": why,
		"window_s": int(window / time.Second),
		"hits":     hits,
	}
}

// Run executes one task, holding a callback port open around it when
// the task asked for one.
//
// Wrapped here rather than inside each runner for the same reason the
// placeholders are a substitution: every kind can want a callback and
// none of them should have to know how one works. A task that does
// not ask for one pays an `args["callback"]` lookup.
//
// The order matters and is the whole design:
//
//  1. bind, before anything is sent. A port bound after the payload
//     has gone is a port that was shut when the answer came.
//  2. prove it reachable, also before. Doing this afterwards would
//     mean a blocked port and a clean result are still the same
//     silence at the moment it matters.
//  3. run the tool, with the address already substituted in.
//  4. keep listening past the exit, because out-of-band is.
func Run(ctx context.Context, runner Runner, args map[string]any,
	workDir string) Result {

	// A child killed by a signal is noted on the way past and stamped
	// on the result here, so no runner has to copy it -- see childexit.go.
	ctx, kills := withKillSink(ctx)
	start := time.Now()
	// An operator's cancel is decided HERE, once, for every runner:
	// whatever a runner returns once its context was cancelled -- a
	// failure, a half-finished `done` -- becomes `cancelled`, keeping
	// its partial output. See asCancelled for what is cleared and why.
	settle := func(res Result) Result {
		if Cancelled(ctx) {
			return asCancelled(res, time.Since(start))
		}
		return res
	}
	cb := openCallback(ctx, args)
	if cb == nil {
		return settle(kills.apply(runner(ctx, args, workDir)))
	}
	cb.prove(ctx)
	res := kills.apply(runner(ctx, args, workDir))
	// The listener is closed inside report. A cancelled task does not
	// wait out the callback window: WaitFor returns on the dead context,
	// and report says the test measured nothing rather than `absent`.
	return settle(withCallback(res, cb.report(ctx, callbackWindow(args))))
}

// RunKind is Run after the IPv6 targets this host cannot test were taken
// out -- see ipv6.go. What the agent calls.
func RunKind(ctx context.Context, kind string, runner Runner, args map[string]any,
	workDir string) Result {

	note, refused := guardIPv6(ctx, kind, args)
	if refused != nil {
		if Cancelled(ctx) {
			return asCancelled(*refused, 0)
		}
		return *refused
	}
	res := Run(ctx, runner, args, workDir)
	if note != "" {
		res.Summary = joinSummary(res.Summary, note)
	}
	return res
}

// withCallback folds the callback report into a result's JSON output.
//
// Parsed and re-serialised rather than string-spliced: the output is
// a scanner's own document and the importer reads it as one, so
// pasting a key in by hand would be one malformed brace away from
// losing the whole scan. A result whose output is NOT an object --
// nmap's XML, a bare array -- keeps it in the summary instead, where
// it is still said rather than silently dropped.
func withCallback(res Result, report map[string]any) Result {
	if report == nil {
		return res
	}
	state, _ := report["state"].(string)
	note := "callback: " + state
	if why, ok := report["why"].(string); ok && why != "" {
		note += " — " + why
	}

	var doc map[string]any
	if res.Output != "" && json.Unmarshal([]byte(res.Output), &doc) == nil &&
		doc != nil {
		doc["callback"] = report
		if b, err := json.Marshal(doc); err == nil {
			res.Output = string(b)
			res.Summary = joinSummary(res.Summary, note)
			return res
		}
	}
	res.Summary = joinSummary(res.Summary, note)
	return res
}

func joinSummary(s, note string) string {
	if s == "" {
		return note
	}
	return s + "; " + note
}
