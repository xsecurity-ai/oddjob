// Package livedriver drives a real browser for a person, and records what
// they did in it.
//
// # What this is for
//
// An engagement routinely gets test accounts on a client's own
// application, and the account that matters is usually the one a SIGNUP
// created: the application issued it, and it will still work next week.
// Getting that account into Oddjob without a hand-written script means
// watching somebody actually do it.
//
// So this package does two things, and they are deliberately the same
// browser code:
//
//   - Recorder runs Chromium and keeps the OPERATOR at the wheel: it
//     forwards their clicks and keystrokes, sends back a screencast, and
//     turns the DevTools input events the browser fired into a flow of
//     steps. A step is only ever written because an event happened on an
//     element this code could see in the DOM -- there is no way to state
//     a step that the page did not produce. That is the difference
//     between a recording and a recipe.
//
//   - Player runs the recorded flow in a fresh browser, types the values
//     the server hands it one at a time, and reports what the page was
//     afterwards: status, whether it still shows a credential field,
//     whether the browser holds a cookie for the origin.
//
// Capture-phase listeners in a named isolated world report only trusted
// click/input events. Coordinates and commands drive the page but cannot
// produce a recorded click/fill without the corresponding browser event.
// The page's selectors are resolved from event.target, not a guessed point.
//
// # Why this runs on the Ghost
//
// The egress that matters is the Ghost's: it is inside the engagement and
// is the address the client authorised. A browser on the server would be
// a second, unauthorised vantage point.
package livedriver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	neturl "net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// Browser names, in the order they are tried. The same list
// `tasks/screenshot.go` uses, kept as a function so a build of this
// package alone can be told which browser it is talking about.
var browserNames = []string{
	"headless_shell", "headless-shell",
	"chromium", "chromium-browser",
	"google-chrome", "google-chrome-stable", "chrome",
	"/Applications/Chromium.app/Contents/MacOS/Chromium",
	"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
}

// BrowserPath resolves the browser to drive, or "" and the names tried.
//
// An operator-named binary wins, still through LookPath so a bare name
// works; anything else falls back to the list. Returning "" rather than
// an error lets the caller say "no browser on this host" in the words an
// operator needs instead of relaying a fork/exec failure.
func BrowserPath(named string) (string, string) {
	if named == "" {
		named = os.Getenv("GHOST_BROWSER")
	}
	if named != "" {
		if full, err := exec.LookPath(named); err == nil {
			return full, named
		}
		return "", named
	}
	for _, n := range browserNames {
		if full, err := exec.LookPath(n); err == nil {
			return full, n
		}
	}
	return "", ""
}

// Options are the knobs a recording or a replay can turn. Kept small on
// purpose: everything here has a default that is right, and a caller
// that has to supply them all is a caller that will get one wrong.
type Options struct {
	// Browser is an explicit binary. "" means the first found.
	Browser string
	Origin  string
	// UserAgent, when set, is what the browser sends AND what the page
	// can read through navigator.
	UserAgent string
	// Width and Height are the viewport. The screencast is scaled to
	// fit, so this is also what the operator sees.
	Width, Height int
	// AllowInvalidTLS disables certificate verification for THIS origin
	// only, and only in this browser.
	//
	// It is the stored per-account option from the sealed plan, and it is
	// applied uniformly to every browser a replay opens -- the sign-in
	// run, the cookie proof, the anonymous control and the protected
	// visit -- because a proof that verified a certificate the sign-in
	// did not would be verifying a different application. There is no
	// global setting here and no environment variable: a browser this
	// package opens for origin X trusts what the plan said about X.
	//
	// Chromium's switch is process-wide, which is why the scope guard is
	// what bounds it: the scoped proxy and the Fetch gate still refuse
	// every request outside the origin, so the only certificate this can
	// ever skip is that origin's.
	AllowInvalidTLS bool
}

func (o Options) w() int {
	if o.Width > 0 {
		return o.Width
	}
	return 1280
}

func (o Options) h() int {
	if o.Height > 0 {
		return o.Height
	}
	return 800
}

// allocatorOptions is the complete Chrome switch list for one browser, as a
// function so the TLS decision can be asserted rather than assumed: the
// flag lives in exactly one place, `AllowInvalidTLS`, and nothing else in
// this list may enable or disable certificate checks.
func allocatorOptions(exe string, o Options) []chromedp.ExecAllocatorOption {
	return allocatorOptionsCapturing(exe, o, nil)
}

func allocatorOptionsCapturing(exe string, o Options, capture func([]string)) []chromedp.ExecAllocatorOption {
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(exe),
		chromedp.NoSandbox,
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.DisableGPU,
		chromedp.WSURLReadTimeout(90*time.Second),
		// A page must not be able to make this browser dial something we
		// did not intend. WebRTC can leak the host's own address, and
		// the point of a browser on a Ghost is that its egress is the
		// egress the client authorised.
		chromedp.Flag("force-webrtc-ip-handling-policy",
			"disable_non_proxied_udp"),
	)
	if capture != nil {
		opts = append(opts, chromedp.ModifyCmdFunc(func(cmd *exec.Cmd) {
			capture(append([]string{cmd.Path}, cmd.Args[1:]...))
		}))
	}
	if o.AllowInvalidTLS {
		// Last, so the last write of the switch wins even if a default
		// above ever sets it; a default that DISABLED verification would
		// be a bug this append could not repair, which is why the test
		// below asserts the list without the option too.
		opts = append(opts, chromedp.IgnoreCertErrors)
	}
	return opts
}

// start launches Chromium and returns a context whose cancel closes it.
//
// The flags are `tasks/screenshot.go`'s, and the reasoning there applies
// unchanged: no sandbox because the container is root and its capabilities
// are dropped, a 90s devtools handshake because a busy small instance is
// slow rather than broken, normal certificate verification, and NO UserDataDir so
// one engagement's cookies are never in the browser the next task uses.
//
// The last one matters more here than it does for a screenshot: a fresh
// profile per run is what makes "the replay started signed out" true
// rather than likely.
func start(parent context.Context, o Options) (context.Context, func(), error) {
	return startWithCapture(parent, o, nil)
}

// startWithCapture is `start` with the launched command's arguments handed to
// `capture` just before it runs.
//
// Only a test passes a capture. It exists because the switch list is
// chromedp's private state: the one honest question about "is verification
// off for this browser" is what Chromium was actually started with, and this
// is where that command exists.
func startWithCapture(parent context.Context, o Options, capture func(args []string)) (context.Context, func(), error) {
	exe, asked := BrowserPath(o.Browser)
	if exe == "" {
		if asked != "" {
			return nil, nil, fmt.Errorf("no browser named %q on this host", asked)
		}
		return nil, nil, fmt.Errorf("no browser on this host (tried %s); the "+
			"ghost image ships chromium", strings.Join(browserNames, ", "))
	}

	opts := allocatorOptionsCapturing(exe, o, capture)
	if o.UserAgent != "" {
		opts = append(opts, chromedp.UserAgent(o.UserAgent))
	}
	closeProxy := func() {}
	if o.Origin != "" {
		proxy, done, err := scopedProxy(o.Origin)
		if err != nil {
			return nil, nil, err
		}
		closeProxy = done
		opts = append(opts, chromedp.ProxyServer(proxy),
			chromedp.Flag("proxy-bypass-list", "<-loopback>"),
			chromedp.Flag("disable-quic", true), chromedp.Flag("disable-http2", true),
			chromedp.Flag("disable-background-networking", true),
			chromedp.Flag("host-resolver-rules", "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"))
	}

	// NOTHING here RUNS the allocator context before a tab exists, and
	// that is load bearing rather than tidy. `chromedp.Run(browserCtx)` on
	// an allocator context with no tab allocates a browser and leaves it
	// in a state where `Page.startScreencast` succeeds and then delivers
	// no frames AT ALL -- no error anywhere, and the dialog shows a URL
	// and a title and a blank page. Bisected to that one line: the same
	// script with the pre-Run removed gets frames, and with it gets none.
	//
	// So a browser that will not start is reported by the caller's first
	// action instead, which is where `RecorderDialog` shows it.
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(parent, opts...)
	browserCtx, cancelBrowser := chromedp.NewContext(allocCtx)
	closeAll := func() {
		cancelBrowser()
		cancelAlloc()
		closeProxy()
	}
	return browserCtx, closeAll, nil
}

// Screencast forwards frames of the live tab, JPEG, base64, as the page
// sends them. Every frame is scaled so a 1280x800 viewport costs a few
// tens of kilobytes rather than hundreds -- this travels to an operator's
// dialog, not to a report.
type screencast struct {
	mu      sync.Mutex
	last    []byte
	quality int
}

func (s *screencast) frame(data string) {
	s.mu.Lock()
	s.last = []byte(data)
	s.mu.Unlock()
}

// Start asks the page for a stream of JPEG frames. Bounded to ~5fps:
// this is to watch a person click, not to watch a video, and every frame
// crosses the operator's link and the client's network.
func (s *screencast) start(ctx context.Context, w, h int) error {
	s.mu.Lock()
	if s.quality == 0 {
		s.quality = 55
	}
	q := s.quality
	s.mu.Unlock()
	// The With* builders, which this cdproto revision does have (they take
	// a value receiver). A STRUCT LITERAL here silently sent `quality: 0`
	// and no format, which Chromium accepts and then renders into
	// nothing: the dialog got a URL and a title and no picture, and
	// nothing reported an error. Found by a probe against the real
	// browser, and now by the test that waits for a frame.
	// No `EveryNthFrame`. It was there to bound the rate, and it drops
	// the picture entirely: a page that repaints once -- a static sign-in
	// form, which is exactly what a recording starts on -- never reaches
	// the 4th frame, so `startScreencast` succeeds and no frame is ever
	// delivered. The rate is bounded where it belongs, in `streamCast`,
	// which sends at most five frames a second whatever Chromium offers.
	p := page.StartScreencast().
		WithFormat(page.ScreencastFormatJpeg).
		WithQuality(int64(q)).
		WithMaxWidth(int64(w)).
		WithMaxHeight(int64(h))
	// Through `Run`, which puts the executor on the context: `p.Do(ctx)`
	// on a bare context is "invalid context", which is a second way this
	// can look like "the page renders nothing".
	return chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return p.Do(ctx)
	}))
}

func (s *screencast) latest() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		return ""
	}
	return string(s.last)
}

// Event is one thing the browser did, as the server's wire format.
type Event struct {
	T          string           `json:"t"`
	URL        string           `json:"url,omitempty"`
	Title      string           `json:"title,omitempty"`
	Status     int              `json:"status,omitempty"`
	Screenshot string           `json:"screenshot,omitempty"`
	Step       any              `json:"step,omitempty"`
	Why        string           `json:"why,omitempty"`
	Detail     string           `json:"detail,omitempty"`
	Selector   string           `json:"selector,omitempty"`
	Name       string           `json:"name,omitempty"`
	Facts      *pageFacts       `json:"facts,omitempty"`
	Cookies    []map[string]any `json:"cookies,omitempty"`
}

// Step is one recorded action, in the vocabulary `app/credsession.py`
// validates. Field order and tags match it exactly; a change here that
// the server does not know is a step the server refuses to store, which
// is the failure this comment exists to make noticeable at the diff.
type Step struct {
	Kind     string `json:"kind"`
	URL      string `json:"url,omitempty"`
	Selector string `json:"selector,omitempty"`
	//: The NAME of the value, never the value. The runner never sees a
	//: password on the recording path: the operator types it and the
	//: characters go straight into the page.
	Secret string `json:"secret,omitempty"`
	Expect string `json:"expect,omitempty"`
	Name   string `json:"name,omitempty"`
	From   string `json:"from,omitempty"`
	Ms     int    `json:"ms,omitempty"`
}

// selectorFor builds a short, re-findable selector for an element, or
// "" and why not.
//
// Tried in order, each of which is UNIQUE on the page when it is used:
//
//	#id                    -- if the id is not a framework-generated hash
//	[name=..]              -- a form field's own name, the most stable
//	                          thing on a login form
//	[data-testid=..] etc   -- a test hook, which is stable by intent
//	tag[type=..]           -- a bare form control when it is the only one
//	                          of its type in the form
//
// Deliberately NOT a positional path (`div > div:nth-child(3) > input`).
// That selector is re-findable today and points at a different element the
// next time the page renders, which fails as "the password was not typed"
// on a customer's application -- the wrong answer, loudly, weeks later. An
// element this code cannot name is reported to the operator instead.
const jsSelectorFor = `(el) => {
  if (!el || el.nodeType !== 1) return ["", "no element"];
  const ok = (s) => {
    try { return document.querySelectorAll(s).length === 1; } catch (e) { return false; }
  };
  const q = (v) => String(v).replace(/["\\]/g, '\\$&');
  const id = el.getAttribute && el.getAttribute('id');
  // A long id with digits in it is usually a framework's render key
  // (react-aria-:r1:, mui-1234), which changes between builds.
  if (id && id.length <= 64 && !/[0-9]{3,}/.test(id) && /^[A-Za-z][\w:.-]*$/.test(id)) {
    if (ok('#' + CSS.escape(id))) return ['#' + CSS.escape(id), ""];
  }
  const tag = el.tagName ? el.tagName.toLowerCase() : '';
  for (const a of ['name', 'data-testid', 'data-test', 'data-qa', 'aria-label', 'placeholder']) {
    const v = el.getAttribute && el.getAttribute(a);
    if (!v || v.length > 120) continue;
    const s = tag + '[' + a + '="' + q(v) + '"]';
    if (ok(s)) return [s, ""];
  }
  const type = el.getAttribute && el.getAttribute('type');
  if (tag && type) {
    const s = tag + '[type="' + q(type) + '"]';
    if (ok(s)) return [s, ""];
  }
  return ["", "no stable selector: the element has no id, name, test hook " +
              "or unique type, and a positional path would point at a " +
              "different element next time"];
}`

// evalJSON decodes a page function's JSON into `out`.
//
// The page expression must yield a JSON STRING (wrap it in
// `JSON.stringify`). That is the one shape this codebase evaluates, and
// for a reason found the hard way twice: with `res` as an object,
// chromedp's own `Evaluate` stores the result as a `Text()` value and
// decodes nothing, while a `*json.RawMessage` target disables
// ReturnByValue altogether and yields `{}`. Both leave `out` at its zero
// value with no error anywhere, which reads downstream as "the page had
// no element there".
func evalJSON(ctx context.Context, expr string, out any) error {
	var s string
	if err := chromedp.Run(ctx, chromedp.Evaluate(expr, &s)); err != nil {
		return err
	}
	if s == "" || s == "null" {
		return errors.New("the page answered nothing")
	}
	return json.Unmarshal([]byte(s), out)
}

// pageFacts is what `judge` on the server rules on. Assembled here
// because these are things only a live browser knows.
type pageFacts struct {
	Status        int    `json:"status"`
	FinalURL      string `json:"final_url"`
	PasswordField bool   `json:"password_field"`
	SessionCookie bool   `json:"session_cookie"`
	Origin        string `json:"origin"`
	Positive      bool   `json:"positive"`
	MFA           bool   `json:"mfa"`
	Error         string `json:"error,omitempty"`
}

// hasPasswordField asks the page whether it still presents a credential
// entry point. The same signals `app/loginforms.py` uses, because the two
// disagreeing about "is this a login page" would be two answers to one
// question.
const jsPasswordField = `() => {
  const pw = document.querySelector('input[type="password"]');
  if (pw) {
    const r = pw.getBoundingClientRect();
    const cs = getComputedStyle(pw);
    if (r.width > 0 && r.height > 0 && cs.visibility !== "hidden" &&
        cs.display !== "none") return true;
  }
  return false;
}`

// facts assembles `pageFacts` for the tab as it stands.
//
// The status comes from the network events the caller has been listening
// for, because a browser does not hand one back: it renders. The cookie
// check is `Network.getAllCookies` filtered to the page's own origin -- a
// cookie for a CDN on the same page is not this application's session,
// and counting it would make a public page look signed in.
func facts(ctx context.Context, status int, origin string) pageFacts {
	f := pageFacts{Status: status, Origin: origin}
	var loc string
	if err := chromedp.Run(ctx, chromedp.Location(&loc)); err == nil {
		f.FinalURL = safeURL(loc)
	}
	var hasPw bool
	if err := chromedp.Run(ctx, chromedp.Evaluate("("+jsPasswordField+")()", &hasPw)); err == nil {
		f.PasswordField = hasPw
	}
	f.MFA = visible(ctx, otpSelector)
	cookies, err := allCookies(ctx)
	if err == nil {
		for _, c := range cookies {
			if cookieInOrigin(c, origin) {
				f.SessionCookie = true
				break
			}
		}
	}
	return f
}

// allCookies is every cookie the browser holds, for every site.
//
// `Storage.getCookies`, not `Network.getCookies`: the network domain's
// version with no URLs asks for the cookies of the CURRENT DOCUMENT, and
// a page reached by a redirect (or one whose document has not finished
// committing when the question is asked) answers with none -- which reads
// as "this browser holds no session" on a page that is plainly signed in.
func allCookies(ctx context.Context) ([]*network.Cookie, error) {
	var out []*network.Cookie
	// Through `Run`, which is what puts the executor on the context: a
	// `Do` straight on the caller's context is "invalid context", and the
	// caller reads that as an empty cookie list rather than an error.
	err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		c, err := storage.GetCookies().Do(ctx)
		if err != nil {
			return err
		}
		out = c
		return nil
	}))
	return out, err
}

// cookieInOrigin reports whether a cookie belongs to this origin.
//
// Domain matching is the browser's own rule and is written out rather
// than guessed at: an exact host match, or a domain cookie whose name is
// a parent of the host. Path is not consulted here -- this answers "does
// this browser hold this site's session", and a cookie scoped to a
// narrower path is still one.
func cookieInOrigin(c *network.Cookie, origin string) bool {
	u, err := neturl.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	d := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
	return host == d || strings.HasPrefix(c.Domain, ".") && strings.HasSuffix(host, "."+d)
}

// cookiesFor returns the page's own cookies with the attributes the
// browser holds them under, for the server to seal and replant later.
//
// These are NOT collapsed into a header, and the difference is the whole
// reason this returns a list: a header goes to every subresource the page
// loads, whatever host it is for. Planting each cookie lets the browser
// apply the site's own domain and path rules on every later request.
func cookiesFor(ctx context.Context, origin string) []map[string]any {
	cookies, err := allCookies(ctx)
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(cookies))
	for _, c := range cookies {
		if !cookieInOrigin(c, origin) {
			continue
		}
		out = append(out, map[string]any{
			"name": c.Name, "value": c.Value,
			"domain": c.Domain, "path": c.Path,
			"secure": c.Secure, "http_only": c.HTTPOnly,
			"same_site": string(c.SameSite), "expires": c.Expires,
		})
	}
	return out
}

// StatusTracker remembers the last main-document response.
//
// A browser renders; it does not report a status. The only place one
// exists is the network event, and only the DOCUMENT resource type is
// this page's answer -- a subframe's 204 is not.
type StatusTracker struct {
	mu        sync.Mutex
	status    int
	responses uint64
}

func (s *StatusTracker) listen(ctx context.Context) {
	chromedp.ListenTarget(ctx, func(ev any) {
		e, ok := ev.(*network.EventResponseReceived)
		if !ok || e.Response == nil ||
			e.Type != network.ResourceTypeDocument {
			return
		}
		// Document responses also include iframes. Chrome's page target
		// id is the main frame id, unlike a child frame's id.
		c := chromedp.FromContext(ctx)
		if c == nil || c.Target == nil || string(e.FrameID) != string(c.Target.TargetID) {
			return
		}
		s.mu.Lock()
		s.status = int(e.Response.Status)
		s.responses++
		s.mu.Unlock()
	})
}

func (s *StatusTracker) get() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

func (s *StatusTracker) observation() (int, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status, s.responses
}

// navigate goes to a URL and waits for something to be there.
//
// `chromedp.Navigate` returns when the load event fires; a page that
// renders client-side has drawn nothing at that moment, so this settles
// for a beat. Not WaitVisible on a selector: no selector is true of every
// page, and one that never appears burns the timeout and produces
// nothing.
func navigate(ctx context.Context, url string, settle time.Duration) error {
	if !webURL(url) {
		return errors.New("not an http(s) URL")
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(url),
		chromedp.Sleep(settle),
	); err != nil {
		return err
	}
	return nil
}

func webURL(u string) bool {
	p, err := neturl.Parse(strings.TrimSpace(u))
	if err != nil || p.Host == "" {
		return false
	}
	switch strings.ToLower(p.Scheme) {
	case "http", "https":
		return true
	}
	return false
}

// clickPoint dispatches a real mouse event at a viewport point, which is
// what the operator's click was.
//
// Dispatched through `Input.dispatchMouseEvent` rather than by calling
// `el.click()` in the page: a page's own handler may check `isTrusted`,
// and a synthesized DOM click fails there in a way that looks like a
// broken button. The browser also fires the same sequence it would for a
// person, so the step recorded matches what a replay will do.
//
// The action function's own context is the one to use inside it:
// `chromedp.Run` puts the executor on the context it hands the action, and
// a per-step deadline context has no browser behind it -- a `Do` on that
// fails with "invalid context" several frames from anything that says why.
func clickPoint(ctx context.Context, x, y float64) error {
	return chromedp.Run(ctx, chromedp.ActionFunc(func(actionCtx context.Context) error {
		for _, t := range []input.MouseType{input.MousePressed, input.MouseReleased} {
			p := &input.DispatchMouseEventParams{
				Type: t, X: x, Y: y,
				Button: input.Left, ClickCount: 1,
			}
			if t == input.MousePressed {
				p.Buttons = 1
			}
			if err := p.Do(actionCtx); err != nil {
				return err
			}
		}
		return nil
	}))
}

// typeText sends keystrokes into whatever has focus.
//
// `Input.insertText` would be one event for the whole string, which is
// faster and looks nothing like a person: a page that reacts to `keyup`
// (validation, a disabled submit button) never sees it. So this is
// per-character key events, and a value that a page accepted when a
// person typed it is a value it will accept from a replay for the same
// reason.
func typeText(ctx context.Context, text string) error {
	return typeTextWith(ctx, 0, text)
}

// typeTextWith is `typeText` with a per-character deadline's parent.
//
// `d` bounds the WHOLE string, not each character: a value that cannot be
// typed inside it has failed, and a page that is that slow is a page a
// replay should stop on rather than wait out.
func typeTextWith(parent context.Context, d time.Duration, text string) error {
	ctx := parent
	if d > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(parent, d)
		defer cancel()
	}
	for _, r := range text {
		s := string(r)
		code, key := keyFor(r)
		// The action's context carries the executor; see the note on
		// `clickPoint`.
		if err := chromedp.Run(ctx, chromedp.ActionFunc(func(actionCtx context.Context) error {
			down := &input.DispatchKeyEventParams{
				Type: input.KeyDown, Key: key, Code: code,
				Text: s, UnmodifiedText: s,
			}
			if err := down.Do(actionCtx); err != nil {
				return err
			}
			up := &input.DispatchKeyEventParams{
				Type: input.KeyUp, Key: key, Code: code,
			}
			return up.Do(actionCtx)
		})); err != nil {
			return err
		}
		// A page that validates on every keystroke needs a beat to catch
		// up, or the next character lands in a field that has been
		// re-rendered from under it.
		time.Sleep(4 * time.Millisecond)
	}
	return nil
}

// keyFor is the (code, key) pair for a rune. Only the printable range a
// value uses; Tab and Enter are dispatched separately.
func keyFor(r rune) (code, key string) {
	switch {
	case r >= 'a' && r <= 'z':
		return "Key" + strings.ToUpper(string(r)), string(r)
	case r >= 'A' && r <= 'Z':
		return "Key" + string(r), string(r)
	case r >= '0' && r <= '9':
		return "Digit" + string(r), string(r)
	case r == ' ':
		return "Space", " "
	}
	return "", string(r)
}

// namedKey maps the keys an operator can send to their CDP pair.
var namedKey = map[string]struct{ code, key string }{
	"Tab":       {"Tab", "Tab"},
	"Enter":     {"Enter", "Enter"},
	"Escape":    {"Escape", "Escape"},
	"Backspace": {"Backspace", "Backspace"},
	"ArrowDown": {"ArrowDown", "ArrowDown"},
}

// pressKey sends one named key down and up.
func pressKey(ctx context.Context, name string) error {
	return pressKeyWith(ctx, 0, name)
}

// pressKeyWith is `pressKey` under a deadline.
func pressKeyWith(parent context.Context, d time.Duration, name string) error {
	ctx := parent
	if d > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(parent, d)
		defer cancel()
	}
	if name == "Enter" {
		// Chromium needs the native key code and carriage-return text for
		// implicit form submission, not just a keydown named "Enter".
		return chromedp.Run(ctx, chromedp.KeyEvent(kb.Enter))
	}
	k, ok := namedKey[name]
	if !ok {
		return fmt.Errorf("%q is not a key this can press", name)
	}
	return chromedp.Run(ctx, chromedp.ActionFunc(func(actionCtx context.Context) error {
		down := &input.DispatchKeyEventParams{
			Type: input.KeyDown, Key: k.key, Code: k.code,
		}
		if err := down.Do(actionCtx); err != nil {
			return err
		}
		return (&input.DispatchKeyEventParams{
			Type: input.KeyUp, Key: k.key, Code: k.code,
		}).Do(actionCtx)
	}))
}

// Title reads the tab's title, for the running page frame.
func Title(ctx context.Context) string {
	var t string
	if err := chromedp.Run(ctx, chromedp.Title(&t)); err != nil {
		return ""
	}
	return t
}

// Location reads the tab's URL, for the running page frame.
func Location(ctx context.Context) string {
	var l string
	if err := chromedp.Run(ctx, chromedp.Location(&l)); err != nil {
		return ""
	}
	return l
}

// viewport sets the tab's size for this session.
func viewport(ctx context.Context, w, h int) error {
	return chromedp.Run(ctx, chromedp.EmulateViewport(int64(w), int64(h)))
}

// finalURL is where the tab actually is. `Location` reports the frame's
// own URL, which is what a judgement needs -- a redirect chain's end, not
// the URL anybody typed.
func finalURL(ctx context.Context) string {
	return Location(ctx)
}

// networkOn enables the network domain, which is what makes response
// events (and therefore a status) exist at all.
func networkOn() chromedp.Action { return network.Enable() }

// pageOn enables the page domain.
//
// Not optional, and the omission was silent: `Page.startScreencast` is
// ACCEPTED without it and then no `screencastFrame` event is ever
// delivered -- so the dialog showed a URL and a title and no picture, and
// nothing anywhere said why. The test asserts a frame arrives.
func pageOn() chromedp.Action { return page.Enable() }

// value, or nil when the page said nothing.
//
// The function source is a literal in this package and the argument is
// passed through `encoding/json`, so a selector can never be spliced into
// code: the quoting is the JSON encoder's, not string concatenation's.
func evalFunc(ctx context.Context, fn, arg string) (json.RawMessage, error) {
	quoted, err := json.Marshal(arg)
	if err != nil {
		return nil, err
	}
	raw, exc, err := runtime.Evaluate("(" + fn + ")(" + string(quoted) + ")").
		WithReturnByValue(true).Do(ctx)
	if err != nil {
		return nil, err
	}
	if exc != nil {
		return nil, errors.New(exc.Text)
	}
	if raw == nil {
		return nil, nil
	}
	return raw.Value, nil
}

func evalValue(ctx context.Context, fn, arg string) (json.RawMessage, error, error) {
	v, err := evalFunc(ctx, fn, arg)
	return v, nil, err
}

func evalBool(ctx context.Context, fn, arg string) (bool, error) {
	raw, err := evalFunc(ctx, fn, arg)
	if err != nil {
		return false, err
	}
	var b bool
	if raw == nil {
		return false, nil
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, nil
	}
	return b, nil
}

func decodeInto(raw json.RawMessage, v any) error {
	return json.Unmarshal(raw, v)
}

// Map browser locations to secret-free navigable URLs. Query/fragment and
// userinfo cannot be recorded in a flow or copied into task output.
func safeURL(raw string) string {
	u, err := neturl.Parse(raw)
	if err != nil || u.User != nil {
		return ""
	}
	u.RawQuery, u.Fragment, u.ForceQuery = "", "", false
	return u.String()
}

func visible(ctx context.Context, selector string) bool {
	var got bool
	if selector == "" {
		return false
	}
	err := chromedp.Run(ctx, chromedp.Evaluate(`(() => { const e = document.querySelector(`+quote(selector)+`); if (!e) return false; const r=e.getBoundingClientRect(); const s=getComputedStyle(e); return r.width>0 && r.height>0 && s.visibility !== "hidden" && s.display !== "none"; })()`, &got))
	return err == nil && got
}

// A challenge must be completed by a person. A normal sign-in may use a
// field called code, so match only the usual explicit OTP/MFA indicators.
const otpSelector = `input[autocomplete="one-time-code"],input[name="otp" i],input[name="mfa" i],input[name="code" i],input[id="otp" i],input[id="mfa" i]`

// NavigateError says WHY a navigation did not produce a page, in words an
// operator can act on, and it is written for the one place it ends up: a
// scoped result the reviewer reads.
//
// The requirement is narrow and worth restating: the message must be
// actionable and must carry no secret. So it is CLASSIFIED, not relayed.
// Chromium's own error is never copied in -- a failed navigation's error
// can quote the URL's query string, and a certificate error quotes the
// certificate subject, which is a client's. What comes out is a fixed
// sentence per known class plus, for the certificate case, whether TLS
// was being verified and which way to change it.
//
// `class` is one of: certificate, tls_option_ignored, refused_redirect,
// unreachable, timeout, blocked, unknown. It exists so a test can assert
// the class instead of matching a sentence.
//
// "unknown" is an honest answer: a navigation can fail for reasons this
// classifier has never seen, and collapsing one into "unreachable" would
// send an operator to check the network for a certificate problem.
func NavigateError(err error, origin string, allowInvalidTLS bool) (class, text string) {
	if err == nil {
		return "", ""
	}
	// A flow that names another origin is refused by the flow before any
	// request is made; that is not the application's answer and must not
	// be dressed as one.
	var scoped *flowScopeError
	if errors.As(err, &scoped) {
		return "flow_scope", scoped.Error()
	}
	s := strings.ToLower(err.Error())
	cert := strings.Contains(s, "err_cert") || strings.Contains(s, "x509") ||
		strings.Contains(s, "certificate") || strings.Contains(s, "ssl")
	switch {
	case cert && allowInvalidTLS:
		// Verification was already off, so the certificate is not
		// something this option can fix: either the failure is not the
		// certificate after all, or something else rejects it.
		return "tls_option_ignored", fmt.Sprintf(
			"%s did not load even with certificate verification disabled for it, "+
				"so the certificate is not what stopped it; check that the address "+
				"is the application's and that the Ghost can reach it", origin)
	case cert:
		return "certificate", fmt.Sprintf(
			"%s presented a certificate Chromium would not accept, so no page was "+
				"loaded. If this application's certificate is expected and the "+
				"engagement authorises it, turn on the account's "+
				"\"accept an invalid TLS certificate\" option and replay", origin)
	case strings.Contains(s, "blockedbyclient") || strings.Contains(s, "err_blocked"):
		return "blocked", fmt.Sprintf("the browser refused the request to %s before a page "+
			"was produced; the recording is scoped to that origin only, so a "+
			"redirect or subresource elsewhere is expected to be blocked", origin)
	case strings.Contains(s, "redirect"):
		return "refused_redirect", fmt.Sprintf("%s redirected somewhere the replay may not "+
			"follow (the flow stays on the recorded origin); the page was not opened", origin)
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return "timeout", fmt.Sprintf("%s did not answer before the browser gave up; the "+
			"application may be slow or the Ghost's path to it may be blocked", origin)
	case strings.Contains(s, "err_connection") || strings.Contains(s, "err_name") ||
		strings.Contains(s, "err_address") || strings.Contains(s, "net::err") ||
		strings.Contains(s, "no such host") || strings.Contains(s, "connection refused"):
		return "unreachable", fmt.Sprintf("%s could not be reached from the Ghost, so no page "+
			"was loaded; check the Ghost's network path to the application", origin)
	}
	return "unknown", fmt.Sprintf("%s could not be opened by the replay browser, and the "+
		"reason was not one of the classes this runner recognises", origin)
}
