package livedriver

// Player: run a recorded flow in a fresh browser, and say what the page was.
//
// # What this refuses to be
//
// It does not decide whether a sign-in worked. It walks the flow, types
// what it is given, and reports `pageFacts` -- status, final URL, whether
// a credential field is still showing, whether the browser holds a cookie
// for the origin, and whatever went wrong. `app/credsession.judge` rules on
// those, on the server, so the verdict and the reason are in one place and
// can be examined without a browser.
//
// # Where the values come from
//
// Not from the task arguments. A `ValueSource` is asked for one step's
// value at a time, over the sealed channel, and the caller's AAD binds
// each answer to the request that asked for it (see
// `client.FetchSessionStep`). So this package never receives more than the
// step it is standing on, and nothing it holds is written anywhere.
//
// # Scope
//
// `origin` is the application this account belongs to. Every navigation
// is checked against it here as well as on the server, for the reason two
// locks on one door exist: a redirect the server approved by URL can land
// the browser elsewhere, and `finalURL` differing from what was asked for
// within the same origin is the application's own business while a
// different host is not.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// ReplayPlanWire is the plan a replay is started with.
//
// The plan is sealed because its optional grant authorizes cookie use.
// Steps contain value names, not the values themselves.
//
// # force_fresh
//
// A trace-derived flow has never run, so its first replay must not use a
// held cookie jar even when one is valid: a restored jar that happened to
// work would report success for a flow nobody had exercised. When the
// field is true the grant is not even offered (`plan_for` omits it) and
// this runner refuses one that arrives anyway -- two places, because the
// runner's own refusal is what survives a plan built by an older server.
//
// # allow_invalid_tls
//
// The account's stored, per-origin option. It is copied into `Options`
// before the FIRST browser starts, so every browser this replay opens --
// sign-in, cookie proof, anonymous control, protected visit -- verifies
// the same way. A mixed set of browsers would be testing two applications.
type ReplayPlanWire struct {
	URL       string `json:"url"`
	Account   int    `json:"account_id"`
	StepCount int    `json:"step_count"`
	Steps     []Step `json:"steps"`
	Grant     string `json:"grant,omitempty"`
	VisitPath string `json:"visit_path,omitempty"`
	//: Run the flow even if a held session is valid. See the type comment.
	ForceFresh bool `json:"force_fresh,omitempty"`
	//: Certificate verification off for `URL`'s origin only.
	AllowInvalidTLS bool `json:"allow_invalid_tls,omitempty"`
}

// SessionValue is one fetched step: what to do, and -- for a fill -- what
// to type. `Secret` names the value rather than describing it, so a
// runner's error can say WHICH value failed without saying what it was.
type SessionValue struct {
	Kind     string `json:"kind"`
	URL      string `json:"url,omitempty"`
	Selector string `json:"selector,omitempty"`
	Value    string `json:"value,omitempty"`
	Expect   string `json:"expect,omitempty"`
	Name     string `json:"name,omitempty"`
	From     string `json:"from,omitempty"`
	Secret   string `json:"secret,omitempty"`
	Ms       int    `json:"ms,omitempty"`
}

// ValueSource answers for one step of the recorded flow.
//
// `kind` and `selector` are supplied so a source can tell a `fill` from a
// click without being sent the whole flow; `secret` is the name the flow
// refers to. A source that cannot supply a value returns an error, and
// the replay stops: typing an empty password and then reporting "not
// authenticated" would blame the account for our own failure.
type ValueSource func(ctx context.Context, i int, step Step) (string, error)

// fail records a PUBLISHED reason the browser could not finish.
func (r *PlayResult) fail(reason string) { r.Facts.Error = reason }

// failUnclassified records that a browser stage failed without saying what
// it said. The stage is the reviewer's whole answer: everything after it is
// something this runner cannot safely quote.
func (r *PlayResult) failUnclassified(stage string) {
	r.Facts.Error = stage + " (the browser did not say why in a form that " +
		"can be repeated here)"
}

// PlayResult is what one replay produced.
type PlayResult struct {
	//: The facts the server judges on.
	Facts pageFacts `json:"facts"`
	//: The cookies to keep, when the page looked signed in. Each with its
	//: own domain and path -- see `cookiesFor`.
	Cookies []map[string]any `json:"cookies"`
	//: How many steps ran out of how many, and the first one that did not.
	Ran int `json:"ran"`
	Of  int `json:"of"`
	//: The first step that did not run, and why. Empty on a complete flow.
	Failed string `json:"failed,omitempty"`
	//: The class of the first step that failed (see `NavigateError`), or
	//: "" when the browser could not be opened by `Error` instead.
	FailedClass string `json:"failed_class,omitempty"`
	//: Why the browser could not finish at all, when that is the answer.
	//:
	//: Only ever a PUBLISHED sentence: a fixed description of a browser
	//: stage, or a class of navigation failure. Never an error from the
	//: page, from a step, or from Chromium -- those carry selectors, URLs
	//: with queries, and (from the sealed channel) response bodies, and the
	//: server files this field into a durable task result. Use `fail` and
	//: `failClass`; the field is exported because the server's dict shape
	//: needs it, and assigning it directly is what this type exists to stop.
	Error string       `json:"error,omitempty"`
	Visit *VisitResult `json:"visit,omitempty"`
}

// VisitResult intentionally has no page-controlled strings. Counts of visible
// surfaces and the document status can establish authorization differences
// without putting reflected passwords, tokens, or private free text in spools.
type VisitResult struct {
	Status         int  `json:"status"`
	ExactPath      bool `json:"exact_path"`
	Observed       bool `json:"observed"`
	Headings       int  `json:"headings"`
	Links          int  `json:"links"`
	Forms          int  `json:"forms"`
	Inputs         int  `json:"inputs"`
	PasswordInputs int  `json:"password_inputs"`
	FileInputs     int  `json:"file_inputs"`
	Buttons        int  `json:"buttons"`
}

var visitPathPattern = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)

func validVisitPath(path string) bool {
	if len(path) > 512 || !visitPathPattern.MatchString(path) || strings.Contains(path, "//") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

// Play runs the flow. -> the result.
//
// A step that fails stops the replay and is reported; nothing is guessed
// and no later step runs against a page that is not in the state the flow
// expected. `By` is the account origin the flow may stay inside.
func Play(parent context.Context, opt Options, origin string,
	steps []Step, values ValueSource, perStep time.Duration) PlayResult {
	res := PlayResult{Of: len(steps)}
	if perStep <= 0 {
		perStep = 25 * time.Second
	}
	opt.Origin = origin
	bctx, closeAll, err := start(parent, opt)
	if err != nil {
		// The message names the browser binary or a missing one and can
		// quote the operator's argument; nothing a page controls is in it.
		res.fail("the browser could not be started: no usable Chromium on " +
			"this host, or the named one could not be run")
		return res
	}
	defer closeAll()

	ctx, cancel := context.WithTimeout(bctx, perStep*time.Duration(len(steps)+2))
	defer cancel()

	tracker := &StatusTracker{}
	tracker.listen(ctx)

	if err := chromedp.Run(ctx, networkOn(), pageOn()); err != nil {
		res.failUnclassified("the browser could not be prepared")
		return res
	}
	if err := gateRequests(ctx, origin); err != nil {
		res.fail("the replay could not confine the browser to the account's origin")
		return res
	}
	if err := viewport(ctx, opt.w(), opt.h()); err != nil {
		res.failUnclassified("the browser viewport could not be set")
		return res
	}

	want := OriginKey(origin)
	attempted := false
	_, documentAtOpen := tracker.observation()
	observedOutcome := false
	for i, step := range steps {
		// A trace-derived flow may explicitly visit the protected page to
		// evaluate its marker. Preserve a challenge or an explicit document
		// denial produced by the preceding interaction before that visit
		// replaces it with another page.
		if attempted && i == len(steps)-2 && step.Kind == "goto" &&
			steps[i+1].Kind == "check" && step.URL == steps[i+1].URL && OriginKey(step.URL) == want {
			// A same-URL SPA updates the current document after submission.
			// Reloading now can cancel the very request we need to verify.
			// Keep the explicit visit as a fallback for flows that need it.
			if safeURL(Location(ctx)) == safeURL(step.URL) &&
				waitForMarker(ctx, steps[i+1], min(perStep, markerWait), true) {
				res.Ran++
				continue
			}
			status, documents := tracker.observation()
			if visible(ctx, otpSelector) || documents != documentAtOpen && (status == http.StatusUnauthorized || status == http.StatusForbidden) {
				observedOutcome = true
				break
			}
		}
		if err := playOne(ctx, i, step, want, values, perStep); err != nil {
			res.FailedClass, res.Failed = stepFailure(i, step, err, origin, opt.AllowInvalidTLS)
			break
		}
		res.Ran++
		switch step.Kind {
		case "goto":
			attempted = false
			_, documentAtOpen = tracker.observation()
		case "click", "press":
			attempted = true
		}
	}
	if res.Failed == "" && !observedOutcome && len(steps) > 0 {
		last := steps[len(steps)-1]
		status := tracker.get()
		if last.Kind == "check" && status != http.StatusUnauthorized && status != http.StatusForbidden {
			waitForMarker(ctx, last, min(perStep, markerWait), true)
		}
	}
	res.Facts = facts(ctx, tracker.get(), origin)
	for _, step := range steps {
		if step.Kind == "check" && !observedOutcome {
			res.Facts.Positive = visible(ctx, step.Selector) && safeURL(res.Facts.FinalURL) == safeURL(step.URL)
		}
	}
	if res.Facts.Error == "" && res.Failed != "" {
		// A flow that stopped part way is not a page to rule on: say so
		// rather than letting `judge` call the landing page public.
		res.Facts.Error = res.Failed
	}
	if res.Facts.Error == "" && res.Facts.Positive && !res.Facts.PasswordField && !res.Facts.MFA && res.Facts.SessionCookie {
		res.Cookies = cookiesFor(ctx, origin)
	}
	return res
}

// The published per-step sentences. They are constants and their syntax is
// assembled here rather than at the call sites so the durable-result gate in
// the runner can recognise a real one instead of trusting a prefix: a prefix
// cannot tell "step 2 (fill): the recorded value could not be fetched..." from
// the same opening with anything at all appended after it.
const (
	pubScope = "step %d (goto): the recorded flow navigates outside %s, " +
		"which a replay may not follow"
	pubHuman = "step %d (human): this recorded step needs a person at the " +
		"browser, so the replay stopped there"
	pubValue = "step %d (fill): the recorded value could not be fetched over " +
		"the sealed channel, so nothing was typed; the replay stopped"
	pubOther = "step %d (%s) did not run; the browser's own message is not " +
		"repeated here"
)

// PublishedStep matches `text` against the per-step sentences above, with
// `i` the 0-based step and `kind` its step kind. `origin` is the account's
// origin. -> whether `text` is exactly one of them.
//
// This is what the runner files: the question "may this be published" is
// answered by re-deriving the sentence and comparing, so the answer cannot
// drift from what the driver actually writes.
func PublishedStep(text string, i int, kind, origin string) bool {
	want := []string{
		fmt.Sprintf(pubScope, i+1, OriginKey(origin)),
		fmt.Sprintf(pubHuman, i+1),
		fmt.Sprintf(pubValue, i+1),
		fmt.Sprintf(pubOther, i+1, kind),
	}
	for _, w := range want {
		if text == w {
			return true
		}
	}
	return false
}

// StepKindFor is the step kind `PublishedStep` needs, from the plan the
// runner already holds. Kept here so the runner does not index a flow it was
// told not to trust.
func StepKindFor(steps []Step, i int) string {
	if i < 0 || i >= len(steps) {
		return ""
	}
	return steps[i].Kind
}

// stepFailure is why step `i` did not run, in text that may be filed.
//
// Only THREE kinds of error earn a detailed sentence:
//
//   - a `goto` that the browser could not complete, which `NavigateError`
//     classifies (certificate, redirect, unreachable...). The diagnosis is
//     the point of the sentence, and it carries the origin only;
//   - a `goto` the FLOW asked for outside the account's origin, which is
//     `flow_scope`. Its error is rebuilt here from the normalised origin so
//     the flow's own URL -- which may carry a query -- is not repeated;
//   - the runner's own fixed sentences: a `human` checkpoint, and the
//     sealed channel failing to supply a value (which may carry the
//     server's error, including a body).
//
// EVERYTHING else is described by step position and kind alone. A click
// that found no element quotes the selector from the page, and a fill's
// error can quote the response of the step fetch; both would end up in a
// durable task result.
func stepFailure(i int, s Step, err error, origin string, allowInvalidTLS bool) (class, text string) {
	var scoped *flowScopeError
	if errors.As(err, &scoped) {
		return "flow_scope", fmt.Sprintf(pubScope, i+1, OriginKey(origin))
	}
	if s.Kind == "goto" {
		return NavigateError(err, origin, allowInvalidTLS)
	}
	if s.Kind == "human" {
		return "human", fmt.Sprintf(pubHuman, i+1)
	}
	if s.Kind == "fill" && errors.Is(err, errValueUnavailable) {
		return "value_unavailable", fmt.Sprintf(pubValue, i+1)
	}
	return "unclassified", fmt.Sprintf(pubOther, i+1, s.Kind)
}

// errValueUnavailable wraps a `values` error so `stepFailure` can recognise
// the sealed channel's failure WITHOUT quoting it.
var errValueUnavailable = errors.New("step value unavailable")

// playOne walks one step, within the step's own deadline.
//
// The deadline is `chromedp.Run`'s, not a plain `context.WithTimeout`:
// chromedp resolves its executor out of the context it is RUN with, and a
// derived deadline context has none -- every call inside would fail with
// "invalid context", several frames from anything that says why. So each
// step is bounded where it is executed.
func playOne(ctx context.Context, i int, s Step, want string,
	values ValueSource, perStep time.Duration) error {
	//: One step's work, executed under the step's own deadline.
	run := func(actions ...chromedp.Action) error {
		sctx, cancel := context.WithTimeout(ctx, perStep)
		defer cancel()
		return chromedp.Run(sctx, actions...)
	}

	switch s.Kind {
	case "goto":
		if OriginKey(s.URL) != want {
			// Not this origin is a refusal by the FLOW, not by the
			// browser, so it is named as one instead of being classified
			// as the application failing to answer.
			return &flowScopeError{url: s.URL}
		}
		if err := run(chromedp.Navigate(s.URL), chromedp.Sleep(600*time.Millisecond)); err != nil {
			return err
		}
		return nil

	case "wait":
		if s.Ms <= 0 || s.Ms > 20000 {
			return fmt.Errorf("wait of %dms is not allowed", s.Ms)
		}
		time.Sleep(time.Duration(s.Ms) * time.Millisecond)
		return nil

	case "human":
		return fmt.Errorf("this recorded step needs a person at the browser")
	case "check":
		// The verdict is the server's. Nothing to do here but stop.
		return nil

	case "fill":
		if err := run(chromedp.WaitVisible(s.Selector, chromedp.ByQuery),
			chromedp.WaitEnabled(s.Selector, chromedp.ByQuery)); err != nil {
			return err
		}
		// The value comes from the caller, under the step's deadline --
		// it is a fetch over the sealed channel, and a stalled one must
		// end the step rather than the flow.
		sctx, cancel := context.WithTimeout(ctx, perStep)
		v, err := values(sctx, i, s)
		cancel()
		if err != nil {
			// Wrapped, and the cause is kept off the filed text by
			// `stepFailure`: the server's error can quote a response body.
			return fmt.Errorf("%w: the sealed channel answered with an "+
				"error", errValueUnavailable)
		}
		fctx, fcancel := context.WithTimeout(ctx, perStep)
		var focused bool
		focusErr := evalJSON(fctx, `(() => {
  const el = document.querySelector(`+quote(s.Selector)+`);
  if (!el) return "false";
  el.focus();
  return String(document.activeElement === el);
})()`, &focused)
		fcancel()
		if focusErr != nil {
			return focusErr
		}
		if !focused {
			return fmt.Errorf("the recorded field could not be focused")
		}
		if err := typeTextWith(ctx, perStep, v); err != nil {
			return err
		}
		return nil

	case "press":
		return pressKeyWith(ctx, perStep, s.Selector)

	case "capture":
		// A capture is a statement about a value that was typed at
		// record time; on replay there is nothing to capture, and the
		// value it named has already been supplied by `fill`.
		return nil

	case "click":
		if err := run(chromedp.WaitVisible(s.Selector, chromedp.ByQuery),
			chromedp.WaitEnabled(s.Selector, chromedp.ByQuery)); err != nil {
			return err
		}
		return clickSelectorWith(ctx, perStep, s.Selector)
	}
	return fmt.Errorf("%q is not a step a replay understands", s.Kind)
}

// flowScopeError is a goto the flow itself asks for outside the account's
// origin. It is checked before the browser is asked, so there is no
// certificate or redirect to classify: the flow is wrong, not the site.
type flowScopeError struct{ url string }

func (e *flowScopeError) Error() string {
	return fmt.Sprintf("it navigates to %s, outside this account's application", e.url)
}

// quote is the JSON encoding of a string, for splicing into a page
// expression. The encoder does the quoting, so a selector containing a
// quote or a backslash cannot escape into code.
func quote(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

// clickSelectorWith clicks the element a selector names, under a fresh
// deadline.
//
// Through `Input.dispatchMouseEvent` at the element's own centre, for the
// reason `clickPoint` gives: a page may check `isTrusted`, and a
// synthesized DOM click fails there in a way that reads as a broken
// button. Scroll first, so the box is a viewport point.
func clickSelectorWith(ctx context.Context, d time.Duration, sel string) error {
	ectx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var box struct {
		X float64 `json:"x"`
		Y float64 `json:"y"`
	}
	// A JSON string, never an object: see `evalJSON` for why an object
	// target decodes nothing and leaves the box at 0,0 -- which reads
	// downstream as "the button is not there", on a page where it is.
	js := `(() => {
  const el = document.querySelector(` + quote(sel) + `);
  if (!el) return "null";
  el.scrollIntoView({block: "center", inline: "center"});
  const r = el.getBoundingClientRect();
  if (r.width === 0 || r.height === 0) return "null";
  return JSON.stringify({x: r.left + r.width / 2, y: r.top + r.height / 2});
})()`
	if err := evalJSON(ectx, js, &box); err != nil {
		return fmt.Errorf("no visible element matches %q on this page now "+
			"(%v)", sel, err)
	}
	if err := clickPoint(ectx, box.X, box.Y); err != nil {
		return err
	}
	// A form submission is a navigation; give the browser the moment it
	// needs before the next step reads the page it just left. Without
	// this, a `check` immediately after a submit reads the OLD document
	// and calls a successful sign-in "still showing the form".
	time.Sleep(700 * time.Millisecond)
	return nil
}

// originKey normalises a URL to `scheme://host[:port]`, or "".
//
// The default ports are folded, so `https://app:443` and `https://app`
// are one origin -- the browser agrees, and a comparison that did not
// would refuse a legitimate redirect.
func originKey(u *url.URL) string {
	if u == nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	def := "80"
	if u.Scheme == "https" {
		def = "443"
	}
	if port == "" || port == def {
		return u.Scheme + "://" + host
	}
	return u.Scheme + "://" + strings.ToLower(u.Host)
}

// OriginKey is `originKey` from a string: the shape the server sends.
func OriginKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return originKey(u)
}

// Verify opens a clean browser with only the recorded cookies and visits the
// page whose positive element the operator marked. Cookies are planted as
// browser cookies, not as a request header.
func Verify(parent context.Context, opt Options, origin string, check Step, jar []map[string]any) PlayResult {
	return verifyAndVisit(parent, opt, origin, check, jar, "")
}

const markerWait = 5 * time.Second

// waitForMarker lets an asynchronously rendered page settle without assuming
// that the document's load event completed the application. Anonymous control
// also waits for the marker: a blank shell at first paint is not a denial.
func waitForMarker(parent context.Context, check Step, limit time.Duration, signedIn bool) bool {
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if signedIn && visible(ctx, otpSelector) {
			return false
		}
		if safeURL(Location(ctx)) == safeURL(check.URL) && visible(ctx, check.Selector) {
			if !signedIn {
				return true
			}
			var password bool
			if err := chromedp.Run(ctx, chromedp.Evaluate("("+jsPasswordField+")()", &password)); err == nil && !password {
				return true
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

// VerifiedVisit restores the jar and verifies the protected marker again, then
// navigates in this same confined Chromium profile. No input is dispatched.
func VerifiedVisit(parent context.Context, opt Options, origin string, check Step, jar []map[string]any, path string) *VisitResult {
	if !validVisitPath(path) {
		return &VisitResult{}
	}
	out := verifyAndVisit(parent, opt, origin, check, jar, path)
	if out.Visit == nil {
		return &VisitResult{}
	}
	return out.Visit
}

func verifyAndVisit(parent context.Context, opt Options, origin string, check Step, jar []map[string]any, path string) PlayResult {
	var res PlayResult
	opt.Origin = origin
	bctx, closeAll, err := start(parent, opt)
	if err != nil {
		res.fail("the browser could not be started: no usable Chromium on " +
			"this host, or the named one could not be run")
		return res
	}
	defer closeAll()
	ctx, cancel := context.WithTimeout(bctx, 35*time.Second)
	defer cancel()
	tracker := &StatusTracker{}
	tracker.listen(ctx)
	if err := chromedp.Run(ctx, networkOn(), pageOn()); err != nil {
		res.failUnclassified("the browser could not be prepared")
		return res
	}
	if gateRequests(ctx, origin) != nil || OriginKey(check.URL) != OriginKey(origin) {
		res.fail("the session's origin is not the account's, so it was not used")
		return res
	}
	params := make([]*network.CookieParam, 0, len(jar))
	for _, c := range jar {
		name, _ := c["name"].(string)
		value, _ := c["value"].(string)
		domain, _ := c["domain"].(string)
		path, _ := c["path"].(string)
		if !cookieInOrigin(&network.Cookie{Domain: domain}, origin) {
			continue
		}
		secure, _ := c["secure"].(bool)
		httpOnly, _ := c["http_only"].(bool)
		sameSite, _ := c["same_site"].(string)
		p := &network.CookieParam{Name: name, Value: value, URL: origin + "/", Path: path, Secure: secure, HTTPOnly: httpOnly, SameSite: network.CookieSameSite(sameSite)}
		if strings.HasPrefix(domain, ".") {
			p.Domain = domain
		}
		if exp, ok := c["expires"].(float64); ok && exp > 0 {
			at := cdp.TimeSinceEpoch(time.Unix(int64(exp), 0))
			p.Expires = &at
		}
		params = append(params, p)
	}
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error { return network.SetCookies(params).Do(ctx) })); err != nil {
		res.failUnclassified("the held session cookies could not be restored")
		return res
	}
	if err := navigate(ctx, check.URL, 600*time.Millisecond); err != nil {
		// The jar is planted but the page never opened. Classified so a
		// reviewer is told it was the certificate, not the session: the
		// two fixes are opposite, and "could not visit" sends them to the
		// wrong one.
		_, res.Facts.Error = NavigateError(err, origin, opt.AllowInvalidTLS)
		return res
	}
	waitForMarker(ctx, check, markerWait, len(params) > 0)
	res.Facts = facts(ctx, tracker.get(), origin)
	res.Facts.Positive = visible(ctx, check.Selector) && safeURL(res.Facts.FinalURL) == safeURL(check.URL)
	if res.Facts.Positive && !res.Facts.PasswordField && !res.Facts.MFA && res.Facts.SessionCookie {
		res.Cookies = cookiesFor(ctx, origin)
	}
	if path != "" && res.Facts.Positive && !res.Facts.PasswordField && !res.Facts.MFA && res.Facts.SessionCookie && res.Facts.Status >= 200 && res.Facts.Status < 400 {
		v := &VisitResult{}
		res.Visit = v
		want := origin + path
		tracker.mu.Lock()
		tracker.status = 0
		tracker.mu.Unlock()
		if navigate(ctx, want, 600*time.Millisecond) != nil {
			return res
		}
		var loc string
		if chromedp.Run(ctx, chromedp.Location(&loc)) != nil || OriginKey(loc) != OriginKey(origin) {
			return res
		}
		v.Status = tracker.get()
		v.ExactPath = loc == want
		if !v.ExactPath || v.Status < 100 || v.Status > 599 {
			return res
		}
		// A fixed set of selectors, no text/attributes/values, and the Go
		// recipient accepts only bounded integers even on a hostile page.
		var counts []int
		if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
          const visible = e => {const r=e.getBoundingClientRect(),s=getComputedStyle(e);return r.width>0 && r.height>0 && s.visibility!=='hidden' && s.display!=='none'};
          return ['h1,h2,h3,h4,h5,h6','a[href]','form','input,textarea,select','input[type=password]','input[type=file]','button,input[type=submit]'].map(s=>Math.min(1000,Array.from(document.querySelectorAll(s)).filter(visible).length));
        })()`, &counts)); err != nil || len(counts) != 7 {
			return res
		}
		for _, n := range counts {
			if n < 0 || n > 1000 {
				return res
			}
		}
		v.Headings, v.Links, v.Forms, v.Inputs, v.PasswordInputs, v.FileInputs, v.Buttons = counts[0], counts[1], counts[2], counts[3], counts[4], counts[5], counts[6]
		v.Observed = true
	}
	return res
}

// A marker visible in a fresh browser without the held jar does not prove
// authentication, even when the page sets a cookie. A missing/failed
// anonymous observation is unknown, not a successful negative control.
func AnonymousDenied(ctx context.Context, opt Options, origin string, check Step) bool {
	anon := Verify(ctx, opt, origin, check, nil)
	return anon.Facts.Error == "" && anon.Facts.Status >= 200 && anon.Facts.Status < 500 && !anon.Facts.Positive && OriginKey(anon.Facts.FinalURL) == OriginKey(origin)
}

// CookieProof checks a new profile, not the browser that signed in. A
// site can keep its login in localStorage and also set an analytics
// cookie; the original tab looking signed in does not make that cookie
// a transferable session.
func CookieProof(ctx context.Context, opt Options, origin string, check Step, jar []map[string]any) []map[string]any {
	if len(jar) == 0 {
		return nil
	}
	proof := Verify(ctx, opt, origin, check, jar)
	f := proof.Facts
	if f.Error == "" && f.Status >= 200 && f.Status < 400 && f.Positive && !f.PasswordField && !f.MFA && f.SessionCookie {
		return proof.Cookies
	}
	return nil
}
