package tasks

// A recorded sign-in, replayed.
//
// # Why this is a task and a recording is not
//
// A replay is one thing that happens once and reports: open a fresh
// browser, walk the flow, type the values, say what the page was. That is
// exactly what a task is -- claimed, run, reported -- and it gets the
// queue's scope gate, the ROE ceiling, the retry policy and the task list
// for free.
//
// A recording is a person driving a browser for as long as they take, so
// it is not: it is a stream on the Ghost's shell tunnel, and its runner
// here only exists so the server has a kind to refuse a recording queued
// as a task. Pointing `browser_record` at a task queue would put an
// operator's browser behind a queue and leave a `claimed` row for ever
// when they closed the tab.
//
// # What the agent is told, and what it fetches
//
// `url` and `account_id` are in the arguments, so the scope gate can rule
// on the application (`browserkinds` declares `url` as the key for this
// reason) and so the task list says what it is for. The FLOW is not:
// its steps name the values, and `agent_tasks.args` is a column the tasks
// list renders in full. The sealed plan carries step metadata; fill
// values are fetched only if replay reaches the corresponding step.
//
// # Where the verdict is
//
// Not here. This runner reports FACTS -- status, final URL, whether a
// credential field was showing, whether a cookie exists -- and
// `app/credsession.judge` rules on them. Two reasons: the rule and its
// wording live where the UI and the agent's tool can both read them, and
// "authenticated" is a claim about a client's application that should not
// be made by a runner nobody can see.

import (
	"context"
	"fmt"
	neturl "net/url"
	"strings"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/livedriver"
	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// ReplayPlan is set by the agent loop: it fetches the task's plan over
// the sealed channel, the same way TaskSecret does for a proof.
//
// A variable rather than a parameter because `Runner`'s signature is
// fixed and shared by twenty tools; the agent loop sets it once.
var ReplayPlan func(ctx context.Context, taskID int64) (*livedriver.ReplayPlanWire, error)

// ReplayStep is set by the agent loop: the nth step of the flow, with the
// value to type or the element to act on.
var ReplayStep func(ctx context.Context, taskID int64, n int) (*livedriver.SessionValue, error)

var BrowserSession func(ctx context.Context, taskID int64, body any, out any) error

// runBrowserRecord refuses a recording in the task queue, in words that say
// where a recording actually happens.
func runBrowserRecord(_ context.Context, _ map[string]any, _ string) Result {
	return failed("a recording is not a task: it is a live browser a person " +
		"drives from the Credentials tab, over the ghost's shell tunnel. " +
		"Queueing one would put an operator behind a queue and leave a " +
		"claimed task open for as long as they took.")
}

// runBrowserReplay walks a recorded sign-in in a fresh browser.
func runBrowserReplay(ctx context.Context, args map[string]any, _ string) Result {
	taskID := intOr(args, TaskIDKey, 0)
	if taskID <= 0 {
		return failed("browser_replay needs the task id the agent stamps; " +
			"without it the recorded flow cannot be fetched")
	}
	if ReplayPlan == nil || ReplayStep == nil || BrowserSession == nil {
		return failed("this agent cannot fetch a recorded flow (it may be " +
			"older than the feature); nothing was attempted, so nothing at " +
			"the target changed")
	}
	plan, err := ReplayPlan(ctx, int64(taskID))
	if err != nil {
		return failed("could not fetch the replay plan")
	}
	if !webURL(plan.URL) {
		return failed("the sealed plan does not name an HTTP(S) origin")
	}

	// Only metadata comes with the plan. A held session is checked without
	// opening a single password; on replay the fill step fetches its value.
	steps := plan.Steps
	if len(steps) == 0 || len(steps) != plan.StepCount {
		return failed("the recorded flow metadata does not match the plan")
	}

	// Both settings come from the SEALED PLAN, not from the task args: the
	// plan is read under the account row lock when the task starts, so a
	// certificate setting changed after queueing is either in the plan or
	// waited for, and never applied to half of one run.
	//
	// They go into `opt` once, before any browser starts, and every browser
	// this runner opens below takes its options from that one value:
	// `Play` for the sign-in, `Verify` for a held jar, `CookieProof` for the
	// transferable-cookie check, `AnonymousDenied` for the negative control
	// and `VerifiedVisit` for the protected page. A browser opened with
	// verification on in that set would be judging a different application
	// than the one just signed in.
	opt := livedriver.Options{
		Browser:         str(args, "browser"),
		UserAgent:       userAgent(args),
		Width:           intOr(args, "width", 1280),
		Height:          intOr(args, "height", 800),
		AllowInvalidTLS: plan.AllowInvalidTLS,
	}
	values := func(ctx context.Context, i int, s livedriver.Step) (string, error) {
		got, err := ReplayStep(ctx, int64(taskID), i)
		if err != nil {
			return "", err
		}
		if got.Value == "" {
			// An empty value where the flow asked for one would type
			// nothing and then report "not authenticated", blaming the
			// account for our own missing value.
			return "", fmt.Errorf("no value for %q", s.Secret)
		}
		if got.Kind != s.Kind || got.Secret != s.Secret || got.Selector != s.Selector {
			return "", fmt.Errorf("the recorded fill changed while the task was running")
		}
		return got.Value, nil
	}

	var out livedriver.PlayResult
	reused := false
	// A clean validation never redeems a held session, even if the plan
	// still carries a grant. The reusable path is unchanged.
	if !plan.ForceFresh && plan.Grant != "" {
		var held struct {
			Cookies []map[string]any `json:"cookies"`
			Origin  string           `json:"origin"`
		}
		if err := BrowserSession(ctx, int64(taskID), map[string]any{"action": "redeem", "handle": plan.Grant}, &held); err != nil {
			return failed("the session grant could not be redeemed")
		}
		if held.Origin != originOf(plan.URL) {
			return failed("session grant origin mismatch")
		}
		for _, step := range steps {
			if step.Kind == "check" {
				out = livedriver.Verify(ctx, opt, held.Origin, step, held.Cookies)
			}
		}
		reused = out.Facts.Error == "" && !out.Facts.MFA && out.Facts.Positive && !out.Facts.PasswordField && out.Facts.SessionCookie && out.Facts.Status >= 200 && out.Facts.Status < 400
	}
	if !reused {
		out = livedriver.Play(ctx, opt, originOf(plan.URL), steps, values, 25*time.Second)
	}
	if out.Facts.Positive {
		for _, step := range steps {
			if step.Kind != "check" {
				continue
			}
			if !reused {
				out.Cookies = livedriver.CookieProof(ctx, opt, originOf(plan.URL), step, out.Cookies)
			}
			if len(out.Cookies) == 0 || !livedriver.AnonymousDenied(ctx, opt, originOf(plan.URL), step) {
				out.Facts.Positive = false
				out.Cookies = nil
				out.Facts.Error = "could not verify that the signed-in marker was private"
			}
		}
	}
	// Page-controlled paths and error text are not suitable for persistent
	// task state. The browser has already matched the exact protected URL.
	//
	// What replaces them is NOT everything the driver said: only a
	// PUBLISHED reason. `livedriver` produces those for the cases where the
	// diagnosis is both actionable and safe -- a classified navigation
	// failure, a flow-scope refusal, a `human` checkpoint, an unavailable
	// sealed value, and the runner's own fixed marker sentence -- and
	// `publishable` is the gate that keeps anything else from being filed.
	// A click's "no element matches #pw-<customer-value>" and a step
	// fetch's response body never reach here in a repeatable form, and
	// truncating them (which this used to do) kept the page-controlled
	// part of the message and only shortened it.
	out.Facts.FinalURL = livedriver.OriginKey(out.Facts.FinalURL)
	out.Facts.Origin = originOf(plan.URL)
	out.Facts.Error = publishable(out.Facts.Error, plan, out.Ran)
	out.Failed = publishable(out.Failed, plan, out.Ran)
	var filed struct {
		State     string `json:"state"`
		SessionID int    `json:"session_id"`
	}
	if err := BrowserSession(ctx, int64(taskID), map[string]any{"action": "file", "facts": out.Facts, "cookies": out.Cookies}, &filed); err != nil {
		return failed("the sealed browser-session result could not be filed")
	}

	// Task results are durable and visible: only facts and the session id.
	payload := map[string]any{
		"account_id": plan.Account,
		"url":        originOf(plan.URL),
		"facts": map[string]any{
			"origin":         out.Facts.Origin,
			"status":         out.Facts.Status,
			"final_url":      out.Facts.FinalURL,
			"password_field": out.Facts.PasswordField,
			"session_cookie": out.Facts.SessionCookie,
			"positive":       out.Facts.Positive,
			"mfa":            out.Facts.MFA,
			"error":          out.Facts.Error,
		},
		"steps_ran":  out.Ran,
		"steps_of":   out.Of,
		"reused":     reused,
		"fresh":      plan.ForceFresh,
		"state":      filed.State,
		"session_id": filed.SessionID,
	}
	if plan.VisitPath != "" && filed.State == "authenticated" && filed.SessionID > 0 {
		for _, step := range steps {
			if step.Kind == "check" {
				payload["visit"] = livedriver.VerifiedVisit(ctx, opt, originOf(plan.URL), step, out.Cookies, plan.VisitPath)
				break
			}
		}
	}
	sum := fmt.Sprintf("browser_replay: %d of %d steps, page %d",
		out.Ran, out.Of, out.Facts.Status)
	if out.Failed != "" {
		// `out.Failed` has already been through `publishable`; the summary
		// is filed too, so it must be the same text as the payload's.
		sum += "; stopped: " + out.Failed
	}
	// `done` even when the page was not signed in: "the application
	// answered this way" is a result, and the server's judgement decides
	// what it means. `failed` is reserved for the runner not being able
	// to carry the instruction out at all.
	return Result{Status: "done", Output: recon.JSON(payload), Summary: trunc(sum, 400)}
}

// publishable is the durable-result gate for a reason.
//
// The rule it enforces: a result may say what KIND of thing happened, in
// words this repository wrote, and may name the account's origin. It may not
// carry a selector, a path, a query, a header, a body, a certificate subject
// or a value. Text is not made safe by being short, so nothing is accepted by
// prefix -- an earlier version matched "step " and filed whatever followed it.
//
// A reason is published only if it is EXACTLY one of the sentences the driver
// writes for this plan:
//
//   - a per-step sentence, re-derived by `livedriver.PublishedStep` from the
//     step index, kind and origin this runner already has;
//   - a classified navigation failure, recognised by `livedriver.NavigateError`
//     recognising it (the function that wrote it, asked whether it would);
//   - the runner's own fixed sentences, matched whole.
//
// Everything else becomes the generic sentence. Defaulting the other way is
// how a page-derived string gets filed the first time an error class is added.
func publishable(text string, plan *livedriver.ReplayPlanWire, ran int) string {
	const generic = "the replay browser could not carry out the recorded step; " +
		"the reason is not repeated here because it may echo application text"
	if text == "" {
		return ""
	}
	one := text
	if i := strings.IndexByte(one, '\n'); i >= 0 {
		one = one[:i]
	}
	one = strings.TrimSpace(one)
	if len(one) > 300 {
		return generic
	}
	if fixedReasons[one] {
		return one
	}
	if plan != nil {
		if livedriver.PublishedStep(one, ran, livedriver.StepKindFor(plan.Steps, ran), originOf(plan.URL)) {
			return one
		}
		if _, published := livedriver.NavigateError(errQuote(one), originOf(plan.URL), plan.AllowInvalidTLS); published == one {
			return one
		}
	}
	return generic
}

// fixedReasons are the runner's and driver's whole-sentence reasons that are
// not parameterised. Matched exactly, not by prefix.
var fixedReasons = map[string]bool{
	"could not verify that the signed-in marker was private":                                                           true,
	"the browser could not be started: no usable Chromium on this host, or the named one could not be run":             true,
	"the browser could not be prepared (the browser did not say why in a form that can be repeated here)":              true,
	"the browser viewport could not be set (the browser did not say why in a form that can be repeated here)":          true,
	"the replay could not confine the browser to the account's origin":                                                 true,
	"the session's origin is not the account's, so it was not used":                                                    true,
	"the held session cookies could not be restored (the browser did not say why in a form that can be repeated here)": true,
}

// errQuote carries a sentence back to `NavigateError` so the function that
// wrote a classified sentence can confirm it. The classifier matches on its
// own keywords, so a sentence it did not write does not reproduce itself.
type errQuote string

func (e errQuote) Error() string { return string(e) }

// originOf is the scheme://host[:port] a URL belongs to.
func originOf(raw string) string {
	u, err := neturl.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return livedriver.OriginKey(u.String())
}
