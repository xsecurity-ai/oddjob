package livedriver

// A fresh validation, and the session semantics a change to the replay must
// not disturb.
//
// `force_fresh` is not a preference, it is the rule that makes a derived flow
// mean something: a held jar that still works would produce exactly the page
// a real sign-in produces, so a run that restored it would report success for
// a flow nobody had run. The only way to tell the two apart is the
// application's own record of the sign-in, which the fixture keeps: a replay
// that used the jar never posts to `/login`, and one that ran the flow does.
//
// It is tested at the driver level here, because that is where the decision
// can be checked without a server: a caller holding a valid jar can either
// verify with it (`Verify`) or choose not to. `Play` cannot reach the jar at
// all -- it opens a fresh profile and only ever sign in through the flow --
// which is why a validation run is `Play`, and the test asserts that a jar
// handed to `Verify` is untouched by `Play`'s own run.
//
// The rest of this file is the behaviour a replay already had, re-asserted
// because it is now reached through the same `Options` as the two new
// settings: a wrong password is not-authenticated rather than unknown, an MFA
// challenge is unknown rather than success, a held jar plus its protected
// visit still works, and an anonymous control still denies.

import (
	"context"
	"strings"
	"testing"
	"time"
)

func seedSigninSteps(f *fixture) []Step {
	return []Step{
		{Kind: "goto", URL: f.url() + "/login"},
		{Kind: "fill", Selector: "#email", Secret: "login.email"},
		{Kind: "fill", Selector: "#password", Secret: "login.password"},
		{Kind: "click", Selector: "#go"},
		{Kind: "check", Expect: "authenticated", Selector: "#who", URL: f.url() + "/"},
	}
}

func rightValues(_ context.Context, _ int, s Step) (string, error) {
	if s.Secret == "login.email" {
		return "tester@acme.example", nil
	}
	return "correct-horse-battery", nil
}

func wrongValues(_ context.Context, _ int, s Step) (string, error) {
	if s.Secret == "login.email" {
		return "tester@acme.example", nil
	}
	return "not-the-password", nil
}

// TestFreshValidationRunsTheFlowEvenWithAValidJar is the rule.
//
// A jar is obtained the normal way, then two runs start from the same valid
// session: `Verify` (what a held-jar replay does) and `Play` (what a fresh
// validation does). Only the second posts a sign-in.
func TestFreshValidationRunsTheFlowEvenWithAValidJar(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)
	seedAccount(t, f)
	opt := Options{Browser: exe}
	steps := seedSigninSteps(f)

	signed := Play(context.Background(), opt, f.url(), steps, rightValues, 20*time.Second)
	if !signed.Facts.Positive || len(signed.Cookies) == 0 {
		t.Fatalf("the first sign-in did not produce a jar: %+v", signed.Facts)
	}
	if f.loginCount() != 1 {
		t.Fatalf("the first run posted %d sign-ins, want 1", f.loginCount())
	}

	// Held-jar replay: the marker is visible with only the jar, and the
	// application saw no sign-in at all.
	check := Step{Kind: "check", Expect: "authenticated", Selector: "#who", URL: f.url() + "/"}
	held := Verify(context.Background(), opt, f.url(), check, signed.Cookies)
	if !held.Facts.Positive || held.Facts.Error != "" {
		t.Fatalf("a valid held jar did not verify: %+v", held.Facts)
	}
	if f.loginCount() != 1 {
		t.Fatalf("the held-jar visit signed in again (%d posts); it should only have visited", f.loginCount())
	}

	// Fresh validation: same valid jar available in the test, but the caller
	// must not use it. `Play` is that caller's tool, and it posts.
	fresh := Play(context.Background(), opt, f.url(), steps, rightValues, 20*time.Second)
	if !fresh.Facts.Positive || fresh.Facts.Error != "" {
		t.Fatalf("the fresh validation did not sign in: %+v", fresh.Facts)
	}
	if f.loginCount() != 2 {
		t.Fatalf("the fresh validation posted %d sign-ins in total, want 2: it did not run the flow", f.loginCount())
	}
	if cookieOf(fresh.Cookies) == cookieOf(signed.Cookies) {
		t.Fatalf("the fresh run produced the same session cookie as the held jar, so it reused it")
	}
}

// A wrong password is a refusal, not an unknown. The two send a reviewer to
// opposite places -- the stored values versus the application -- so they are
// asserted separately.
func TestWrongPasswordIsRefusedNotUnknown(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)
	seedAccount(t, f)
	out := Play(context.Background(), Options{Browser: exe}, f.url(), seedSigninSteps(f), wrongValues, 20*time.Second)
	if out.Facts.Error != "" {
		t.Fatalf("a refused sign-in was reported as an error (%q), not as a fact about the page", out.Facts.Error)
	}
	if out.Facts.Status != 401 {
		t.Fatalf("status = %d, want the application's 401", out.Facts.Status)
	}
	if out.Facts.Positive || !out.Facts.PasswordField || out.Facts.SessionCookie {
		t.Fatalf("a refused sign-in looked authenticated or unknown: %+v", out.Facts)
	}
}

// A challenge is UNKNOWN. It is neither a working sign-in nor a refusal, and
// a replay that called it either would be lying about something a person
// still has to finish.
func TestMFAIsUnknownAndNotSuccess(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, true)
	seedAccount(t, f)
	out := Play(context.Background(), Options{Browser: exe}, f.url(), seedSigninSteps(f), rightValues, 20*time.Second)
	if !out.Facts.MFA {
		t.Fatalf("the one-time-code field was not detected: %+v", out.Facts)
	}
	if out.Facts.Positive || out.Facts.SessionCookie {
		t.Fatalf("an MFA challenge was reported as a signed-in page: %+v", out.Facts)
	}
}

// The protected visit a held session pays for still works, and still refuses
// to spend a stale one.
func TestHeldSessionAndProtectedVisitStillWork(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)
	seedAccount(t, f)
	opt := Options{Browser: exe}
	check := Step{Kind: "check", Expect: "authenticated", Selector: "#who", URL: f.url() + "/"}
	signed := Play(context.Background(), opt, f.url(), seedSigninSteps(f), rightValues, 20*time.Second)
	if len(signed.Cookies) == 0 {
		t.Fatalf("no jar to visit with: %+v", signed.Facts)
	}
	visit := VerifiedVisit(context.Background(), opt, f.url(), check, signed.Cookies, "/private/files")
	if !visit.Observed || !visit.ExactPath || visit.Status != 200 || visit.FileInputs != 1 {
		t.Fatalf("the protected visit did not return the bounded structure: %+v", visit)
	}
	if !AnonymousDenied(context.Background(), opt, f.url(), check) {
		t.Fatalf("the anonymous control did not deny, so a positive could never be trusted")
	}
	if stale := VerifiedVisit(context.Background(), opt, f.url(), check, []map[string]any{{"name": "sid", "value": "not-a-session", "domain": f.addr, "path": "/"}}, "/private/files"); stale.Observed {
		t.Fatalf("a stale jar was treated as a session: %+v", stale)
	}
}

// A signup is one-time. A replay of a signup flow creates a second account,
// which is why the server refuses to make a signup a renewable sign-in; this
// asserts the browser behaviour behind that claim rather than the decision.
func TestSignupFlowIsNotARenewal(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)
	signup := []Step{
		{Kind: "goto", URL: f.url() + "/signup"},
		{Kind: "fill", Selector: "#email", Secret: "login.email"},
		{Kind: "fill", Selector: "#password", Secret: "login.password"},
		{Kind: "click", Selector: "button[type=\"submit\"]"},
		{Kind: "check", Expect: "authenticated", Selector: "#who", URL: f.url() + "/"},
	}
	values := func(context.Context, int, Step) (string, error) { return "once@acme.example", nil }
	first := Play(context.Background(), Options{Browser: exe}, f.url(), signup, values, 20*time.Second)
	if !first.Facts.Positive {
		t.Fatalf("the signup did not sign in: %+v", first.Facts)
	}
	if f.signupCount() != 1 {
		t.Fatalf("one signup run created %d accounts", f.signupCount())
	}
	second := Play(context.Background(), Options{Browser: exe}, f.url(), signup, values, 20*time.Second)
	if !second.Facts.Positive || f.signupCount() != 2 {
		t.Fatalf("replaying a signup did not create a second account, so \"a signup is one-time\" is not what the browser does: %d signups", f.signupCount())
	}
}

// The refusal for a certificate must not be dressed up as "still the login
// page". A reviewer reading `password_field: true` would change the stored
// values; the class has to survive into the result the server judges.
func TestCertificateFailureKeepsItsClass(t *testing.T) {
	exe := browserOrSkip(t)
	url := tlsFixture(t, selfSigned(t, "mismatch.acme.example"))
	out := Play(context.Background(), Options{Browser: exe}, url,
		[]Step{{Kind: "goto", URL: url + "/login"}}, nil, 15*time.Second)
	if out.FailedClass != "certificate" || !strings.Contains(out.Failed, "certificate") {
		t.Fatalf("the certificate failure lost its class: %q / %q", out.FailedClass, out.Failed)
	}
	if out.Facts.Status != 0 {
		t.Fatalf("a page that never loaded reported status %d", out.Facts.Status)
	}
}
