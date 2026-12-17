package livedriver

// What a replay leaves in a durable result, driven through `Play` and the
// fixture rather than by calling the classifier.
//
// A task's output and summary are readable for as long as the task exists, so
// anything page-controlled that reaches `Facts.Error` or `Failed` is
// published. The regression this guards: the runner briefly filed the whole
// error (truncated), so a click failure quoted the selector it could not find
// and a step fetch could quote a response body.
//
// The sentinel is a value no fixture produces. If it appears in what `Play`
// returns for publication, a page-controlled string got through.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const sentinel = "SENTINEL-9f3c-DO-NOT-FILE"

func noSentinel(t *testing.T, where, text string) {
	t.Helper()
	if strings.Contains(text, sentinel) {
		t.Fatalf("%s carried page-controlled text: %q", where, text)
	}
}

// A click whose selector only exists on the page being replayed: the failure
// quotes the selector, and `Play` must not.
func TestPlayDoesNotPublishAFailedClicksSelector(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)
	out := Play(context.Background(), Options{Browser: exe}, f.url(),
		[]Step{
			{Kind: "goto", URL: f.url() + "/login"},
			{Kind: "click", Selector: "#" + sentinel},
		}, nil, 20*time.Second)
	if out.Ran != 1 || out.Failed == "" {
		t.Fatalf("the click was expected to fail after the goto: ran %d, failed %q", out.Ran, out.Failed)
	}
	if out.FailedClass != "unclassified" {
		t.Fatalf("class = %q, want unclassified", out.FailedClass)
	}
	noSentinel(t, "Failed", out.Failed)
	noSentinel(t, "Facts.Error", out.Facts.Error)
	if !strings.Contains(out.Failed, "click") || !strings.Contains(out.Failed, "not repeated") {
		t.Fatalf("the sentence neither names the step kind nor says why it is short: %q", out.Failed)
	}
}

// A goto the flow asks for outside the account's origin, whose URL carries a
// query: the refusal names the account's origin only.
func TestPlayScopeRefusalNamesTheOriginNotTheFlowsURL(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)
	out := Play(context.Background(), Options{Browser: exe}, f.url(),
		[]Step{{Kind: "goto", URL: "https://other.acme.example/x?token=" + sentinel}},
		nil, 20*time.Second)
	if out.FailedClass != "flow_scope" {
		t.Fatalf("class = %q, want flow_scope", out.FailedClass)
	}
	noSentinel(t, "Failed", out.Failed)
	if strings.Contains(out.Failed, "other.acme.example") {
		t.Fatalf("the refusal repeated the flow's URL: %q", out.Failed)
	}
	if !strings.Contains(out.Failed, OriginKey(f.url())) {
		t.Fatalf("the refusal does not name the account's origin: %q", out.Failed)
	}
}

// The sealed channel failing may quote a response body. It is not repeated.
func TestPlayDoesNotPublishASealedChannelError(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)
	out := Play(context.Background(), Options{Browser: exe}, f.url(),
		[]Step{
			{Kind: "goto", URL: f.url() + "/login"},
			{Kind: "fill", Selector: "#email", Secret: "login.email"},
		}, func(context.Context, int, Step) (string, error) {
			return "", fmt.Errorf("HTTP 500 body: %s", sentinel)
		}, 20*time.Second)
	if out.FailedClass != "value_unavailable" {
		t.Fatalf("class = %q, want value_unavailable", out.FailedClass)
	}
	noSentinel(t, "Failed", out.Failed)
	// The landing page IS the login form, so a password field being
	// visible is the honest fact; what must not be claimed is a sign-in.
	if out.Facts.Positive || out.Facts.SessionCookie {
		t.Fatalf("a fill that never typed was reported as a signed-in page: %+v", out.Facts)
	}
}

// A classified navigation failure KEEPS its advice: the certificate sentence
// is the one a reviewer acts on, and losing it was the blanket suppression
// this change exists to avoid.
func TestPlayKeepsTheClassifiedCertificateSentence(t *testing.T) {
	exe := browserOrSkip(t)
	url := tlsFixture(t, selfSigned(t, "mismatch.acme.example"))
	out := Play(context.Background(), Options{Browser: exe}, url,
		[]Step{{Kind: "goto", URL: url + "/login"}}, nil, 15*time.Second)
	if out.FailedClass != "certificate" {
		t.Fatalf("class = %q, want certificate", out.FailedClass)
	}
	if !strings.Contains(out.Failed, "certificate") || !strings.Contains(out.Failed, "TLS") {
		t.Fatalf("the certificate sentence lost its advice: %q", out.Failed)
	}
	if strings.Contains(out.Failed, "ERR_CERT") || strings.Contains(out.Failed, "mismatch.acme.example") {
		t.Fatalf("the sentence relayed Chromium's message: %q", out.Failed)
	}
}

// A browser that cannot be started still reports a published sentence: a
// reviewable result must not become an empty one because the detail is not
// safe to quote.
func TestNoBrowserIsStillAReportedReason(t *testing.T) {
	out := Play(context.Background(), Options{Browser: "definitely-not-a-browser-" + sentinel}, "",
		[]Step{{Kind: "goto", URL: "https://app.acme.example/login"}}, nil, time.Second)
	if out.Facts.Error == "" {
		t.Fatal("a browser that could not start produced no reason")
	}
	noSentinel(t, "Facts.Error", out.Facts.Error)
	if !strings.Contains(out.Facts.Error, "could not be started") {
		t.Fatalf("the reason does not say the browser could not start: %q", out.Facts.Error)
	}
}

var _ = errors.New
