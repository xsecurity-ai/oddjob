package livedriver

// The replay options a trace-derived validation depends on, tested without a
// browser. Two things are covered here that no live run can cover cheaply:
//
//   * `NavigateError` -- a certificate failure has to become a sentence that
//     tells a reviewer to turn the account's TLS option on, without copying
//     Chromium's message (which quotes the certificate subject) or the URL's
//     query into a task result. The mapping from error kind to class is the
//     whole of that, so it is asserted class by class.
//   * The plan's wire fields -- the plan is JSON over a sealed channel, and a
//     field this type does not read is a setting the server sends and the
//     runner silently ignores. `force_fresh` and `allow_invalid_tls` are
//     exactly that shape of bug waiting to happen.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNavigateErrorClassifiesWithoutLeaking(t *testing.T) {
	const origin = "https://app.acme.example"
	cases := []struct {
		name     string
		err      string
		allowTLS bool
		want     string
		contains string
	}{
		{name: "certificate", err: `net::ERR_CERT_COMMON_NAME_INVALID at https://app.acme.example/login?token=SECRETVALUE`, want: "certificate", contains: "accept an invalid TLS certificate"},
		{name: "x509 chain", err: "x509: certificate signed by unknown authority", want: "certificate", contains: "would not accept"},
		{name: "cert despite opt-in", err: "net::ERR_CERT_AUTHORITY_INVALID", allowTLS: true, want: "tls_option_ignored", contains: "even with certificate verification disabled"},
		{name: "blocked by scope", err: "net::ERR_BLOCKED_BY_CLIENT", want: "blocked", contains: "scoped to that origin"},
		{name: "redirect refused", err: "stopped after 10 redirects", want: "refused_redirect", contains: "redirected"},
		{name: "timeout", err: "context deadline exceeded", want: "timeout", contains: "did not answer"},
		{name: "unreachable", err: "net::ERR_CONNECTION_REFUSED", want: "unreachable", contains: "could not be reached"},
		{name: "no such host", err: "dial tcp: lookup app.acme.example: no such host", want: "unreachable", contains: "could not be reached"},
		{name: "unknown is honest", err: "something nobody has seen", want: "unknown", contains: "not one of the classes"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			class, text := NavigateError(errText(c.err), origin, c.allowTLS)
			if class != c.want {
				t.Fatalf("class = %q, want %q", class, c.want)
			}
			if !strings.Contains(text, c.contains) {
				t.Fatalf("the sentence does not tell the operator what to do: %q", text)
			}
			// No secret and no page-controlled detail. The query value is
			// the one thing the failing error above carries that must not
			// survive into the result.
			if strings.Contains(text, "SECRETVALUE") || strings.Contains(text, "?token=") {
				t.Fatalf("the classified error carried a URL's query: %q", text)
			}
			if strings.Contains(text, "x509") || strings.Contains(text, "ERR_CERT") {
				t.Fatalf("the classified error relayed Chromium's own message: %q", text)
			}
			if !strings.Contains(text, origin) {
				t.Fatalf("the sentence does not name the origin it is about: %q", text)
			}
		})
	}
}

func TestNavigateErrorOnNilIsSilent(t *testing.T) {
	if class, text := NavigateError(nil, "https://app.acme.example", false); class != "" || text != "" {
		t.Fatalf("a successful navigation produced a failure sentence: %q %q", class, text)
	}
}

func TestFlowScopeIsNotABrowserFailure(t *testing.T) {
	class, text := NavigateError(&flowScopeError{url: "https://other.acme.example/"}, "https://app.acme.example", false)
	if class != "flow_scope" {
		t.Fatalf("a flow naming another origin was classified as %q, which sends a "+
			"reviewer to the certificate or the network", class)
	}
	if !strings.Contains(text, "outside this account") {
		t.Fatalf("the refusal does not say it is the flow's own scope: %q", text)
	}
}

// The plan arrives as JSON. Every field the server sends has to be read, or
// a validation runs against a held jar or with the wrong certificate rule.
func TestReplayPlanReadsBothSettings(t *testing.T) {
	wire := `{"url":"https://app.acme.example/","account_id":7,"step_count":2,
	  "steps":[{"kind":"goto","url":"https://app.acme.example/login"},{"kind":"check","expect":"authenticated","selector":"#who","url":"https://app.acme.example/"}],
	  "force_fresh":true,"allow_invalid_tls":true}`
	var plan ReplayPlanWire
	if err := json.Unmarshal([]byte(wire), &plan); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !plan.ForceFresh {
		t.Fatal("force_fresh was sent and not read: the validation would restore a held jar")
	}
	if !plan.AllowInvalidTLS {
		t.Fatal("allow_invalid_tls was sent and not read: every browser would verify a certificate the account does not")
	}
	if len(plan.Steps) != plan.StepCount {
		t.Fatalf("steps %d != step_count %d", len(plan.Steps), plan.StepCount)
	}
}

// A plan from an older server simply omits them, and the defaults have to be
// verification ON and a held jar usable -- the behaviour that existed before
// either setting did.
func TestReplayPlanDefaultsAreTheOldBehaviour(t *testing.T) {
	var plan ReplayPlanWire
	if err := json.Unmarshal([]byte(`{"url":"https://app.acme.example/","account_id":1,"step_count":0,"grant":"h"}`), &plan); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if plan.ForceFresh || plan.AllowInvalidTLS {
		t.Fatalf("absent settings did not default to verify + held-jar: %+v", plan)
	}
}

// errText is an error whose message is exactly the string, so a case can say
// what Chromium said without depending on a real failure.
type errText string

func (e errText) Error() string { return string(e) }
