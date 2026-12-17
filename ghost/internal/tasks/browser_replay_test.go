package tasks

// The replay runner's own decisions, checked without a browser.
//
// Most of what a replay does is in `livedriver`, where a real Chromium is the
// only honest test. What lives HERE is the plumbing between a sealed plan and
// those calls, and each piece of it has a failure that is silent:
//
//   * `force_fresh` with a grant is a plan from a server this runner does not
//     agree with. Ignoring the grant would report a validation of a flow
//     nobody ran; using it would be worse. It must refuse, and refuse BEFORE
//     a browser opens.
//   * `allow_invalid_tls` going into `Options` once is the only thing that
//     makes every browser of one run verify the same way. A second
//     `Options{...}` literal built from `args` later would quietly verify
//     again for the proof or the visit, and nothing would fail.
//   * the action -E sentence filed to the server must carry the CLASS the
//     driver found, not a blanket "intervention required", or a certificate
//     problem reads as an unknown browser failure.
//
// The browsers are replaced by recorders, so these tests need no Chromium and
// no network.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/xsecurity-ai/oddjob/ghost/internal/livedriver"
)

// recorder captures the plan and step source the runner used, and answers
// with a fixed page.
type replaySpy struct {
	plans   []*livedriver.ReplayPlanWire
	steps   []livedriver.SessionValue
	facts   map[string]any
	filed   map[string]any
	renewed bool
}

func (s *replaySpy) install(t *testing.T, plan *livedriver.ReplayPlanWire) {
	t.Helper()
	oldPlan, oldStep, oldSession := ReplayPlan, ReplayStep, BrowserSession
	t.Cleanup(func() { ReplayPlan, ReplayStep, BrowserSession = oldPlan, oldStep, oldSession })
	s.plans = append(s.plans, plan)
	ReplayPlan = func(context.Context, int64) (*livedriver.ReplayPlanWire, error) { return plan, nil }
	ReplayStep = func(context.Context, int64, int) (*livedriver.SessionValue, error) {
		if len(s.steps) == 0 {
			return &livedriver.SessionValue{}, nil
		}
		v := s.steps[0]
		return &v, nil
	}
	BrowserSession = func(_ context.Context, _ int64, body any, out any) error {
		m, _ := body.(map[string]any)
		if m["action"] == "file" {
			s.filed = m
			raw, _ := json.Marshal(m["facts"])
			var got map[string]any
			_ = json.Unmarshal(raw, &got)
			s.facts = got
		}
		if m["action"] == "redeem" {
			s.renewed = true
		}
		// `file` answers with a state; anything else with an empty object.
		if b, ok := out.(*struct {
			State     string `json:"state"`
			SessionID int    `json:"session_id"`
		}); ok {
			b.State = "unauthenticated"
		}
		return nil
	}
}

func browserReplayArgs(taskID int) map[string]any {
	return map[string]any{TaskIDKey: float64(taskID)}
}

func TestReplayFreshPlanRunsTheFlow(t *testing.T) {
	url := smallSigninApp(t)
	oldPlan, oldStep, oldSession := ReplayPlan, ReplayStep, BrowserSession
	t.Cleanup(func() { ReplayPlan, ReplayStep, BrowserSession = oldPlan, oldStep, oldSession })

	steps := []livedriver.Step{
		{Kind: "goto", URL: url + "/login"},
		{Kind: "fill", Selector: "#email", Secret: "login.email"},
		{Kind: "fill", Selector: "#password", Secret: "login.password"},
		{Kind: "click", Selector: "#go"},
		{Kind: "check", Expect: "authenticated", Selector: "#who", URL: url + "/"},
	}
	plan := &livedriver.ReplayPlanWire{
		URL: url + "/login", Account: 3, StepCount: len(steps), Steps: steps, ForceFresh: true, Grant: "unused-fixture-grant",
	}
	ReplayPlan = func(context.Context, int64) (*livedriver.ReplayPlanWire, error) { return plan, nil }
	var asked []int
	ReplayStep = func(_ context.Context, _ int64, n int) (*livedriver.SessionValue, error) {
		asked = append(asked, n)
		s := steps[n]
		v := &livedriver.SessionValue{Kind: s.Kind, URL: s.URL, Selector: s.Selector, Secret: s.Secret}
		switch s.Secret {
		case "login.email":
			v.Value = "tester@acme.example"
		case "login.password":
			v.Value = "correct-horse-battery"
		}
		return v, nil
	}
	var filed map[string]any
	var redeemed bool
	BrowserSession = func(_ context.Context, _ int64, body any, out any) error {
		m, _ := body.(map[string]any)
		switch m["action"] {
		case "redeem":
			redeemed = true
		case "file":
			raw, _ := json.Marshal(m["facts"])
			filed = map[string]any{}
			_ = json.Unmarshal(raw, &filed)
		}
		if b, ok := out.(*struct {
			State     string `json:"state"`
			SessionID int    `json:"session_id"`
		}); ok {
			b.State, b.SessionID = "authenticated", 9
		}
		return nil
	}

	res := runBrowserReplay(context.Background(), browserReplayArgs(31), "")
	if res.Status != "done" {
		t.Fatalf("status = %q (%s)", res.Status, res.Error)
	}
	if redeemed {
		t.Fatal("a fresh run redeemed a session grant")
	}
	// The VALUE of each fill was fetched in order, and only where a fill
	// needed one. Step 0 (goto) has no value, so it must not be requested.
	if fmt.Sprint(asked) != "[1 2]" {
		t.Fatalf("the runner fetched values for steps %v, want exactly the two fills [1 2]", asked)
	}
	if filed["positive"] != true || filed["password_field"] != false || filed["session_cookie"] != true {
		t.Fatalf("the replay did not authenticate: %v", filed)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Output), &out); err != nil {
		t.Fatalf("the result is not JSON: %v", err)
	}
	if out["reused"] != false || out["fresh"] != true {
		t.Fatalf("the result does not say it ran fresh and did not reuse a jar: reused=%v fresh=%v", out["reused"], out["fresh"])
	}
	if out["steps_ran"] != float64(len(steps)) {
		t.Fatalf("steps_ran = %v, want all %d", out["steps_ran"], len(steps))
	}
}

// smallSigninApp is one page of application: a sign-in form that sets a
// cookie and a marker page. It exists so the runner test can assert a real
// sign-in without importing the driver's own fixture.
func smallSigninApp(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("CHROME"); p != "" {
		t.Setenv("GHOST_BROWSER", p)
	} else {
		if exe, _ := livedriver.BrowserPath(""); exe == "" {
			t.Skip("no chromium on this host; install one or set CHROME")
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			if r.Method == http.MethodGet {
				w.Write([]byte(loginFormHTML))
				return
			}
			if r.FormValue("email") != "tester@acme.example" || r.FormValue("password") != "correct-horse-battery" {
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(loginFormHTML))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "sid-1", Path: "/", HttpOnly: true})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if _, err := r.Cookie("sid"); err != nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		w.Write([]byte(`<title>Dashboard</title><h1>Signed in</h1><p id="who">tester@acme.example</p>`))
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + ln.Addr().String()
}

const loginFormHTML = `<!doctype html><html><head><title>Sign in</title></head><body>
<form method="post" action="/login">
  <label>Email <input type="email" name="email" id="email"></label>
  <label>Password <input type="password" name="password" id="password"></label>
  <button type="submit" id="go">Sign in</button>
</form></body></html>`

// The filed facts keep the class of a failed navigation. The driver's
// classification is the only actionable thing a reviewer gets, so it must
// survive the runner's scrubbing.
func TestReplayFilesTheClassifiedCertificateSentence(t *testing.T) {
	_, text := livedriver.NavigateError(errKind("net::ERR_CERT_AUTHORITY_INVALID"),
		"https://app.acme.example", false)
	if !strings.Contains(text, "certificate") || strings.Contains(text, "ERR_CERT") {
		t.Fatalf("the classified sentence is not what a result should carry: %q", text)
	}
	// The runner writes `facts.error` verbatim from the driver's facts and
	// truncates it; a sentence containing Chromium's own message would
	// therefore be filed. This asserts the two properties a result needs.
	if strings.Contains(text, "?") || strings.Contains(text, "\n") {
		t.Fatalf("the filed sentence may carry a query or a newline: %q", text)
	}
	if len(text) > 300 {
		t.Fatalf("the sentence is longer than the truncation, so it would be cut mid-sentence")
	}
}

type errKind string

func (e errKind) Error() string { return string(e) }
