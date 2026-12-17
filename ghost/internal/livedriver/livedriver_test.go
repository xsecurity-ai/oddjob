package livedriver

// A synthetic application, and the two things this package does to one.
//
// # Why a real browser and a real server
//
// Everything interesting here is a DevTools event: what a click resolves
// to, whether a page shows a password field, whether the browser holds a
// cookie. A mock would answer all three from the test's own assumptions,
// which is exactly the failure mode the feature exists to avoid -- so the
// test drives Chromium against a real HTTP server on the loopback and
// reads what Chrome says.
//
// # What it does NOT need
//
// No server of ours, no database, no agent identity, no network beyond
// 127.0.0.1. `go test ./internal/livedriver/` is the whole setup, and the
// browser comes from the host (CI ships chromium in the image; a
// developer's machine needs the same binary the Ghost uses).
//
// # The fixture
//
// `fixture` below is a small application with the shape the feature is
// for: a signup form that mints a session cookie, a sign-in form that
// checks a password, a signed-in page, a 401 for a bad password, and a
// session that can be expired on demand so "it stopped working" can be
// exercised without waiting an hour.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// ------------------------------------------------------------------ app

type user struct {
	pw string
}

type fixture struct {
	srv   *http.Server
	addr  string
	mu    sync.Mutex
	users map[string]user
	//: live sessions: cookie value -> username
	sessions map[string]string
	//: how many signups have been made, so "a second signup" is testable
	signups int
	//: how many sign-ins have been made. A replay that used a held jar
	//: does not POST here, so this counts whether a FLOW was really run.
	logins int
}

const signupHTML = `<!doctype html>
<html><head><title>Create an account</title></head><body>
<h1>Create an account</h1>
<form method="post" action="/signup">
  <label>Email <input type="email" name="email" id="email" autocomplete="username"></label>
  <label>Password <input type="password" name="password" id="password" autocomplete="new-password"></label>
  <label>Display name <input type="text" name="display" id="display"></label>
  <button type="submit">Create account</button>
</form>
</body></html>`

const loginHTML = `<!doctype html>
<html><head><title>Sign in</title></head><body>
<h1>Sign in</h1>
<form method="post" action="/login">
  <label>Email <input type="email" name="email" id="email" autocomplete="username"></label>
  <label>Password <input type="password" name="password" id="password"></label>
  <button type="submit" id="go">Sign in</button>
</form>
</body></html>`

const homeHTML = `<!doctype html>
<html><head><title>Dashboard</title></head><body>
<h1>Signed in</h1><p id="who"></p>
</body></html>`

const mfaHTML = `<!doctype html>
<html><head><title>Two-factor</title></head><body>
<h1>Two-factor</h1>
<form method="post" action="/mfa">
  <label>Code <input type="text" name="code" id="code"></label>
  <button type="submit" id="mfa-go">Verify</button>
</form>
</body></html>`

func newFixture(t *testing.T, requireMFA bool) *fixture {
	t.Helper()
	f := &fixture{users: map[string]user{}, sessions: map[string]string{}}
	mux := http.NewServeMux()
	signedIn := func(r *http.Request) (string, bool) {
		c, err := r.Cookie("sid")
		if err != nil {
			return "", false
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		u, ok := f.sessions[c.Value]
		return u, ok
	}
	setSession := func(w http.ResponseWriter, who string) {
		v := fmt.Sprintf("sid-%d-%s", time.Now().UnixNano(), who)
		f.mu.Lock()
		f.sessions[v] = who
		f.mu.Unlock()
		//nolint:gosec // G124: The synthetic session cookie must transfer on plain HTTP loopback.
		http.SetCookie(w, &http.Cookie{
			Name: "sid", Value: v, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
	}

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if who, ok := signedIn(r); ok {
			_, _ = fmt.Fprint(w, strings.Replace(homeHTML, "></p>", ">"+who+"</p>", 1))
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	mux.HandleFunc("/signup", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(signupHTML))
			return
		}
		email, pw := r.FormValue("email"), r.FormValue("password")
		f.mu.Lock()
		f.users[email] = user{pw: pw}
		f.signups++
		f.mu.Unlock()
		setSession(w, email)
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(loginHTML))
			return
		}
		email, pw := r.FormValue("email"), r.FormValue("password")
		f.mu.Lock()
		u, ok := f.users[email]
		f.mu.Unlock()
		if !ok || u.pw != pw {
			// A failed sign-in is a 401 with the form again: the shape
			// `judge` has to call not-authenticated rather than unknown.
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(loginHTML))
			return
		}
		if requireMFA {
			// One step we deliberately cannot automate: a human code.
			_, _ = w.Write([]byte(mfaHTML))
			return
		}
		f.mu.Lock()
		f.logins++
		f.mu.Unlock()
		setSession(w, email)
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/mfa", func(w http.ResponseWriter, r *http.Request) {
		email := ""
		for k := range f.users {
			email = k
		}
		setSession(w, email)
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/expire", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.sessions = map[string]string{}
		f.mu.Unlock()
		_, _ = w.Write([]byte("all sessions expired"))
	})
	mux.HandleFunc("/private/files", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := signedIn(r); !ok {
			http.Error(w, "private", http.StatusForbidden)
			return
		}
		_, _ = fmt.Fprint(w, `<h1>private</h1><a href="/">home</a><form><input type="file"><button>upload</button></form><input type="hidden" value="must-not-leave">`)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	f.addr = ln.Addr().String()
	f.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := f.srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			t.Errorf("serve sign-in fixture: %v", err)
		}
	}()
	t.Cleanup(func() { _ = f.srv.Close() })
	return f
}

func (f *fixture) url() string { return "http://" + f.addr }

func (f *fixture) loginCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logins
}

func (f *fixture) signupCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.signups
}

// browserOrSkip finds a browser, or skips with the reason.
//
// A machine without one is not a failing test: the driver is right to
// report "no browser on this host", and that report is asserted
// separately below without needing one.
func browserOrSkip(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("CHROME"); p != "" {
		return p
	}
	exe, _ := BrowserPath("")
	if exe == "" {
		t.Skip("no chromium on this host; install one or set CHROME")
	}
	return exe
}

// ------------------------------------------------------------------ tests

// TestRecordSignupThenReplay is the feature, end to end: an operator
// signs up in a browser we drive, the steps we record are the ones a
// replay can run, and the replay signs in and is judged signed in.
func TestRecordSignupThenReplay(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)

	// ---- record a signup, as an operator would
	conn, sess, err := NewRecorder(context.Background(),
		Options{Browser: exe}, f.url())
	if err != nil {
		t.Fatalf("start the recorder: %v", err)
	}
	defer sess.Close()
	go func() {
		// Ignore the browser's lines: this test asserts on the steps,
		// which `sess` collects through the same emit path the tunnel
		// would carry.
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()

	waitFor(t, "the app to load", func() bool {
		return strings.Contains(sess.LocationOf(), "127.0.0.1")
	})
	writeCmd(conn, Command{A: "nav", URL: f.url() + "/signup"})
	waitTitle(t, sess, "Create an account")

	// Click the email field, type into it, and submit -- exactly the
	// input events a person produces.
	typeInto(t, conn, sess, "#email", "new@acme.example")
	typeInto(t, conn, sess, "#password", "minted-by-the-app-1")
	typeInto(t, conn, sess, "#display", "Engagement Tester")
	clickAndWait(t, conn, sess, "button[type=\"submit\"]", "Dashboard")

	// A picture, not just a URL. Every way this has broken has been silent:
	// `startScreencast` succeeds with the page domain off, with a quality
	// literal that zeroed, and with `EveryNthFrame(4)` on a page that
	// repaints once -- each delivering no frame and no error, so the
	// dialog showed a title and a blank box. This asserts on the wire.
	waitFor(t, "a screencast frame", func() bool {
		return sess.LastFrame() != ""
	})

	steps := sess.Steps()
	kinds := stepKinds(steps)
	for _, want := range []string{"goto", "click", "fill"} {
		if !contains(kinds, want) {
			t.Fatalf("the recording is missing a %q step; got %v", want, kinds)
		}
	}
	// Nothing recorded carries a value. This is the rule the whole
	// design is shaped around, and it is asserted on the recorded steps
	// rather than on a log after the fact.
	whole, err := json.Marshal(steps) //nolint:gosec // G117: Assert fixture passwords are absent from wire steps.
	if err != nil {
		t.Fatalf("the steps do not serialise: %v", err)
	}
	for _, value := range []string{"minted-by-the-app-1", "new@acme.example"} {
		if strings.Contains(string(whole), value) {
			t.Fatalf("%q reached the recorded steps: %s", value, whole)
		}
	}
	// Each fill names the field it went into and nothing else. The NAME
	// of the value is the server's to assign (recorder.go explains why),
	// and a recorder that invented one would be naming a secret it never
	// saw stored.
	fills := 0
	for _, s := range steps {
		if s.Kind == "fill" {
			fills++
			if s.Selector == "" {
				t.Fatalf("a fill was recorded with no field: %+v", s)
			}
			if s.Secret != "" {
				t.Fatalf("the recorder named a value itself: %+v", s)
			}
		}
	}
	if fills != 3 {
		t.Fatalf("expected three recorded fills (email, password, name), "+
			"got %d: %s", fills, whole)
	}
	// And the fields are the ones the DOM has, by a selector that names
	// them rather than their position.
	for _, want := range []string{"#email", "#password", "#display"} {
		if !strings.Contains(string(whole), want) {
			t.Fatalf("the recording did not name %s: %s", want, whole)
		}
	}
	if strings.Contains(string(whole), ":nth-child") {
		t.Fatalf("a positional selector was recorded: %s", whole)
	}
	if f.signupCount() != 1 {
		t.Fatalf("the signup did not happen: %d accounts", f.signupCount())
	}

	// ---- replay it as a sign-in, in a fresh browser
	replaySteps := []Step{
		{Kind: "goto", URL: f.url() + "/login"},
		{Kind: "fill", Selector: "#email", Secret: "login.email"},
		{Kind: "fill", Selector: "#password", Secret: "login.password"},
		{Kind: "click", Selector: "button[type=\"submit\"]"},
		{Kind: "check", Expect: "authenticated", Selector: "#who", URL: f.url() + "/"},
	}
	values := func(_ context.Context, _ int, s Step) (string, error) {
		switch s.Secret {
		case "login.email":
			return "new@acme.example", nil
		case "login.password":
			return "minted-by-the-app-1", nil
		}
		return "", nil
	}
	out := Play(context.Background(), Options{Browser: exe}, f.url(),
		replaySteps, values, 20*time.Second)
	if out.Failed != "" {
		t.Fatalf("the replay did not run: %s (error %q)", out.Failed, out.Facts.Error)
	}
	if out.Facts.Error != "" {
		t.Fatalf("the browser reported %q", out.Facts.Error)
	}
	if out.Facts.PasswordField {
		t.Fatalf("the replay ended on a page with a password field")
	}
	if !out.Facts.SessionCookie {
		t.Fatalf("the replay ended with no session cookie")
	}
	if out.Facts.Status != 200 {
		t.Fatalf("the page answered %d, not 200", out.Facts.Status)
	}
	if len(out.Cookies) == 0 {
		t.Fatalf("no cookies were kept for a signed-in page")
	}
	for _, c := range out.Cookies {
		if c["name"] == "sid" {
			if c["http_only"] != true {
				t.Fatalf("the session cookie lost its httpOnly flag: %v", c)
			}
			if c["path"] != "/" {
				t.Fatalf("the session cookie lost its path: %v", c)
			}
			return
		}
	}
	t.Fatalf("the session cookie was not in %v", out.Cookies)
}

// TestReplayAfterExpiryGetsAFreshSession is the renewal case: the
// application throws every session away, and the recorded sign-in gets a
// new one -- which is the whole reason a repeatable flow exists.
func TestReplayAfterExpiryGetsAFreshSession(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)
	// An account that already exists: this is a sign-in account whose
	// session is about to die.
	seedAccount(t, f)

	replay := func() PlayResult {
		return Play(context.Background(), Options{Browser: exe}, f.url(),
			[]Step{
				{Kind: "goto", URL: f.url() + "/login"},
				{Kind: "fill", Selector: "#email", Secret: "login.email"},
				{Kind: "fill", Selector: "#password", Secret: "login.password"},
				{Kind: "click", Selector: "button[type=\"submit\"]"},
				{Kind: "check", Expect: "authenticated", Selector: "#who", URL: f.url() + "/"},
			}, func(_ context.Context, _ int, s Step) (string, error) {
				switch s.Secret {
				case "login.email":
					return "tester@acme.example", nil
				case "login.password":
					return "correct-horse-battery", nil
				}
				return "", nil
			}, 20*time.Second)
	}
	first := replay()
	if first.Facts.Error != "" || !first.Facts.SessionCookie {
		t.Fatalf("the first replay did not sign in: %+v", first.Facts)
	}

	// Expire everything at the application.
	resp, err := http.Post(f.url()+"/expire", "text/plain", nil)
	if err != nil {
		t.Fatalf("expire: %v", err)
	}
	_ = resp.Body.Close()

	// A fresh browser, so this is a real renewal rather than a cache.
	second := replay()
	if second.Facts.Error != "" || !second.Facts.SessionCookie {
		t.Fatalf("the renewal replay did not sign in: %+v", second.Facts)
	}
	if !strings.HasPrefix(fmt.Sprint(first.Cookies), fmt.Sprint(second.Cookies)) {
		// Not a hard requirement, but the two sessions must be
		// different cookies -- the same one would mean the browser kept
		// the expired session rather than the flow minting a new one.
		t.Logf("renewal produced a new cookie, as it should")
	}
	if cookieOf(first.Cookies) == cookieOf(second.Cookies) {
		t.Fatalf("the renewal reused the expired session cookie")
	}
	check := Step{Kind: "check", Expect: "authenticated", Selector: "#who", URL: f.url() + "/"}
	opt := Options{Browser: exe}
	visit := VerifiedVisit(context.Background(), opt, f.url(), check, second.Cookies, "/private/files")
	if !visit.Observed || !visit.ExactPath || visit.Status != 200 || visit.Forms != 1 || visit.FileInputs != 1 || visit.Inputs != 1 || visit.Links != 1 {
		t.Fatalf("protected path visit did not return bounded structure: %+v", visit)
	}
	if stale := VerifiedVisit(context.Background(), opt, f.url(), check, first.Cookies, "/private/files"); stale.Observed || stale.Status != 0 {
		t.Fatalf("a stale jar must not spend a session on a page: %+v", stale)
	}
	for _, path := range []string{"https://evil.acme.example/", "//evil.acme.example", "/a/../b", "/x?secret=y", "/x#y", "/a%2fb", "/user:pw@host", "/x\\host"} {
		if validVisitPath(path) {
			t.Fatalf("accepted unsafe visit path %q", path)
		}
	}
}

// TestReplayRefusesToLeaveItsOrigin is the scoping rule, tested where it
// is enforced on the browser rather than trusted to a URL check.
func TestReplayRefusesToLeaveItsOrigin(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)
	out := Play(context.Background(), Options{Browser: exe}, f.url(),
		[]Step{
			{Kind: "goto", URL: f.url() + "/login"},
			{Kind: "goto", URL: "http://example.invalid/login"},
		}, func(context.Context, int, Step) (string, error) { return "", nil },
		20*time.Second)
	if out.Failed == "" {
		t.Fatalf("a navigation off the account's origin was allowed")
	}
	// The sentence a durable result carries: it names the account's origin
	// (not the flow's URL, which may hold a query) and calls the refusal
	// what it is -- the flow leaving its scope.
	if !strings.Contains(out.Failed, "navigates outside") ||
		!strings.Contains(out.Failed, OriginKey(f.url())) {
		t.Fatalf("the refusal did not say why: %s", out.Failed)
	}
	if out.FailedClass != "flow_scope" {
		t.Fatalf("the refusal was not classified as the flow's scope: %q", out.FailedClass)
	}
}

// TestReplayReportsAFailedSignIn covers the honest-failure path: a wrong
// password ends on a 401 with the form again, and the facts say so
// rather than the error being swallowed.
func TestReplayReportsAFailedSignIn(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)
	seedAccount(t, f)
	out := Play(context.Background(), Options{Browser: exe}, f.url(),
		[]Step{
			{Kind: "goto", URL: f.url() + "/login"},
			{Kind: "fill", Selector: "#email", Secret: "login.email"},
			{Kind: "fill", Selector: "#password", Secret: "login.password"},
			{Kind: "click", Selector: "button[type=\"submit\"]"},
		}, func(_ context.Context, _ int, s Step) (string, error) {
			if s.Secret == "login.password" {
				return "not-the-password", nil
			}
			return "tester@acme.example", nil
		}, 20*time.Second)
	if out.Facts.Status != 401 {
		t.Fatalf("the failure page answered %d, not 401", out.Facts.Status)
	}
	if !out.Facts.PasswordField {
		t.Fatalf("a failed sign-in should leave the form showing")
	}
	if out.Facts.Error != "" {
		t.Fatalf("a 401 is an answer, not a browser error: %q", out.Facts.Error)
	}
}

// TestNoBrowserIsSaidPlainly: a Ghost without chromium must report that,
// not fail somewhere inside a library.
func TestNoBrowserIsSaidPlainly(t *testing.T) {
	_, _, err := NewRecorder(context.Background(),
		Options{Browser: "definitely-not-a-browser"}, "http://127.0.0.1:1/")
	if err == nil {
		t.Fatalf("a missing browser was not reported")
	}
	if !strings.Contains(err.Error(), "no browser named") {
		t.Fatalf("the error did not name the browser: %v", err)
	}
}

// TestRecorderRefusesAnotherOrigin: the recorder does not follow a
// navigation off the app it is recording, and says so.
func TestRecorderRefusesAnotherOrigin(t *testing.T) {
	exe := browserOrSkip(t)
	f := newFixture(t, false)
	conn, sess, err := NewRecorder(context.Background(),
		Options{Browser: exe}, f.url())
	if err != nil {
		t.Fatalf("start the recorder: %v", err)
	}
	defer sess.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()
	writeCmd(conn, Command{A: "nav", URL: "http://example.invalid/"})
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if sess.Refusals() > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("a navigation to another origin was not refused")
}

// ------------------------------------------------------------- helpers

func seedAccount(t *testing.T, f *fixture) {
	t.Helper()
	resp, err := http.PostForm(f.url()+"/signup", map[string][]string{
		"email": {"tester@acme.example"}, "password": {"correct-horse-battery"},
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	_ = resp.Body.Close()
}

func cookieOf(cs []map[string]any) string {
	for _, c := range cs {
		if c["name"] == "sid" {
			return fmt.Sprint(c["value"])
		}
	}
	return ""
}

func writeCmd(conn *RecorderConn, c Command) {
	b, _ := json.Marshal(c)
	_, _ = conn.Write(append(b, '\n'))
}

// boxOf is the centre of an element's box, in viewport coordinates --
// what a person's pointer lands on. Read through the same helpers the
// recorder uses, so a click in this test is the click an operator's
// would be.
type point struct {
	X float64
	Y float64
}

func boxOf(sess *Session, sel string) (point, error) {
	var out point
	err := sess.evalJSON(`(() => {
  const el = document.querySelector(`+quote(sel)+`);
  if (!el) return "null";
  const r = el.getBoundingClientRect();
  if (r.width === 0 || r.height === 0) return "null";
  return JSON.stringify({X: r.left + r.width / 2, Y: r.top + r.height / 2});
})()`, &out)
	return out, err
}

func typeInto(t *testing.T, conn *RecorderConn, sess *Session, sel, text string) {
	t.Helper()
	p, err := boxOf(sess, sel)
	if err != nil {
		t.Fatalf("find %s: %v", sel, err)
	}
	writeCmd(conn, Command{A: "act", X: p.X, Y: p.Y})
	time.Sleep(250 * time.Millisecond)
	writeCmd(conn, Command{A: "human", Text: text})
	time.Sleep(250 * time.Millisecond)
}

func clickAndWait(t *testing.T, conn *RecorderConn, sess *Session, sel, title string) {
	t.Helper()
	p, err := boxOf(sess, sel)
	if err != nil {
		t.Fatalf("find %s: %v", sel, err)
	}
	writeCmd(conn, Command{A: "act", X: p.X, Y: p.Y})
	waitTitle(t, sess, title)
}

func waitTitle(t *testing.T, sess *Session, want string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(sess.TitleOf(), want) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the page never became %q; it is %q", want, sess.TitleOf())
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func stepKinds(steps []Step) []string {
	out := make([]string, 0, len(steps))
	for _, s := range steps {
		out = append(out, s.Kind)
	}
	return out
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
