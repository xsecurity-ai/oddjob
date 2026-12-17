package livedriver

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

func TestTrustedBrowserEventsNotCommandInference(t *testing.T) {
	f := newFixture(t, false)
	conn, rec, err := NewRecorder(context.Background(), Options{Browser: browserOrSkip(t)}, f.url())
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	// Drain screencast events until the recorder closes the pipe.
	go func() { _, _ = io.Copy(io.Discard, conn) }()
	waitTitle(t, rec, "Sign in")
	ctx, ok := rec.browserContext()
	if !ok {
		t.Fatal("no live browser")
	}
	before := len(rec.Steps())
	var mainCanForge bool
	js := `(() => { const e=document.querySelector('#email'); e.click(); e.dispatchEvent(new InputEvent('input',{bubbles:true})); return typeof window.__oddjobEvent !== 'undefined'; })()`
	if err := chromedp.Run(ctx, chromedp.Evaluate(js, &mainCanForge)); err != nil {
		t.Fatal(err)
	}
	if mainCanForge {
		t.Fatal("application world can invoke the recorder binding")
	}
	rec.flushObserved()
	if len(rec.Steps()) != before {
		t.Fatal("untrusted application events produced steps")
	}
	// These CDP events bypass the recorder's command handler entirely.
	p, err := boxOf(rec, "#email")
	if err != nil {
		t.Fatal(err)
	}
	if err := clickPoint(ctx, p.X, p.Y); err != nil {
		t.Fatal(err)
	}
	if err := typeText(ctx, "trusted@acme.example"); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Run(ctx, chromedp.Evaluate("true", nil)); err != nil {
		t.Fatal(err)
	}
	rec.flushObserved()
	got := rec.Steps()[before:]
	if len(got) != 2 || got[0].Kind != "click" || got[1].Kind != "fill" || got[1].Selector != "#email" {
		t.Fatalf("missing trusted browser events, got %v", stepKinds(got))
	}
}

func TestCookiePathsAndRealCrossOriginRequests(t *testing.T) {
	var outside atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outside.Add(1); w.WriteHeader(200) }))
	defer other.Close()
	var mu sync.Mutex
	seen := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = r.Header.Get("Cookie")
		mu.Unlock()
		switch r.URL.Path {
		case "/escape":
			http.Redirect(w, r, other.URL+"/redirect", http.StatusFound)
		case "/private/check":
			w.Header().Set("Content-Type", "text/html")
			if _, err := fmt.Fprintf(w, `<p id="who">account</p><iframe src="/child"></iframe><img src="/private/probe"><img src="/other/probe"><img src="%s/image"><script>fetch(%q).catch(()=>{})</script>`, other.URL, other.URL+"/fetch"); err != nil {
				t.Errorf("write private check fixture: %v", err)
			}
		case "/child":
			http.Error(w, "iframe refused", http.StatusForbidden)
		default:
			w.WriteHeader(204)
		}
	}))
	defer srv.Close()
	opt := Options{Browser: browserOrSkip(t)}
	check := Step{Kind: "check", Selector: "#who", URL: srv.URL + "/private/check", Expect: "authenticated"}
	jar := []map[string]any{
		{"name": "session", "value": "synthetic-boundary-cookie", "domain": "127.0.0.1", "path": "/private", "http_only": true},
		{"name": "wrong", "value": "synthetic-other-holder", "domain": "0.0.1", "path": "/"},
	}
	out := Verify(context.Background(), opt, srv.URL, check, jar)
	if !out.Facts.Positive || out.Facts.Error != "" || out.Facts.Status != 200 {
		t.Fatalf("check failed: %+v", out.Facts)
	}
	mu.Lock()
	private, visited := seen["/private/probe"]
	public, publicVisited := seen["/other/probe"]
	mu.Unlock()
	if !visited || !publicVisited || !strings.Contains(private, "session=") || strings.Contains(private, "wrong=") || public != "" {
		t.Fatal("browser did not enforce the recorded host/path cookie boundary")
	}
	if AnonymousDenied(context.Background(), opt, srv.URL, check) {
		t.Fatal("a public element was accepted as private")
	}
	check.URL = srv.URL + "/escape"
	escape := Verify(context.Background(), opt, srv.URL, check, jar)
	if escape.Facts.Positive || outside.Load() != 0 {
		t.Fatal("cross-origin subresource or redirect reached the other server")
	}
}

func TestStorageOnlyLoginIsNotACookieSession(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		//nolint:gosec // G124: This synthetic cookie must transfer on the plain HTTP loopback fixture.
		http.SetCookie(w, &http.Cookie{Name: "analytics", Value: "synthetic-analytics", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
		if _, err := fmt.Fprint(w, `<button id="login" onclick="localStorage.setItem('logged','yes');location.reload()">login</button><script>if(localStorage.getItem('logged')==='yes')document.write('<p id="who">account</p>')</script>`); err != nil {
			t.Errorf("write storage-only login fixture: %v", err)
		}
	}))
	defer srv.Close()
	opt := Options{Browser: browserOrSkip(t)}
	check := Step{Kind: "check", Selector: "#who", URL: srv.URL + "/", Expect: "authenticated"}
	steps := []Step{{Kind: "goto", URL: srv.URL + "/"}, {Kind: "click", Selector: "#login"}, check}
	out := Play(context.Background(), opt, srv.URL, steps, nil, 15*time.Second)
	if !out.Facts.Positive || !out.Facts.SessionCookie || len(out.Cookies) == 0 {
		t.Fatalf("fixture did not sign in with storage: %+v", out.Facts)
	}
	if len(CookieProof(context.Background(), opt, srv.URL, check, out.Cookies)) != 0 {
		t.Fatal("an unrelated cookie was accepted as the session")
	}
}

func TestMFARequiresAHuman(t *testing.T) {
	f := newFixture(t, true)
	seedAccount(t, f)
	steps := []Step{{Kind: "goto", URL: f.url() + "/login"}, {Kind: "fill", Selector: "#email", Secret: "user"}, {Kind: "fill", Selector: "#password", Secret: "password"}, {Kind: "click", Selector: "#go"}, {Kind: "human", Selector: "#code"}, {Kind: "check", Selector: "#who", URL: f.url() + "/", Expect: "authenticated"}}
	out := Play(context.Background(), Options{Browser: browserOrSkip(t)}, f.url(), steps, func(_ context.Context, _ int, s Step) (string, error) {
		if s.Secret == "user" {
			return "tester@acme.example", nil
		}
		return "correct-horse-battery", nil
	}, 20*time.Second)
	if !out.Facts.MFA || out.Facts.Positive || out.Failed == "" || len(out.Cookies) != 0 {
		t.Fatalf("MFA was not an honest human-intervention result: %+v", out.Facts)
	}
}

func TestHumanCompletesMFAInLiveRecorder(t *testing.T) {
	f := newFixture(t, true)
	seedAccount(t, f)
	conn, rec, err := NewRecorder(context.Background(), Options{Browser: browserOrSkip(t)}, f.url())
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Close()
	var needs, filed atomic.Bool
	go func() {
		scan := bufio.NewScanner(conn)
		scan.Buffer(make([]byte, 65536), 4<<20)
		for scan.Scan() {
			var event struct {
				T, Why  string
				Cookies []map[string]any
			}
			if json.Unmarshal(scan.Bytes(), &event) != nil {
				continue
			}
			if event.T == "needs" && event.Why == "mfa" {
				needs.Store(true)
			}
			if event.T == "session" && len(event.Cookies) > 0 {
				filed.Store(true)
			}
		}
	}()
	waitTitle(t, rec, "Sign in")
	typeInto(t, conn, rec, "#email", "tester@acme.example")
	typeInto(t, conn, rec, "#password", "correct-horse-battery")
	clickAndWait(t, conn, rec, "#go", "Two-factor")
	waitFor(t, "MFA intervention notice", needs.Load)
	typeInto(t, conn, rec, "#code", "135790")
	clickAndWait(t, conn, rec, "#mfa-go", "Dashboard")
	p, err := boxOf(rec, "#who")
	if err != nil {
		t.Fatal(err)
	}
	writeCmd(conn, Command{A: "mark", X: p.X, Y: p.Y})
	waitFor(t, "session after live MFA", filed.Load)
	steps := rec.Steps()
	whole, err := json.Marshal(steps) //nolint:gosec // G117: Assert synthetic OTP is absent from the wire steps.
	if err != nil {
		t.Fatal(err)
	}
	if !contains(stepKinds(steps), "human") || strings.Contains(string(whole), "135790") {
		t.Fatal("MFA was not recorded as an opaque human step")
	}
}

func TestDerivedReplayPreservesPostLoginOutcomeBeforeMarkerVisit(t *testing.T) {
	exe := browserOrSkip(t)
	for _, tc := range []struct {
		name     string
		password string
		wantMFA  bool
		status   int
	}{
		{"challenge", "correct-horse-battery", true, 200},
		{"unauthorized", "wrong-password", false, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := newFixture(t, true)
			seedAccount(t, app)
			marker := app.url() + "/"
			steps := []Step{
				{Kind: "goto", URL: app.url() + "/login"},
				{Kind: "fill", Selector: "#email", Secret: "user"},
				{Kind: "fill", Selector: "#password", Secret: "password"},
				{Kind: "click", Selector: "#go"}, {Kind: "wait", Ms: 1200},
				{Kind: "goto", URL: marker}, {Kind: "check", URL: marker, Selector: "#who", Expect: "authenticated"},
			}
			got := Play(context.Background(), Options{Browser: exe}, app.url(), steps, func(_ context.Context, _ int, step Step) (string, error) {
				if step.Secret == "user" {
					return "tester@acme.example", nil
				}
				return tc.password, nil
			}, 15*time.Second)
			if got.Ran != 5 || got.Facts.Status != tc.status || got.Facts.MFA != tc.wantMFA || got.Facts.Error != "" || got.Facts.Positive || len(got.Cookies) != 0 || got.Facts.FinalURL != app.url()+"/login" {
				t.Fatalf("marker visit replaced the observed sign-in outcome: ran=%d facts=%+v", got.Ran, got.Facts)
			}
		})
	}
}
