package livedriver

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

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
