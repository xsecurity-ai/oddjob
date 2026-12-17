//go:build linux

package desktop

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/livedriver"
)

// The sign-in gate and dashboard share the same URL. Async hydration uses
// an anonymous 401 to decide to show the initially absent login fields.
const spaHTML = `<!doctype html><title>SPA fixture</title><main></main><script>
const root = document.querySelector('main');
function signIn() {
 root.innerHTML = '<form><input type="text" autocomplete="username"><input type="password" autocomplete="current-password"><button type="submit">Sign in</button></form>';
 const form = root.querySelector('form');
 form.addEventListener('submit', async e => {
  e.preventDefault();
  if (!e.isTrusted) return;
  const r = await fetch('/api/login', {method:'POST', body:JSON.stringify({user:form.elements[0].value,pw:form.elements[1].value})});
  if (r.status === 202) { root.innerHTML = '<input type="text" autocomplete="one-time-code">'; return; }
  if (r.ok) await hydrate();
 });
}
async function hydrate() {
 const r = await fetch('/api/whoami');
 if (r.ok) root.innerHTML = '<button aria-label="Sign out">Account menu</button>';
 else signIn();
}
setTimeout(hydrate, 1000);
</script>`

func TestNativeAndFreshReplaySignInOnSameSPAURL(t *testing.T) {
	exe := desktopSkip(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var submissions, anonymous, documents atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/projects", func(w http.ResponseWriter, r *http.Request) {
		documents.Add(1)
		_, _ = io.WriteString(w, spaHTML)
	})
	mux.HandleFunc("/public", func(w http.ResponseWriter, r *http.Request) {
		// The marker is public but still renders after hydration, even
		// though this fixture's initial anonymous API probe returns 401.
		_, _ = io.WriteString(w, strings.Replace(spaHTML, "if (r.ok) root.innerHTML", "if (true) root.innerHTML", 1))
	})
	mux.HandleFunc("/api/whoami", func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("fixture_session")
		if err != nil || cookie.Value != "authenticated" {
			anonymous.Add(1)
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		submissions.Add(1)
		var value struct{ User, Pw string }
		_ = json.NewDecoder(r.Body).Decode(&value)
		select {
		case <-r.Context().Done():
			return
		case <-time.After(2300 * time.Millisecond):
		}
		if value.User != "fixture-user" {
			w.WriteHeader(401)
			return
		}
		switch value.Pw {
		case "needs-otp":
			w.WriteHeader(202)
		case "fixture-pass":
			//nolint:gosec // G124: The synthetic session cookie must transfer on plain HTTP loopback.
			http.SetCookie(w, &http.Cookie{Name: "fixture_session", Value: "authenticated", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
			w.WriteHeader(204)
		default:
			w.WriteHeader(401)
		}
	})
	app := httptest.NewServer(mux)
	defer app.Close()
	url := app.URL + "/projects"
	const userSelector = `input[type="text"]`
	const passwordSelector = `input[type="password"]`
	const submitSelector = `button[type="submit"]`
	const marker = `button[aria-label="Sign out"]`
	opt := livedriver.Options{Browser: exe}
	check := livedriver.Step{Kind: "check", URL: url, Selector: marker, Expect: "authenticated"}

	s, err := Start(ctx, Options{Browser: exe, Prefix: testPrefix}, url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	v, lines := openTestViewer(t, ctx, s)
	hasSelector := func(seen []map[string]any, want string) bool {
		for _, e := range eventsOf(seen, "page") {
			for _, key := range []string{"selectors", "markers"} {
				sels, _ := e[key].([]any)
				for _, sel := range sels {
					if sel == want {
						return true
					}
				}
			}
		}
		return false
	}
	seen := readFeed(t, lines, 8, func(seen []map[string]any) bool { return hasSelector(seen, userSelector) })
	if !hasSelector(seen, userSelector) {
		t.Fatal("hydrated login was not captured")
	}
	left, top := contentOrigin(t, ctx, s, "SPA fixture")
	for _, field := range []struct{ selector, value string }{{userSelector, "fixture-user"}, {passwordSelector, "fixture-pass"}} {
		x, y, ok := fieldRect(s, field.selector)
		if !ok {
			t.Fatalf("missing field %s", field.selector)
		}
		clickDisplay(t, v, int(x)+left, int(y)+top)
		if err := v.typeString(field.value); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.key(0xff0d); err != nil {
		t.Fatal(err)
	}
	seen = readFeed(t, lines, 10, func(seen []map[string]any) bool { return hasSelector(seen, marker) })
	if !hasSelector(seen, marker) || submissions.Load() != 1 {
		t.Fatal("native Enter did not produce the private marker at the SPA URL")
	}
	var capturedSubmitButton bool
	for _, e := range eventsOf(seen, "click") {
		if e["selector"] == submitSelector {
			capturedSubmitButton = true
		}
	}
	if !capturedSubmitButton {
		t.Fatal("native Enter did not capture the implicitly clicked submit button in the existing trace shape")
	}
	if len(eventsOf(seen, "navigation")) != 0 {
		t.Fatal("SPA fixture unexpectedly navigated")
	}
	s.Close()

	for _, tc := range []struct {
		name, pw, action, selector string
		wantMFA, wantPositive      bool
	}{
		{"click", "fixture-pass", "click", submitSelector, false, true},
		{"enter", "fixture-pass", "press", "Enter", false, true},
		{"rejected", "wrong-password", "press", "Enter", false, false},
		{"mfa", "needs-otp", "press", "Enter", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := []livedriver.Step{{Kind: "goto", URL: url}, {Kind: "fill", Selector: userSelector, Secret: "u"}, {Kind: "fill", Selector: passwordSelector, Secret: "p"},
				{Kind: tc.action, Selector: tc.selector}, {Kind: "wait", Ms: 1200}, {Kind: "goto", URL: url}, check}
			before, openedBefore := submissions.Load(), documents.Load()
			out := livedriver.Play(ctx, opt, app.URL, steps, func(_ context.Context, _ int, step livedriver.Step) (string, error) {
				if step.Secret == "u" {
					return "fixture-user", nil
				}
				return tc.pw, nil
			}, 12*time.Second)
			if submissions.Load() != before+1 || out.Facts.Error != "" || out.Facts.Positive != tc.wantPositive || out.Facts.MFA != tc.wantMFA || out.Facts.PasswordField == (tc.wantPositive || tc.wantMFA) {
				t.Fatalf("wrong outcome: submission count delta=%d, steps=%d, facts=%+v", submissions.Load()-before, out.Ran, out.Facts)
			}
			if tc.wantPositive {
				if documents.Load() != openedBefore+1 {
					t.Fatal("successful same-URL sign-in reloaded the document")
				}
				if !out.Facts.SessionCookie || len(livedriver.CookieProof(ctx, opt, app.URL, check, out.Cookies)) == 0 {
					t.Fatal("fresh sign-in did not produce verifiable cookies")
				}
				before := anonymous.Load()
				if !livedriver.AnonymousDenied(ctx, opt, app.URL, check) || anonymous.Load() == before {
					t.Fatal("anonymous control did not observe the SPA's auth gate")
				}
			} else if len(out.Cookies) != 0 || out.Facts.SessionCookie {
				t.Fatal("a negative outcome had an authenticated jar")
			}
		})
	}
	t.Run("reject asynchronously visible public marker", func(t *testing.T) {
		publicCheck := check
		publicCheck.URL = app.URL + "/public"
		if livedriver.AnonymousDenied(ctx, opt, app.URL, publicCheck) {
			t.Fatal("an asynchronously rendered public marker passed the anonymous control")
		}
	})
}
