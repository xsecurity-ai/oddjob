//go:build linux

package desktop

// A synthetic application for the smoke tests: a sign-in form that mints a
// session cookie, and a signed-in page. Loopback only.

import (
	"net"
	"net/http"
	"sync"
	"testing"
)

type testApp struct {
	addr string
	srv  *http.Server
	mu   sync.Mutex
}

func (a *testApp) url() string { return "http://" + a.addr }

const testLogin = `<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in</h1>
<form method="post" action="/login" id="signin">
  <label>Email <input type="email" name="email" id="email" autocomplete="username"></label>
  <label>Password <input type="password" name="password" id="password"></label>
  <label>Code <input type="text" name="otp" id="otp" autocomplete="one-time-code"></label>
  <button type="submit" id="go">Sign in</button>
</form>
</body></html>`

const testHome = `<!doctype html><html><head><title>Dashboard</title></head><body>
<h1 id="welcome">Welcome back</h1>
<a href="/settings" id="settings">Settings</a>
</body></html>`

func newTestApp(t *testing.T) *testApp {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	a := &testApp{addr: ln.Addr().String()}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/home" {
			_, _ = w.Write([]byte(testHome))
			return
		}
		_, _ = w.Write([]byte(testLogin))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		a.mu.Lock()
		seen := r.PostForm.Encode()
		a.mu.Unlock()
		_ = seen
		//nolint:gosec // G124: The synthetic session cookie must transfer on plain HTTP loopback.
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "s1", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, "/home", http.StatusSeeOther)
	})
	a.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5e9}
	go func() { _ = a.srv.Serve(ln) }()
	t.Cleanup(func() { _ = a.srv.Close() })
	return a
}
