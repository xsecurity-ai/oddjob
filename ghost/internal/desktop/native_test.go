//go:build linux

package desktop

// The native path, end to end, against a real display and a real browser.
//
// # What these tests establish
//
//  - A person CLICKS and TYPES through RFB, and the trace records their input
//    values in the order they typed them -- the click and the keystrokes reach
//    Chromium as its own trusted input, and nothing in this package called the
//    browser while answering it (the deadlock the first click caused).
//
//  - The sign-in POST is recorded WITH its body, and the response that follows the
//    redirect is recorded with its body: the event is emitted on loading
//    finished, so neither body is lost to the request id being reused.
//
//  - `finish` over the shell relay's connection ends with `trace_end` carrying
//    the final facts and the session's cookie count -- and it answers immediately
//    on a page that is not loading anything.
//
//  - A TLS certificate the default policy refuses is refused, and the same page
//    loads when the plan says `allow_invalid_tls`.
//
// They need Xvfb, bubblewrap, x11vnc, xauth and a Chromium binary. Where any is
// missing the test SKIPS with the reason, because a machine that was never meant
// to run a desktop is not a failing test.

import (
	"io"
	"math"
	"regexp"
	"strconv"

	"context"
	"encoding/json"
	"fmt"
	"github.com/chromedp/chromedp"
	"github.com/xsecurity-ai/oddjob/ghost/internal/config"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const uiLoginForm = `<!doctype html><html><head><title>Sign in</title>
<style>
 body { margin: 0; font: 20px sans-serif; }
 form { padding: 24px; }
 input { display: block; margin: 12px 0; width: 360px; height: 32px; font-size: 18px; }
 button { width: 160px; height: 40px; font-size: 18px; }
</style></head><body>
<h1 style="padding:24px 24px 0">Sign in</h1>
<form method="post" action="/login" id="signin">
  <input type="text" name="username" id="username">
  <input type="password" name="password" id="password">
  <button type="submit" id="go">Sign in</button>
</form>
<script>
 document.addEventListener('pointermove', event => {
   if (event.isTrusted) window.fixturePointer = {
     x: event.clientX, y: event.clientY, screenX: event.screenX, screenY: event.screenY
   };
 });
</script>
</body></html>`

const uiHome = `<!doctype html><html><head><title>Dashboard</title></head><body>
<h1>Dashboard</h1><p id="who">Welcome back</p>
<a href="/settings" id="settings">Settings</a>
</body></html>`

// uiApp is the fixture: a sign-in form, a POST that is followed by a redirect,
// and a signed-in page.
type uiApp struct {
	srv *httptest.Server
	mu  sync.Mutex
	// posted is the body of the last /login POST, as the server read it.
	posted string
	hits   map[string]int
}

func newUIApp(t *testing.T) *uiApp {
	t.Helper()
	a := &uiApp{hits: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		a.mu.Lock()
		a.posted = r.PostForm.Encode()
		a.hits["login"]++
		a.mu.Unlock()
		//nolint:gosec // G124: The synthetic session cookie must transfer on plain HTTP loopback.
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "s1", Path: "/",
			HttpOnly: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, "/home", http.StatusSeeOther)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.hits["home"]++
		a.mu.Unlock()
		_, _ = w.Write([]byte(uiHome))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		a.mu.Lock()
		a.hits["loginform"]++
		a.mu.Unlock()
		_, _ = w.Write([]byte(uiLoginForm))
	})
	a.srv = httptest.NewServer(mux)
	t.Cleanup(a.srv.Close)
	return a
}

func (a *uiApp) url() string { return a.srv.URL }

// desktopSkip is every reason this host cannot run one, in one place.
func desktopSkip(t *testing.T) string {
	t.Helper()
	exe := os.Getenv("CHROME")
	if exe == "" {
		for _, n := range []string{"chromium", "google-chrome", "google-chrome-stable", "chrome"} {
			if p, err := exec.LookPath(n); err == nil {
				exe = p
				break
			}
		}
	}
	if exe == "" {
		t.Skip("no Chromium on this host; set CHROME")
	}
	for _, n := range []string{"Xvfb", "x11vnc", "xauth", "bwrap"} {
		if _, err := exec.LookPath(n); err != nil {
			t.Skipf("%s is not installed", n)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := Probe(ctx, testPrefix); err != nil {
		t.Skipf("no sandbox on this host: %v", err)
	}
	return exe
}

// readFeed reads the session's feed until `n` events of a kind have arrived,
// and returns every line in order.
func readFeed(t *testing.T, lines <-chan []byte, secs int, done func(seen []map[string]any) bool) []map[string]any {
	t.Helper()
	var out []map[string]any
	deadline := time.After(time.Duration(secs) * time.Second)
	for {
		if done(out) {
			return out
		}
		select {
		case line := <-lines:
			var m map[string]any
			if json.Unmarshal(line, &m) == nil {
				out = append(out, m)
			}
		case <-deadline:
			return out
		}
	}
}

func kindsSeen(seen []map[string]any, kind string) int {
	n := 0
	for _, m := range seen {
		ev, _ := m["event"].(map[string]any)
		if ev != nil && ev["kind"] == kind {
			n++
		}
	}
	return n
}

func eventsOf(seen []map[string]any, kind string) []map[string]any {
	var out []map[string]any
	for _, m := range seen {
		ev, _ := m["event"].(map[string]any)
		if ev != nil && ev["kind"] == kind {
			out = append(out, ev)
		}
	}
	return out
}

// fieldRect asks the browser where an element is, in the DISPLAY's coordinates.
//
// The one place a test is allowed to call the browser: it runs before the
// interaction, from the test's own goroutine.
func fieldRect(s *Session, selector string) (x, y uint16, ok bool) {
	s.stateMu.Lock()
	tab := s.tab
	s.stateMu.Unlock()
	if tab == nil {
		return 0, 0, false
	}
	ctx, cancel := context.WithTimeout(tab, 10*time.Second)
	defer cancel()
	var raw string
	js := `JSON.stringify((() => {
	  const el = document.querySelector(` + fmt.Sprintf("%q", selector) + `);
	  if (!el) return null;
	  const r = el.getBoundingClientRect();
	  return {x: Math.round(r.left + r.width/2), y: Math.round(r.top + r.height/2)};
	})())`
	if err := chromedpRun(ctx, evaluator(js, &raw)); err != nil || raw == "" || raw == "null" {
		return 0, 0, false
	}
	var pt struct {
		X int `json:"x"`
		Y int `json:"y"`
	}
	if json.Unmarshal([]byte(raw), &pt) != nil || pt.X <= 0 || pt.Y <= 0 || pt.X > math.MaxUint16 || pt.Y > math.MaxUint16 {
		return 0, 0, false
	}
	return uint16(pt.X), uint16(pt.Y), true
}

func clickDisplay(t *testing.T, v *viewer, x, y int) {
	t.Helper()
	if x < 0 || x > math.MaxUint16 || y < 0 || y > math.MaxUint16 {
		t.Fatalf("click outside RFB coordinate range: (%d, %d)", x, y)
		return
	}
	if err := v.click(uint16(x), uint16(y)); err != nil {
		t.Fatal(err)
	}
}

// fixtureOrigin uses a real RFB pointer move to locate the painted fixture.
// The browser's outer and inner heights may briefly disagree with the window
// tree on a busy runner. Wait for trusted pointer delivery without clicking or
// using DevTools to inject an event, then use that viewport-to-screen offset.
func fixtureOrigin(t *testing.T, v *viewer, s *Session) (left, top int, scale float64) {
	t.Helper()
	const x, y = 320, 320
	if err := v.pointer(x-2, y, 0); err != nil {
		t.Fatal(err)
	}
	if err := v.pointer(x, y, 0); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(s.tab, 8*time.Second)
	defer cancel()
	var point *struct {
		X       float64 `json:"x"`
		Y       float64 `json:"y"`
		ScreenX float64 `json:"screenX"`
		ScreenY float64 `json:"screenY"`
		Scale   float64 `json:"scale"`
	}
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := chromedp.Run(ctx, chromedp.Evaluate(
			"window.fixturePointer ? {...window.fixturePointer, scale: devicePixelRatio} : null", &point)); err != nil {
			t.Fatalf("could not observe delivery of the RFB pointer to the fixture: %v", err)
		}
		// Chrome can deliver a trusted event for its initial cursor position
		// before our RFB move is processed. Match the point we actually sent.
		if point != nil && point.Scale > 0 &&
			math.Abs(point.ScreenX*point.Scale-x) <= 1 && math.Abs(point.ScreenY*point.Scale-y) <= 1 {
			return int(math.Round((point.ScreenX - point.X) * point.Scale)),
				int(math.Round((point.ScreenY - point.Y) * point.Scale)), point.Scale
		}
		select {
		case <-ctx.Done():
			t.Fatal("the fixture did not receive a trusted RFB pointer move")
		case <-tick.C:
		}
	}
}

func TestNativeClickAndTypeAreRecordedInOrder(t *testing.T) {
	exe := desktopSkip(t)
	app := newUIApp(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	s, err := Start(ctx, Options{Browser: exe, Prefix: testPrefix}, app.url())
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer s.Close()

	v, lines := openTestViewer(t, ctx, s)

	left, top, scale := fixtureOrigin(t, v, s)

	for _, item := range []struct{ selector, value string }{{"#username", "ops"}, {"#password", "Secret1"}, {"#go", ""}} {
		x, y, ok := fieldRect(s, item.selector)
		if !ok {
			t.Fatalf("no position for %s", item.selector)
		}
		clickDisplay(t, v, int(math.Round(float64(x)*scale))+left, int(math.Round(float64(y)*scale))+top)
		if err := v.typeString(item.value); err != nil {
			t.Fatal(err)
		}
	}
	seen := readFeed(t, lines, 10, func(seen []map[string]any) bool { return anyPOST(seen) && anyDoc200(seen) })
	ins := eventsOf(seen, "input")
	user, pass := -1, -1
	for i, in := range ins {
		if ts, ok := in["ts"].(float64); !ok || ts < 1e9 || ts > 1e11 {
			t.Fatal("input timestamp is not seconds")
		}
		if in["selector"] == "#username" && in["value"] == "ops" {
			user = i
		}
		if pass < 0 && in["selector"] == "#password" && in["value"] == "Secret1" && in["input_type"] == "password" {
			pass = i
		}
	}
	if user < 0 || pass <= user || kindsSeen(seen, "click") < 3 {
		t.Fatalf("missing ordered native interactions: %d inputs, %d clicks", len(ins), kindsSeen(seen, "click"))
	}

	// The POST with its body, and the response that followed the redirect.
	post := findPOST(seen)
	if post == nil {
		t.Fatal("the fixture's sign-in POST was not recorded")
	}
	body, _ := post["request_body"].(string)
	if !strings.Contains(body, "username=ops") ||
		!strings.Contains(body, "password=Secret1") {
		t.Fatal("the captured POST body did not contain both expected fixture fields")
	}
	if post["status"] != float64(303) || post["redirect_to"] != "/home" {
		t.Fatalf("redirect not recorded: status=%v location=%v", post["status"], post["redirect_to"])
	}
	if doc := findDoc200(seen); doc == nil {
		t.Fatal("the fixture's dashboard response was not recorded")
	} else if rb, _ := doc["response_body"].(string); !strings.Contains(rb, "Welcome back") {
		t.Fatal("the captured dashboard response body did not contain the fixture marker")
	}

	// This must come from the running snapshot loop, before finishing.
	dashboard := readFeed(t, lines, 4, func(seen []map[string]any) bool {
		for _, ev := range eventsOf(seen, "page") {
			markers, _ := ev["markers"].([]any)
			for _, marker := range markers {
				if marker == "#who" {
					return true
				}
			}
		}
		return false
	})
	markerSeen := false
	for _, ev := range eventsOf(dashboard, "page") {
		markers, _ := ev["markers"].([]any)
		for _, marker := range markers {
			if marker == "#who" {
				markerSeen = true
			}
		}
	}
	if !markerSeen {
		t.Fatal("running trace did not snapshot the dashboard marker")
	}

	// `finish` on the session itself: trace_end with the final facts and a
	// cookie count, promptly, on a page that is not loading anything.
	start := time.Now()
	s.Finish()
	var end map[string]any
	for time.Since(start) < 15*time.Second {
		select {
		case line := <-lines:
			var m map[string]any
			if json.Unmarshal(line, &m) == nil && m["t"] == "trace_end" {
				end = m
			}
		case <-time.After(100 * time.Millisecond):
		}
		if end != nil {
			break
		}
	}
	if end == nil {
		t.Fatalf("finish produced no trace_end")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("finish took %s on a static page", elapsed)
	}
	facts, _ := end["facts"].(map[string]any)
	if facts == nil {
		t.Fatalf("trace_end has no facts: %v", end)
	}
	if facts["password_field"] != false || facts["mfa"] != false {
		t.Fatalf("the final page was not the dashboard: %v", facts)
	}
	if n, ok := facts["cookie_count"].(float64); !ok || n < 1 {
		t.Fatalf("the session's own cookie was not counted: %v", facts)
	}
	jar, ok := end["cookies"].([]any)
	if !ok || len(jar) != 1 {
		t.Fatal("missing bounded origin cookie jar")
	}
	if cookie, ok := jar[0].(map[string]any); !ok || cookie["name"] != "session" {
		t.Fatal("missing bounded origin cookie jar")
	}
	// The location of the session is in the facts, and it is the
	// application: nothing about this is authorization for anything.
	if u, _ := facts["final_url"].(string); !strings.Contains(u, "/home") {
		t.Fatalf("trace_end does not say where the session ended: %v", facts)
	}

	app.mu.Lock()
	posted := app.posted
	app.mu.Unlock()
	if !strings.Contains(posted, "password=Secret1") {
		t.Fatalf("the fixture server never saw the typed password: %q", posted)
	}
	s.Close()
	assertDesktopRemoved(t, s)
}

func assertDesktopRemoved(t *testing.T, s *Session) {
	t.Helper()
	for _, path := range []string{s.mark, filepath.Join(s.mark, "home", "profile"), s.d.Xauth} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("desktop teardown left %s: %v", path, err)
		}
	}
}

func anyValue(ins []map[string]any, want string) bool {
	for _, in := range ins {
		if in["value"] == want {
			return true
		}
	}
	return false
}

func anyPOST(seen []map[string]any) bool { return findPOST(seen) != nil }

func findPOST(seen []map[string]any) map[string]any {
	for _, ev := range eventsOf(seen, "http") {
		if ev["method"] == "POST" {
			return ev
		}
	}
	return nil
}

func anyDoc200(seen []map[string]any) bool { return findDoc200(seen) != nil }

func findDoc200(seen []map[string]any) map[string]any {
	for _, ev := range eventsOf(seen, "http") {
		st, _ := ev["status"].(float64)
		if ev["resource"] == "Document" && st == 200 {
			if rb, _ := ev["response_body"].(string); strings.Contains(rb, "Welcome back") {
				return ev
			}
		}
	}
	return nil
}

// evaluator is the one place this test file reads the page rather than the
// trace, used for element positions before an interaction.
func evaluator(js string, out *string) func(context.Context) error {
	return func(ctx context.Context) error {
		return chromedp.Evaluate(js, out).Do(ctx)
	}
}

func TestNativeStartupDetectsSandboxWithDisplayPrefixUnset(t *testing.T) {
	exe := desktopSkip(t)
	t.Setenv("GHOST_BROWSER", exe)
	t.Setenv("GHOST_DISPLAY_PREFIX", "")
	if err := os.Unsetenv("GHOST_DISPLAY_PREFIX"); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.FromEnv()
	if cfg.Browser != exe || cfg.DisplayPrefix != nil {
		t.Fatalf("unexpected desktop config: browser=%q prefix=%#v", cfg.Browser, cfg.DisplayPrefix)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if issues := SelfCheck(ctx, cfg.Browser, cfg.DisplayPrefix); len(issues) > 0 {
		t.Fatalf("ghost run desktop preflight: %v", issues)
	}
	s, err := Start(ctx, Options{Browser: cfg.Browser, Prefix: cfg.DisplayPrefix}, newUIApp(t).url())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	select {
	case line := <-s.Trace():
		if string(line) != `{"t":"desktop_ready"}` {
			t.Fatalf("expected desktop_ready, got %s", line)
		}
	case <-ctx.Done():
		t.Fatal("desktop did not become ready")
	}
}

func TestNativeTLSVerificationIsPerSession(t *testing.T) {
	exe := desktopSkip(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<title>Local TLS fixture</title><p id="tls">TLS fixture</p>`))
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	options := Options{Browser: exe, Prefix: testPrefix}
	rejected, err := Start(ctx, options, srv.URL)
	if rejected != nil {
		rejected.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "ERR_CERT_AUTHORITY_INVALID") {
		t.Fatalf("expected specific certificate refusal; got %v", err)
	}
	options.AllowInvalidTLS = true
	allowed, err := Start(ctx, options, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer allowed.Close()
	lines := readFeed(t, allowed.Trace(), 3, func(seen []map[string]any) bool { return kindsSeen(seen, "page") > 0 })
	if kindsSeen(lines, "page") == 0 {
		t.Fatal("TLS opt-in did not load the fixture")
	}
}

func TestNativePromptIsLeftForTheOperatorAndFinishIsBounded(t *testing.T) {
	exe := desktopSkip(t)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<!doctype html><p id="before">Before prompt</p><script>
   const choice=prompt('Synthetic confirmation');
   document.body.dataset.choice=choice===null?'dismissed':'answered';
  </script>`))
	}))
	defer app.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	session, err := Start(ctx, Options{Browser: exe, Prefix: testPrefix}, app.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	prompted := func(seen []map[string]any) bool {
		for _, e := range eventsOf(seen, "page") {
			if e["dialog"] == "prompt" {
				return true
			}
		}
		return false
	}
	if !prompted(readFeed(t, session.Trace(), 3, prompted)) {
		t.Fatal("the native prompt was not observed")
	}
	// Evaluating the page would complete immediately if a recorder had
	// dismissed the prompt. While the operator owns it CDP remains blocked.
	check, stop := context.WithTimeout(session.tab, 250*time.Millisecond)
	defer stop()
	var choice string
	if err := chromedp.Run(check, chromedp.Evaluate(`document.body.dataset.choice`, &choice)); err == nil {
		t.Fatalf("the prompt was dismissed without native input: %q", choice)
	}
	began := time.Now()
	session.Finish()
	ended := func(seen []map[string]any) bool {
		for _, m := range seen {
			if m["t"] == "trace_end" {
				return true
			}
		}
		return false
	}
	if !ended(readFeed(t, session.Trace(), 2, ended)) || time.Since(began) > 6*time.Second {
		t.Fatal("finishing a recording with a prompt stalled")
	}
	cancel()
	select {
	case <-session.Done():
	case <-time.After(6 * time.Second):
		t.Fatal("cancel did not end the desktop session")
	}
	closed := make(chan struct{})
	go func() { session.Close(); close(closed) }()
	select {
	case <-closed:
		assertDesktopRemoved(t, session)
	case <-time.After(6 * time.Second):
		t.Fatal("prompt prevented desktop cleanup")
	}
}

func TestNativeBlocksCrossOriginRedirect(t *testing.T) {
	exe := desktopSkip(t)
	var hits atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer outside.Close()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, outside.URL, http.StatusFound) }))
	defer app.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := Start(ctx, Options{Browser: exe, Prefix: testPrefix}, app.URL)
	if s != nil {
		s.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "ERR_BLOCKED_BY_CLIENT") || hits.Load() != 0 {
		t.Fatalf("outside-origin redirect was not refused before egress: %v, hits=%d", err, hits.Load())
	}
}

func openTestViewer(t *testing.T, ctx context.Context, s *Session) (*viewer, <-chan []byte) {
	t.Helper()
	// Bridge the same two directions used by the shell relay. The RFB
	// reader never consumes trace lines, even when both arrive together.
	viewerSide, bridge := net.Pipe()
	t.Cleanup(func() { _ = viewerSide.Close() })
	t.Cleanup(func() { _ = bridge.Close() })
	_ = viewerSide.SetDeadline(time.Now().Add(12 * time.Second))
	lines := make(chan []byte, 128)
	go func() {
		for line := range s.Trace() {
			var m struct {
				T    string
				Data []byte
			}
			if json.Unmarshal(line, &m) != nil {
				return
			}
			if m.T == "rfb" {
				if _, err := bridge.Write(m.Data); err != nil {
					return
				}
				continue
			}
			select {
			case lines <- line:
			case <-s.Done():
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := bridge.Read(buf)
			if n > 0 {
				if s.ToV(buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	first := readFeed(t, lines, 2, func(seen []map[string]any) bool { return len(seen) > 0 })
	if len(first) == 0 || first[0]["t"] != "desktop_ready" {
		t.Fatal("desktop_ready was not first")
	}
	_ = viewerSide.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := viewerSide.Read(make([]byte, 1)); err == nil {
		t.Fatal("RFB arrived before rfb_open")
	}
	_ = viewerSide.SetDeadline(time.Now().Add(12 * time.Second))
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	v, err := connectViewer(ctx, viewerSide)
	if err != nil {
		t.Fatal(err)
	}
	// Consume an actual framebuffer update before forwarding input.
	var msg [1]byte
	if _, err = io.ReadFull(viewerSide, msg[:]); err != nil || msg[0] != 0 {
		t.Fatalf("no framebuffer update: type=%d err=%v", msg[0], err)
	}
	go func() { _, _ = io.Copy(io.Discard, viewerSide) }()
	return v, lines
}

// windowGeometry reports width, height and position from the private X display.
func windowGeometry(t *testing.T, ctx context.Context, s *Session, title string) []string {
	t.Helper()
	win := exec.CommandContext(ctx, "xwininfo", "-root", "-tree")
	win.Env = append(os.Environ(), fmt.Sprintf("DISPLAY=:%d", s.d.Number), "XAUTHORITY="+s.d.Xauth)
	tree, err := win.Output()
	if err != nil {
		t.Fatalf("inspect private display: %v", err)
	}
	geometry := regexp.MustCompile(`(?m)"` + regexp.QuoteMeta(title) + `[^"\n]*"[^\n]*?\s(\d+)x(\d+)\+(-?\d+)\+(-?\d+)`).FindStringSubmatch(string(tree))
	if len(geometry) == 0 {
		return nil
	}
	return geometry[1:]
}

func contentOrigin(t *testing.T, ctx context.Context, s *Session, title string) (int, int) {
	t.Helper()
	// Without a window manager, outerHeight can be stale on startup.
	geometry := windowGeometry(t, ctx, s, title)
	if len(geometry) != 4 {
		t.Fatal("the fixture is not displayed in the X window")
	}
	height, _ := strconv.Atoi(geometry[1])
	left, _ := strconv.Atoi(geometry[2])
	top, _ := strconv.Atoi(geometry[3])
	var inner int
	if err := chromedp.Run(s.tab, chromedp.Evaluate("innerHeight", &inner)); err != nil {
		t.Fatal(err)
	}
	return left, top + height - inner
}

func TestNativeFilePicker(t *testing.T) {
	exe := desktopSkip(t)
	hostOnly := filepath.Join(t.TempDir(), "host-only.txt")
	if err := os.WriteFile(hostOnly, []byte("host sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	selected := make(chan string, 4)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/selected" {
			data, _ := io.ReadAll(io.LimitReader(r.Body, 256))
			selected <- string(data)
			return
		}
		_, _ = io.WriteString(w, `<!doctype html><title>Upload fixture</title><input id="upload" type="file"><input id="after" type="text"><script>
 document.querySelector('#upload').addEventListener('change', async e => {
   const data = await e.target.files[0].text().catch(()=>'UNREADABLE');
   fetch('/selected',{method:'POST',body:data});
 });
 </script>`)
	}))
	defer app.Close()
	const (
		control = 0xffe3
		enter   = 0xff0d
		escape  = 0xff1b
		tab     = 0xff09
	)
	enterPath := func(t *testing.T, v *viewer, path string) {
		t.Helper()
		for _, send := range []func() error{
			func() error { return v.keyState(control, true) },
			func() error { return v.key('l') },
			func() error { return v.keyState(control, false) },
			func() error { return v.typeString(path) },
			func() error { return v.key(enter) },
		} {
			if err := send(); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, finish := range []bool{true, false} {
		name := "reject host file, restore keyboard, and cancel"
		if finish {
			name = "select by keyboard and finish with chooser open"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			s, err := Start(ctx, Options{Browser: exe, Prefix: testPrefix}, app.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if finish {
				if err := os.WriteFile(filepath.Join(s.mark, "home", "picker-control.txt"), []byte("sandbox control"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			v, lines := openTestViewer(t, ctx, s)
			left, top := contentOrigin(t, ctx, s, "Upload fixture")
			_, y, ok := fieldRect(s, "#upload")
			if !ok {
				t.Fatal("fixture file input missing")
			}
			open := func() {
				t.Helper()
				// Click the Choose File button rather than the filename label.
				clickDisplay(t, v, left+35, top+int(y))
				deadline := time.Now().Add(4 * time.Second)
				for time.Now().Before(deadline) {
					if len(windowGeometry(t, ctx, s, "Open File")) != 0 {
						return
					}
					select {
					case <-s.Done():
						// Classify the browser's private diagnostics without emitting
						// raw browser output, paths, or fixture data into CI logs.
						last := strings.ToLower(s.b.stderr.String())
						switch {
						case strings.Contains(last, "gdk-pixbuf"), strings.Contains(last, "icon theme"):
							t.Fatal("desktop ended while GTK loaded file-picker icon or MIME resources")
						case strings.Contains(last, "gtk:error"), strings.Contains(last, "gtk-error"):
							t.Fatal("desktop ended with a GTK error before opening the chooser")
						default:
							t.Fatal("desktop ended before opening GTK file chooser")
						}
					case <-time.After(50 * time.Millisecond):
					}
				}
				t.Fatal("GTK file chooser did not open")
			}
			open()
			if finish {
				enterPath(t, v, "/home/oddjob/picker-control.txt")
				select {
				case got := <-selected:
					if got != "sandbox control" {
						t.Fatalf("unexpected selected file contents: %q", got)
					}
				case <-time.After(20 * time.Second):
					t.Fatal("native keyboard selection did not reach the fixture")
				}
				open()
				s.Finish()
				seen := readFeed(t, lines, 6, func(seen []map[string]any) bool { return len(seen) > 0 && seen[len(seen)-1]["t"] == "trace_end" })
				if len(seen) == 0 || seen[len(seen)-1]["t"] != "trace_end" {
					t.Fatal("Finish did not send trace_end with the native chooser open")
				}
				facts, _ := seen[len(seen)-1]["facts"].(map[string]any)
				if facts["origin"] != app.URL || facts["status"] != float64(200) || facts["error"] != nil {
					t.Fatalf("Finish lost scoped page facts: %v", facts)
				}
			} else {
				enterPath(t, v, hostOnly)
				// GTK presents an error inside the chooser. Escape closes the error
				// and then the chooser itself; send no mouse input to restore focus.
				time.Sleep(300 * time.Millisecond)
				select {
				case got := <-selected:
					t.Fatalf("host-only selection reached the fixture: %q", got)
				default:
				}
				for i := 0; i < 3 && len(windowGeometry(t, ctx, s, "Open File")) != 0; i++ {
					if err := v.key(escape); err != nil {
						t.Fatal(err)
					}
					time.Sleep(140 * time.Millisecond)
				}
				if len(windowGeometry(t, ctx, s, "Open File")) != 0 {
					t.Fatal("Escape did not close the chooser")
				}
				if err := v.key(tab); err != nil {
					t.Fatal(err)
				}
				if err := v.typeString("restored"); err != nil {
					t.Fatal(err)
				}
				seen := readFeed(t, lines, 3, func(seen []map[string]any) bool { return anyValue(eventsOf(seen, "input"), "restored") })
				if !anyValue(eventsOf(seen, "input"), "restored") {
					t.Fatal("keyboard did not return to startup Chromium after Escape")
				}
				var selectedFiles int
				if err := chromedp.Run(s.tab, chromedp.Evaluate(`document.querySelector('#upload').files.length`, &selectedFiles)); err != nil || selectedFiles != 0 {
					t.Fatalf("host-only path left a selected file: files=%d, error=%v", selectedFiles, err)
				}
				open()
				cancel()
				select {
				case <-s.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("desktop did not end after cancellation")
				}
			}
			s.Close()
			assertDesktopRemoved(t, s)
		})
	}
}
