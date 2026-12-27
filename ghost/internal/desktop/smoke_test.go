//go:build linux

package desktop

// A real desktop: Xvfb, bubblewrap, Chromium with a window, and the trace.
//
// # What this proves, and what it does not
//
// It proves the parts that only a real host can answer: that bubblewrap builds
// a namespace here (or refuses and says which policy refused), that Chromium
// starts in it on a private display, that the trace sees a load and a filled
// form, and that a file OUTSIDE the jail is not readable from inside it -- the
// Ctrl+O case the jail exists for.
//
// It is skipped when the host has no browser or no sandbox, and `t.Logf` says
// which, rather than failing on a machine that was never meant to run one.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

// smokeBrowser is the browser to drive, or "" to skip.
func smokeBrowser(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("CHROME"); p != "" {
		return p
	}
	for _, n := range []string{"chromium", "google-chrome", "google-chrome-stable", "chrome"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	t.Skip("no Chromium on this host; set CHROME")
	return ""
}

func TestRealDesktopSessionTracesAPage(t *testing.T) {
	exe := smokeBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if err := Probe(ctx, testPrefix); err != nil {
		t.Skipf("no sandbox on this host: %v", err)
	}

	app := newTestApp(t)
	s, err := Start(ctx, Options{Browser: exe, Prefix: testPrefix}, app.url())
	if err != nil {
		t.Fatalf("start the live session: %v", err)
	}
	t.Cleanup(func() {
		s.Close()
		for _, path := range []string{
			fmt.Sprintf("/tmp/.X%d-lock", s.d.Number),
			fmt.Sprintf("/tmp/.X11-unix/X%d", s.d.Number),
		} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Errorf("closing the recording did not release the private X display: %s (%v)", path, err)
			}
		}
	})

	// The trace: a navigation to the app, and a page snapshot with selectors.
	deadline := time.After(60 * time.Second)
	var sawNav, sawPage, sawHTTP bool
	var lastPage map[string]any
	for !(sawNav && sawPage && sawHTTP) {
		select {
		case line := <-s.Trace():
			var msg struct {
				T     string          `json:"t"`
				Event json.RawMessage `json:"event"`
			}
			if json.Unmarshal(line, &msg) != nil || msg.T != "trace" {
				continue
			}
			var ev map[string]any
			if json.Unmarshal(msg.Event, &ev) != nil {
				continue
			}
			switch ev["kind"] {
			case "navigation":
				if strings.Contains(anyString(ev["url"]), app.addr) {
					sawNav = true
				}
			case "page":
				// The page is read again every second and a half, and the first
				// reading can land while it is still being parsed, with the
				// email field there and the ones below it not yet.
				if sel, ok := ev["selectors"].([]any); ok && len(sel) > 0 {
					lastPage = ev
					pw, _ := ev["password_field"].(bool)
					mfa, _ := ev["mfa"].(bool)
					sawPage = pw && mfa
				}
			case "http":
				if st, _ := ev["status"].(float64); st >= 200 && st < 400 && ev["method"] == "GET" {
					sawHTTP = true
				}
			}
		case <-deadline:
			t.Fatalf("the trace did not report the navigation, the response and "+
				"the sign-in page with its password and one-time-code fields "+
				"(navigation=%v page=%v http=%v); the last page was %v",
				sawNav, sawPage, sawHTTP, lastPage)
		}
	}
}

// TestTheJailCannotReadTheHost checks the live mount layout and Chromium's
// upload path against a synthetic host-only file and a readable control.
func TestTheJailCannotReadTheHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := Probe(ctx, testPrefix); err != nil {
		t.Skipf("no sandbox on this host: %v", err)
	}
	secret := filepath.Join(t.TempDir(), "identity.json")
	if err := os.WriteFile(secret, []byte("agent identity"), 0o600); err != nil {
		t.Fatal(err)
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<!doctype html><input type="file" id="upload">`))
	}))
	defer app.Close()
	s, err := Start(ctx, Options{Browser: smokeBrowser(t), Prefix: testPrefix}, app.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	mark := s.mark
	j, err := NewJail(smokeBrowser(t))
	if err != nil {
		t.Fatal(err)
	}
	j.Display = s.d.Number
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skip("no bwrap")
	}
	args := append(JailArgs(j, mark), "--", "/bin/sh", "-c",
		`test -r /opt/chrome/`+filepath.Base(j.Binary)+` && test ! -e "$1" && test ! -e /etc/ssl/private`, "sh", secret)
	argv := Wrap(testPrefix, bwrap, args)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // G204: test invokes the local sandbox wrapper and a fixed confinement probe.
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("namespace containment check failed: %v (%s)", err, out)
	}
	if err := os.WriteFile(filepath.Join(mark, "home", "control.txt"), []byte("readable control"), 0600); err != nil {
		t.Fatal(err)
	}
	readSelected := func(path string) (string, error) {
		var text string
		upload, cancel := context.WithTimeout(s.tab, 3*time.Second)
		defer cancel()
		err := chromedp.Run(upload, chromedp.SetUploadFiles("#upload", []string{path}, chromedp.ByQuery),
			chromedp.Evaluate(`document.querySelector('#upload').files[0]?.text().catch(()=>null) ?? null`, &text,
				func(p *runtime.EvaluateParams) *runtime.EvaluateParams { return p.WithAwaitPromise(true) }))
		return text, err
	}
	if text, err := readSelected("/home/oddjob/control.txt"); err != nil || text != "readable control" {
		t.Fatalf("browser could not read its own file: %v", err)
	}
	if text, _ := readSelected(secret); strings.Contains(text, "agent identity") {
		t.Fatal("Chromium read the synthetic host-only file")
	}
}

func anyString(v any) string {
	s, _ := v.(string)
	return s
}

// testPrefix is `GHOST_DISPLAY_PREFIX` for this process, read once.
//
// The tests read the same setting the agent uses rather than a shortcut of
// their own: a host that needs `aa-exec -p chrome --` needs it for the smoke
// test too, and a test that quietly used a different wrapper would prove a
// browser nobody runs.
var testPrefix = func() []string {
	if v := os.Getenv("GHOST_DISPLAY_PREFIX"); v != "" {
		return strings.Fields(v)
	}
	return defaultPrefixIfAvailable(context.Background())
}()
