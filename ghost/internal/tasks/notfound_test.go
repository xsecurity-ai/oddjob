package tasks

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// sweepOut is the part of a result these tests read.
type sweepOut struct {
	Found  []string `json:"found"`
	Filter struct {
		Rules []struct {
			Status   int    `json:"status"`
			By       string `json:"by"`
			Excluded string `json:"excluded"`
		} `json:"rules"`
		Filtered int `json:"filtered"`
		Probes   int `json:"probes"`
	} `json:"not_found_filter"`
	NotTested string `json:"not_tested"`
	Stopped   string `json:"stopped_early"`
}

func words(t *testing.T, ws ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(p, []byte(strings.Join(ws, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func filler(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("word%03d", i)
	}
	return out
}

func sweepFor(t *testing.T, run Runner, args map[string]any) (Result, sweepOut) {
	t.Helper()
	args["capture"] = false
	res := run(context.Background(), args, t.TempDir())
	var out sweepOut
	if res.Status == "done" {
		if err := json.Unmarshal([]byte(res.Output), &out); err != nil {
			t.Fatalf("output: %v", err)
		}
	}
	return res, out
}

func nonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

const shell = `<html><head><title>%s</title></head><body class="site">
<h1>Welcome to the portal</h1><p>%s</p><a href="/">Home</a> <a href="/help">Help</a>
</body></html>`

// Every way a site answers for a page it does not have, each with one real
// page behind the same status, which has to come through.
func TestGobusterLearnsTheNotFoundAnswer(t *testing.T) {
	real := func(w http.ResponseWriter) {
		_, _ = fmt.Fprintf(w, shell, "Admin", "The admin console, sign in here")
	}
	cases := []struct {
		name string
		by   string
		miss http.HandlerFunc
	}{
		{"constant page with 200", "body", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, shell, "Portal", "Nothing to see")
		}},
		{"path echoed, so the length varies", "body", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, shell, "Not found", "No page at "+r.URL.Path+" today") //nolint:gosec // test server echoes the path on purpose
		}},
		{"redirect to a login page", "redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/login?next="+r.URL.Path, http.StatusFound) //nolint:gosec // test server echoes the path on purpose
		}},
		{"redirect with a random state", "redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/login?state="+nonce(), http.StatusFound)
		}},
		{"redirect to the home page", "redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/", http.StatusFound)
		}},
		{"403 for everything", "body", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "Forbidden", http.StatusForbidden)
		}},
		{"401 for everything", "body", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "Sign in first", http.StatusUnauthorized)
		}},
		{"a token and the time in every page", "body", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, shell, "Oops", `<i data-id="`+nonce()+`"></i> at `+ //nolint:gosec // test server echoes the path on purpose
				time.Now().Format("15:04:05.000000000")+" for "+r.URL.Path)
		}},
		{"changes beyond recognition, same length", "length", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, nonce())
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					_, _ = fmt.Fprintf(w, shell, "Home", "The front page")
				case "/login":
					_, _ = fmt.Fprintf(w, shell, "Sign in", "token "+nonce())
				case "/admin", "/secret.php":
					real(w)
				default:
					c.miss(w, r)
				}
			}))
			defer srv.Close()
			res, out := sweepFor(t, runGobuster, map[string]any{"url": srv.URL,
				"extensions": "php",
				"wordlist":   words(t, append(filler(40), "admin", "a", "secret")...)})
			if res.Status != "done" || res.Error != "" {
				t.Fatalf("status=%s error=%q", res.Status, res.Error)
			}
			if want := []string{"admin", "secret.php"}; !slices.Equal(out.Found, want) {
				t.Errorf("found %v, want %v", out.Found, want)
			}
			if len(out.Filter.Rules) == 0 || out.Filter.Rules[0].By != c.by {
				t.Errorf("filtered by %+v, want %s", out.Filter.Rules, c.by)
			}
			if out.Filter.Filtered != 84 || !strings.Contains(res.Summary, "left out 84") {
				t.Errorf("filtered %d; summary %q", out.Filter.Filtered, res.Summary)
			}
		})
	}
}

// A page that differs from the not-found one by a few words, at the same
// status and the same length, is still a page.
func TestGobusterKeepsAPageOfTheSameLength(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			_, _ = fmt.Fprintf(w, shell, "Portal", "Admin sign in!")
			return
		}
		_, _ = fmt.Fprintf(w, shell, "Portal", "Nothing to see")
	}))
	defer srv.Close()
	_, out := sweepFor(t, runGobuster, map[string]any{"url": srv.URL,
		"wordlist": words(t, append(filler(5), "admin")...)})
	if !slices.Equal(out.Found, []string{"admin"}) {
		t.Errorf("found %v", out.Found)
	}
}

// `/x` to `/en/x` is how this site serves its real pages as well.
func TestGobusterComparesThePageBehindALocaleRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/en/about":
			_, _ = fmt.Fprintf(w, shell, "About", "Who we are")
		case strings.HasPrefix(r.URL.Path, "/en/"):
			_, _ = fmt.Fprintf(w, shell, "Portal", "Nothing to see")
		default:
			http.Redirect(w, r, "/en"+r.URL.Path, http.StatusFound) //nolint:gosec // test server echoes the path on purpose
		}
	}))
	defer srv.Close()
	_, out := sweepFor(t, runGobuster, map[string]any{"url": srv.URL,
		"wordlist": words(t, append(filler(5), "about")...)})
	if !slices.Equal(out.Found, []string{"about"}) {
		t.Errorf("found %v", out.Found)
	}
}

// Sites where no answer means anything. Not a failure, and not "nothing
// found" either.
func TestGobusterSaysWhenASiteCannotBeTested(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		elsewhere.Add(1)
	}))
	defer other.Close()
	// The same listener under another name, so another host to the client.
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	var n atomic.Int32
	cases := []struct {
		name, why string
		most      int32 // requests, 0 for "the wordlist was tried"
		h         http.HandlerFunc
	}{
		{"different every time", "different answer each time", maxCalibration,
			func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprint(w, strings.Repeat(nonce()+" ", int(n.Add(1))))
			}},
		{"a password for everything", "front page included", maxCalibration,
			func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "Sign in", http.StatusUnauthorized)
			}},
		{"everything is on another host", "redirect to " + otherURL, maxCalibration,
			func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, otherURL+r.URL.Path, http.StatusMovedPermanently) //nolint:gosec // test server echoes the path on purpose
			}},
		{"redirects without end", "redirect to", 11 * maxCalibration,
			func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, r.URL.Path+"?again=1", http.StatusFound) //nolint:gosec // test server echoes the path on purpose
			}},
		{"one page for everything", "all 30 paths tried", 0,
			func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprintf(w, shell, "Parked", "This domain is parked")
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var sent atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sent.Add(1)
				c.h(w, r)
			}))
			defer srv.Close()
			res, out := sweepFor(t, runGobuster, map[string]any{"url": srv.URL,
				"wordlist": words(t, filler(30)...)})
			if res.Status != "done" || !strings.HasPrefix(res.Error, notTestedMark) ||
				!strings.Contains(res.Error, c.why) {
				t.Fatalf("status=%s error=%q", res.Status, res.Error)
			}
			if out.NotTested == "" || len(out.Found) != 0 {
				t.Errorf("not_tested=%q found=%v", out.NotTested, out.Found)
			}
			if c.most > 0 && sent.Load() > c.most {
				t.Errorf("sent %d requests, want at most %d", sent.Load(), c.most)
			}
		})
	}
	if elsewhere.Load() != 0 {
		t.Errorf("%d request(s) went to a host the task did not name", elsewhere.Load())
	}
}

// Calibration obeys the task: how many, how fast, and with what.
func TestCalibrationKeepsTheTasksLimits(t *testing.T) {
	var mu sync.Mutex
	var at []time.Time
	paths := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		at = append(at, time.Now())
		paths[r.URL.Path] = true
		if user, _, _ := r.BasicAuth(); user != "scanner" ||
			r.Header.Get("Cookie") != "s=1" || r.UserAgent() != "acme-test" {
			t.Errorf("%s was sent without the task's own headers", r.URL.Path)
		}
		http.Error(w, "Sign in", http.StatusUnauthorized)
	}))
	defer srv.Close()
	_, out := sweepFor(t, runGobuster, map[string]any{"url": srv.URL,
		"extensions": "php,asp,aspx,jsp,html,txt,bak,old", "delay_ms": 20,
		"username": "scanner", "password": "x", "cookies": "s=1",
		"user_agent": "acme-test", "wordlist": words(t, filler(3)...)})
	if len(at) > maxCalibration || out.Filter.Probes != len(at) {
		t.Errorf("sent %d requests and reported %d, want at most %d",
			len(at), out.Filter.Probes, maxCalibration)
	}
	for i := 1; i < len(at); i++ {
		if gap := at[i].Sub(at[i-1]); gap < 15*time.Millisecond {
			t.Errorf("request %d came %s after the last, want the task's 20ms", i, gap)
		}
	}
	var dir, ext bool
	for p := range paths {
		dir = dir || len(p) > 1 && strings.HasSuffix(p, "/")
		ext = ext || strings.HasSuffix(p, ".php")
	}
	if !dir || !ext {
		t.Errorf("no directory or extension form among %v", paths)
	}
}

// A WAF that starts refusing everything partway through.
func TestGobusterStopsWhenTheSiteTurns(t *testing.T) {
	list := append([]string{"admin"}, filler(400)...)
	for _, statusBefore := range []int{http.StatusNotFound, http.StatusOK} {
		var sent atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case sent.Add(1) > 100:
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprintf(w, "<p>Blocked. Request <b>%s</b> was denied by policy</p>", nonce())
			case r.URL.Path == "/admin":
				_, _ = fmt.Fprintf(w, shell, "Admin", "The admin console")
			default:
				w.WriteHeader(statusBefore)
				_, _ = fmt.Fprintf(w, shell, "Portal", "Nothing to see")
			}
		}))
		res, out := sweepFor(t, runGobuster, map[string]any{"url": srv.URL,
			"threads": 4, "wordlist": words(t, list...)})
		srv.Close()
		if res.Status != "done" || !strings.HasPrefix(res.Error, partlyTestedMark) ||
			!strings.Contains(res.Error, "of 401 paths") ||
			!strings.Contains(res.Error, "the 1 found before that were kept") {
			t.Fatalf("status=%s error=%q", res.Status, res.Error)
		}
		if !slices.Equal(out.Found, []string{"admin"}) || out.Stopped == "" {
			t.Errorf("found %v stopped=%q", out.Found, out.Stopped)
		}
		if sent.Load() > 200 {
			t.Errorf("%d requests: it did not stop", sent.Load())
		}
	}
}

// Answers asked for before the change arrive among the refusals after it.
func TestALateAnswerDoesNotKeepRefusals(t *testing.T) {
	is := func(name string, status int) *answer {
		body := map[int]string{200: "The admin console", 403: "Blocked by policy"}[status]
		return &answer{name: name, full: name, stem: name, status: status, size: int64(len(body)), body: body}
	}
	stopped := false
	g := &guard{threads: 4, stop: func() { stopped = true },
		absent: func(status int) bool { return status == http.StatusNotFound },
		fetch:  func(_ context.Context, name string) (*answer, error) { return is(name, 403), nil }}
	see := func(status, n int) {
		for range n {
			g.observe(context.Background(), is(fmt.Sprintf("w%d", g.answered), status))
		}
	}
	see(403, 1) // refused by itself, long before
	see(404, 20)
	see(403, 6)
	see(200, 1)
	see(403, 7)
	see(404, 1)
	see(403, recheckAfter)
	var kept []string
	for _, a := range g.hits {
		kept = append(kept, a.name)
	}
	if !stopped || !slices.Equal(kept, []string{"w0", "w27"}) || g.stopped.after != 21 {
		t.Errorf("stopped=%v kept=%v after=%+v", stopped, kept, g.stopped)
	}
}

// A server that refuses one stretch of the list alike has not turned.
func TestGobusterKeepsARunOfRefusals(t *testing.T) {
	list := filler(60)
	for i := range 90 {
		list = append(list, fmt.Sprintf(".hidden%02d", i))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.") {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	res, out := sweepFor(t, runGobuster, map[string]any{"url": srv.URL,
		"wordlist": words(t, append(list, filler(20)...)...)})
	if res.Error != "" || len(out.Found) != 90 {
		t.Errorf("error=%q found %d, want 90", res.Error, len(out.Found))
	}
}

// More than the 256 the old result channel held.
func TestGobusterKeepsEveryHit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/word") {
			_, _ = fmt.Fprint(w, "page "+r.URL.Path) //nolint:gosec // test server echoes the path on purpose
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	_, out := sweepFor(t, runGobuster, map[string]any{"url": srv.URL,
		"wordlist": words(t, filler(400)...)})
	if len(out.Found) != 400 {
		t.Errorf("kept %d of 400", len(out.Found))
	}
}

// A cancelled run returns: a worker used to be left holding a channel.
func TestGobusterStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sent.Add(1) == 60 {
			cancel()
		}
		_, _ = fmt.Fprint(w, "page "+r.URL.Path+nonce()) //nolint:gosec // test server echoes the path on purpose
	}))
	defer srv.Close()
	done := make(chan Result, 1)
	go func() {
		done <- runGobuster(ctx, map[string]any{"url": srv.URL,
			"wordlist": words(t, filler(2000)...)}, t.TempDir())
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the run never returned")
	}
}

func TestVhostLearnsTheUnknownHostAnswer(t *testing.T) {
	cases := []struct {
		name string
		miss http.HandlerFunc
	}{
		{"holding page", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, shell, "Portal", "Nothing to see")
		}},
		{"host echoed", func(w http.ResponseWriter, r *http.Request) {
			_, _ = fmt.Fprintf(w, shell, "Portal", "Unknown site "+r.Host) //nolint:gosec // test server echoes the host on purpose
		}},
		{"redirect to the same name", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+r.Host+"/", http.StatusMovedPermanently) //nolint:gosec // test server echoes the host on purpose
		}},
		{"refused", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "no such host", http.StatusMisdirectedRequest)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Host == "intranet.acme.example":
					_, _ = fmt.Fprintf(w, shell, "Intranet", "Staff only")
				case strings.HasPrefix(r.Host, "127."), r.Host == "www.acme.example":
					_, _ = fmt.Fprintf(w, shell, "Home", "token "+nonce())
				default:
					c.miss(w, r)
				}
			}))
			defer srv.Close()
			res, out := sweepFor(t, runVhost, map[string]any{"url": srv.URL,
				"domain":   "acme.example",
				"wordlist": words(t, append(filler(20), "intranet", "www")...)})
			if res.Status != "done" || res.Error != "" {
				t.Fatalf("status=%s error=%q", res.Status, res.Error)
			}
			if !slices.Equal(out.Found, []string{"intranet.acme.example"}) {
				t.Errorf("found %v", out.Found)
			}
			if wild := strings.Contains(res.Output, `"wildcard"`); wild == (c.name == "refused") {
				t.Errorf("wildcard reported: %t", wild)
			}
		})
	}
}

func TestVhostSaysWhenItCannotTell(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, strings.Repeat(nonce()+" ", int(n.Add(1))))
	}))
	defer srv.Close()
	res, _ := sweepFor(t, runVhost, map[string]any{"url": srv.URL,
		"domain": "acme.example", "wordlist": words(t, filler(20)...)})
	if res.Status != "done" || !strings.HasPrefix(res.Error, notTestedMark) {
		t.Errorf("status=%s error=%q", res.Status, res.Error)
	}
	if n.Load() > maxCalibration {
		t.Errorf("sent %d requests", n.Load())
	}
}

// A site that cannot be reached is still a failure, which is retried.
func TestSweepsFailWhenUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	for _, run := range []Runner{runGobuster, runVhost} {
		res, _ := sweepFor(t, run, map[string]any{"url": srv.URL,
			"wordlist": words(t, "admin")})
		if res.Status != "failed" || !strings.Contains(res.Error, "refused") {
			t.Errorf("status=%s error=%q", res.Status, res.Error)
		}
	}
}

// Old TLS is a fallback for a site with nothing newer, and a task can insist
// on a valid certificate.
func TestSweepTLS(t *testing.T) {
	for _, top := range []uint16{tls.VersionTLS11, tls.VersionTLS13} {
		var seen atomic.Uint32
		srv := httptest.NewUnstartedServer(http.HandlerFunc(
			func(_ http.ResponseWriter, r *http.Request) { seen.Store(uint32(r.TLS.Version)) }))
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: top} //nolint:gosec // G402: an old site
		srv.StartTLS()
		u, _ := neturl.Parse(srv.URL + "/")

		cl := siteClient(map[string]any{}, true)
		for range 2 {
			if _, err := ask(t.Context(), cl, map[string]any{}, *u, ""); err != nil {
				t.Fatalf("top %x: %v", top, err)
			}
		}
		if seen.Load() != uint32(top) {
			t.Errorf("spoke %x, want %x", seen.Load(), top)
		}
		strict := map[string]any{"verify_tls": true}
		if _, err := ask(t.Context(), siteClient(strict, true), strict, *u, ""); err == nil ||
			!strings.Contains(err.Error(), "certificate") {
			t.Errorf("verify_tls accepted a self-signed certificate: %v", err)
		}
		srv.Close()
	}
}
