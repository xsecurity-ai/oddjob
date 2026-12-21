package tasks

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

// Against a real server, because the failure this replaces was silent
// in exactly the way a mock cannot show: the old implementation shelled
// out, and a missing binary or a missing wordlist produced a clean
// "0 paths found" that looked like a scanned site with nothing on it.
func TestGobusterFindsPaths(t *testing.T) {
	// Guarded: gobuster sends concurrently, so the handler runs on
	// several goroutines at once and the test reads these afterwards.
	// Without the mutex this is a data race, which `go test -race`
	// fails on — CI does, and this did.
	var mu sync.Mutex
	var seenUA, seenAuth, seenCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenUA = r.UserAgent()
		if a := r.Header.Get("Authorization"); a != "" {
			seenAuth = a
		}
		if c := r.Header.Get("Cookie"); c != "" {
			seenCookie = c
		}
		mu.Unlock()
		switch strings.TrimPrefix(r.URL.Path, "/") {
		case "admin":
			w.WriteHeader(http.StatusOK)
		case "secret":
			// A 403 says the path EXISTS. gobuster's own default
			// allowlist would hide it, which is why this uses a
			// blacklist of 404 instead.
			w.WriteHeader(http.StatusForbidden)
		case "login":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := runGobuster(context.Background(), map[string]any{
		"url":      srv.URL,
		"threads":  4,
		"username": "scanner",
		"password": "hunter2",
		"cookies":  "session=abc123",
	}, t.TempDir())

	if res.Status != "done" {
		t.Fatalf("status=%s err=%s stderr=%s", res.Status, res.Error, res.Stderr)
	}
	var out struct {
		URL      string   `json:"url"`
		Wordlist string   `json:"wordlist"`
		Found    []string `json:"found"`
		Hits     []struct {
			Path   string `json:"path"`
			Status int    `json:"status"`
			Method string `json:"method"`
		} `json:"hits"`
	}
	if err := json.Unmarshal([]byte(res.Output), &out); err != nil {
		t.Fatalf("output is not the documented shape: %v", err)
	}
	joined := strings.Join(out.Found, "\n")

	for _, want := range []string{"admin", "secret", "login"} {
		if !strings.Contains(joined, want) {
			t.Errorf("did not find /%s; found: %v", want, out.Found)
		}
	}
	// 403 and 401 must survive. This is the assertion that would fail
	// if somebody "fixed" the status handling back to an allowlist.
	if !strings.Contains(joined, "secret") {
		t.Error("a 403 was dropped — a path that exists was reported as absent")
	}
	// ...and a 404 must not be reported as a find.
	if strings.Contains(joined, "nonexistent-path-xyz") {
		t.Error("a 404 was reported as a result")
	}

	// The status, structured. gobuster knows it -- `Result` carries
	// `StatusCode` -- and this used to keep only the rendered line
	// "/admin (Status: 200)", which put the status in the inventory
	// as prose that nothing could query. The Web view's Status column
	// was empty for every path content discovery found.
	byPath := map[string]int{}
	for _, h := range out.Hits {
		byPath[strings.TrimPrefix(h.Path, "/")] = h.Status
		if h.Method != "GET" {
			t.Errorf("%s: verb was %q, want GET", h.Path, h.Method)
		}
	}
	if len(out.Hits) == 0 {
		t.Fatal("no `hits` — the structured results were dropped again")
	}
	for path, want := range map[string]int{
		"admin": 200, "secret": 403, "login": 401,
	} {
		if got := byPath[path]; got != want {
			t.Errorf("/%s came back as %d, want %d — the status is the "+
				"finding, a 403 is not a 200", path, got, want)
		}
	}

	// Attribution: the target's own logs should say who this was.
	//
	// Compared against the constant rather than against a substring of
	// it. A `Contains(ua, "Oddjob")` here went stale the moment the
	// default was recased to "OddJob" — it was asserting a spelling,
	// not the behaviour, and the behaviour is "whatever the default
	// is, is what goes on the wire".
	mu.Lock()
	defer mu.Unlock()
	if seenUA != defaultUserAgent {
		t.Errorf("user agent was %q, want the default %q",
			seenUA, defaultUserAgent)
	}
	// Credentials reached the wire, which is the authenticated-
	// discovery case.
	if seenAuth == "" {
		t.Error("basic auth credentials were not sent")
	}
	if !strings.Contains(seenCookie, "session=abc123") {
		t.Errorf("cookies were not sent: %q", seenCookie)
	}
}

// hitWire is the capture-carrying shape of one hit.
type hitWire struct {
	Path        string `json:"path"`
	Status      int    `json:"status"`
	RequestB64  string `json:"request_b64"`
	ResponseB64 string `json:"response_b64"`
	Truncated   bool   `json:"truncated"`
}

func gobusterHits(t *testing.T, out string) []hitWire {
	t.Helper()
	var doc struct {
		Hits []hitWire `json:"hits"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("output is not the documented shape: %v", err)
	}
	return doc.Hits
}

// Every discovered path is followed up with one fetch whose raw request
// and raw response are captured, so the Web view's packet pane is
// populated instead of empty. This is the bug the change fixes.
func TestGobusterCapturesExchange(t *testing.T) {
	body := "<html>admin console</html>"
	// Larger than the cap, to prove the response is cut and said to be.
	big := strings.Repeat("A", gobusterRespCap*2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.TrimPrefix(r.URL.Path, "/") {
		case "admin":
			w.Header().Set("X-Marker", "console")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(body))
		case "backup":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(big))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := runGobuster(context.Background(), map[string]any{
		"url":      srv.URL,
		"threads":  4,
		"cookies":  "session=topsecret",
		"username": "scanner",
		"password": "hunter2",
	}, t.TempDir())
	if res.Status != "done" {
		t.Fatalf("status=%s err=%s stderr=%s", res.Status, res.Error, res.Stderr)
	}

	byPath := map[string]hitWire{}
	for _, h := range gobusterHits(t, res.Output) {
		byPath[strings.TrimPrefix(h.Path, "/")] = h
	}

	admin, ok := byPath["admin"]
	if !ok {
		t.Fatal("/admin was not discovered")
	}
	if admin.RequestB64 == "" || admin.ResponseB64 == "" {
		t.Fatal("/admin has no captured exchange — the packet pane would be empty")
	}
	req, err := base64.StdEncoding.DecodeString(admin.RequestB64)
	if err != nil {
		t.Fatalf("request_b64 is not base64: %v", err)
	}
	resp, err := base64.StdEncoding.DecodeString(admin.ResponseB64)
	if err != nil {
		t.Fatalf("response_b64 is not base64: %v", err)
	}
	// The real request line and the real response bytes, not a
	// re-rendering: the status line, a header the server set, and the body.
	if !strings.HasPrefix(string(req), "GET /admin HTTP/1.1\r\n") {
		t.Errorf("request does not open with the real request line:\n%s", req)
	}
	for _, want := range []string{"HTTP/1.1 200", "X-Marker: console", body} {
		if !strings.Contains(string(resp), want) {
			t.Errorf("captured response is missing %q:\n%s", want, resp)
		}
	}

	// The task's own discovery credentials went on the wire but are
	// redacted out of what is stored — the datastore must not accumulate
	// the engagement's Cookie/Authorization on every captured row.
	if strings.Contains(string(req), "topsecret") {
		t.Error("the Cookie value was stored — it must be redacted")
	}
	cred := base64.StdEncoding.EncodeToString([]byte("scanner:hunter2"))
	if strings.Contains(string(req), cred) {
		t.Error("the Basic auth credential was stored — it must be redacted")
	}
	if !strings.Contains(string(req), "Cookie: [redacted]") {
		t.Error("the Cookie header was dropped entirely; it must be kept but redacted")
	}

	// A response longer than the cap is cut, and says so, rather than
	// presenting a truncated body as the whole exchange.
	backup, ok := byPath["backup"]
	if !ok {
		t.Fatal("/backup was not discovered")
	}
	if !backup.Truncated {
		t.Error("an over-cap response was not marked truncated")
	}
	cut, _ := base64.StdEncoding.DecodeString(backup.ResponseB64)
	if len(cut) > gobusterRespCap {
		t.Errorf("captured response is %d bytes, over the %d cap", len(cut), gobusterRespCap)
	}
}

// The per-task fetch cap bounds how many discovered paths get a
// follow-up request, so a catch-all host answering thousands of words
// cannot turn one task into thousands of fetches.
func TestGobusterCaptureLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// admin and backup both 200, so both are keepers; everything
		// else is a 404 and never a hit.
		switch strings.TrimPrefix(r.URL.Path, "/") {
		case "admin", "backup":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := runGobuster(context.Background(), map[string]any{
		"url":           srv.URL,
		"threads":       4,
		"capture_limit": 1,
	}, t.TempDir())
	if res.Status != "done" {
		t.Fatalf("status=%s", res.Status)
	}
	captured := 0
	for _, h := range gobusterHits(t, res.Output) {
		if h.ResponseB64 != "" {
			captured++
		}
	}
	if captured != 1 {
		t.Errorf("capture_limit=1 captured %d exchanges, want 1", captured)
	}

	// `capture:false` turns the enrichment off entirely — the paths are
	// still discovered and reported, just without their bytes.
	res = runGobuster(context.Background(), map[string]any{
		"url":     srv.URL,
		"threads": 4,
		"capture": false,
	}, t.TempDir())
	hits := gobusterHits(t, res.Output)
	if len(hits) == 0 {
		t.Fatal("capture:false also dropped the hits")
	}
	for _, h := range hits {
		if h.ResponseB64 != "" {
			t.Error("capture:false still captured an exchange")
		}
	}
}

// The embedded list is what makes this work on a host with no dirb
// installed, which was the common failure.
func TestBuiltinWordlistIsUsable(t *testing.T) {
	if n := len(strings.Fields(builtinWordlist)); n < 1000 {
		t.Errorf("the built-in wordlist has %d entries, which is not a list", n)
	}
	for _, want := range []string{".env", "admin", "backup", "phpmyadmin"} {
		if !strings.Contains(builtinWordlist, want) {
			t.Errorf("the built-in wordlist is missing %q", want)
		}
	}
	// Staged into the task's own directory when nothing is on the host.
	dir := t.TempDir()
	p, builtin, err := wordlistPath(map[string]any{}, dir)
	if err != nil {
		t.Fatalf("staging failed: %v", err)
	}
	if !builtin && !strings.Contains(p, dir) {
		t.Logf("a host wordlist was found and preferred: %s", p)
	}
	// An explicitly named wordlist that does not exist is an error,
	// not a silent fallback to the built-in one: an operator who named
	// a list and got different results would have no way to tell.
	if _, _, err := wordlistPath(map[string]any{
		"wordlist": "/nonexistent/list.txt"}, dir); err == nil {
		t.Error("a missing named wordlist was accepted")
	}
}

// A project's own paths are APPENDED, never substituted.
//
// The failure this guards against is the quiet one: reading "add
// these three" as "use only these three" turns a 4,751-entry sweep
// into a three-request one that still reports as content discovery
// and still says "done".
func TestProjectWordsAppend(t *testing.T) {
	dir := t.TempDir()
	merged, builtin, err := wordlistPath(map[string]any{
		// []any is what arrives over JSON.
		"extra_words": []any{"deploy-internal", "/leading-slash", "admin", ""},
	}, dir)
	if err != nil {
		t.Fatalf("merging failed: %v", err)
	}
	// #nosec G304 -- `merged` is the path wordlistPath just
	// returned, inside this test's own TempDir
	b, err := os.ReadFile(merged)
	if err != nil {
		t.Fatalf("reading the merged list: %v", err)
	}
	words := strings.Split(strings.TrimSpace(string(b)), "\n")
	set := map[string]int{}
	for _, w := range words {
		set[strings.TrimSpace(w)]++
	}

	// The base list survives in full.
	if len(words) < 4000 {
		t.Errorf("merged list has %d entries — the base list was replaced, "+
			"not appended to", len(words))
	}
	for _, keep := range []string{".env", "phpmyadmin", "backup"} {
		if set[keep] == 0 {
			t.Errorf("base entry %q was lost", keep)
		}
	}
	// The project's additions are there.
	if set["deploy-internal"] == 0 {
		t.Error("the project's path was not appended")
	}
	// A leading slash is stripped: a wordlist holds paths relative to
	// the base url, and `/admin` would be requested as `//admin`.
	if set["leading-slash"] == 0 {
		t.Errorf("a leading slash was not stripped: %v",
			[]string{"leading-slash", "/leading-slash"})
	}
	// `admin` is already in SecLists; it must not be requested twice.
	if set["admin"] > 1 {
		t.Errorf("%q appears %d times — the merge did not deduplicate",
			"admin", set["admin"])
	}
	// Blank entries are dropped rather than becoming a request for "/".
	if set[""] > 0 {
		t.Error("a blank line became a wordlist entry")
	}
	if !builtin {
		t.Log("a host wordlist was used as the base, which is also correct")
	}

	// No extras means no merged file and no copying.
	plain, _, err := wordlistPath(map[string]any{}, dir)
	if err != nil {
		t.Fatalf("plain path failed: %v", err)
	}
	if strings.Contains(plain, "gobuster-wordlist.txt") {
		t.Error("a merged file was written when there was nothing to merge")
	}
}
