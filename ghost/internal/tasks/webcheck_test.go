package tasks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// checkArgs asks for the fastest pace, so the tests do not sleep.
func checkArgs(u string, more map[string]any) map[string]any {
	a := map[string]any{"targets": []any{u}, "rps": 10.0}
	for k, v := range more {
		a[k] = v
	}
	return a
}

func quick(t *testing.T) {
	t.Helper()
	old := unpacedForTest
	unpacedForTest = true
	t.Cleanup(func() { unpacedForTest = old })
}

func readDoc(t *testing.T, r Result) checkDoc {
	t.Helper()
	if r.Status != "done" {
		t.Fatalf("task %s: %s", r.Status, r.Error)
	}
	var d checkDoc
	if err := json.Unmarshal([]byte(r.Output), &d); err != nil {
		t.Fatalf("%v in %s", err, r.Output)
	}
	return d
}

func htmlPage(w http.ResponseWriter, format string, a ...any) {
	w.Header().Set("Content-Type", "text/html")
	_, _ = fmt.Fprintf(w, format, a...) // #nosec G705 -- the test page is vulnerable on purpose
}

// ------------------------------------------------------------- params

func TestParamsFindsReflectedAndChanging(t *testing.T) {
	quick(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != http.MethodGet {
			t.Errorf("sent %s", r.Method)
		}
		extra := ""
		if q.Has("debug") {
			extra = "<pre>line one\nline two\nline three</pre>"
		}
		htmlPage(w, "<title>Hi</title><p>Hello %s</p>%s<input name='from_the_form'>%s",
			q.Get("lang"), extra, q.Get("from_the_form"))
	}))
	defer srv.Close()
	d := readDoc(t, runParams(context.Background(), checkArgs(srv.URL+"/a?id=1", nil), ""))
	r := d.Results[0]
	got := map[string]string{}
	for _, p := range r.Params {
		got[p.Name] = p.How
	}
	want := map[string]string{"lang": "reflected", "debug": "changes the response", "from_the_form": "reflected"}
	if r.State != stateFound || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("state %s params %v, want %v (%+v)", r.State, got, want, r.Info)
	}
	if d.Requests > paramsBudget {
		t.Errorf("%d requests, past the budget", d.Requests)
	}
}

func TestParamsStatesStayApart(t *testing.T) {
	quick(t)
	var n atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/plain", func(w http.ResponseWriter, _ *http.Request) { htmlPage(w, "nothing here") })
	// Echoes any query string: no name is special.
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) { htmlPage(w, "you asked %s", r.URL.RawQuery) })
	mux.HandleFunc("/moving", func(w http.ResponseWriter, _ *http.Request) {
		htmlPage(w, "%s", strings.Repeat("word\n", int(n.Add(1))))
	})
	mux.HandleFunc("/busy", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for path, want := range map[string]string{"/plain": stateNotFound, "/echo": stateNotFound,
		"/moving": stateUntested, "/busy": stateUntested} {
		r := readDoc(t, runParams(context.Background(), checkArgs(srv.URL+path, nil), "")).Results[0]
		if r.State != want || len(r.Params) != 0 {
			t.Errorf("%s: %s %v (%s), want %s", path, r.State, r.Params, r.Reason, want)
		}
	}
	// Half a list tried is not "not found".
	r := readDoc(t, runParams(context.Background(), checkArgs(srv.URL+"/plain", map[string]any{"max_requests": 5.0}), "")).Results[0]
	if r.State != stateUntested || !strings.Contains(r.Reason, "limit") {
		t.Errorf("a spent budget: %s (%s)", r.State, r.Reason)
	}
}

// ------------------------------------------------------ the shared client

func TestCheckClientStaysOnItsHost(t *testing.T) {
	quick(t)
	var other atomic.Int64
	off := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other.Add(1) }))
	defer off.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer t" || r.UserAgent() != "acme-test" {
			t.Errorf("headers: %v", r.Header)
		}
		http.Redirect(w, r, off.URL, http.StatusFound)
	}))
	defer srv.Close()
	args := checkArgs(srv.URL, map[string]any{"user_agent": "acme-test", "headers": []any{"Authorization: Bearer t"}})
	readDoc(t, runParams(context.Background(), args, ""))
	readDoc(t, runGraphQL(context.Background(), args, ""))
	if other.Load() != 0 {
		t.Errorf("%d requests reached another host", other.Load())
	}
	u, _ := checkURL(srv.URL)
	left, sent := 5, 0
	p := newProber(checkClient(), args, u, newPacer(args), &left, &sent)
	if _, err := p.get(context.Background(), off.URL); err == nil || sent != 0 {
		t.Errorf("another host was allowed: %v, %d sent", err, sent)
	}
}

func TestCheckPaceCancelAndIPv6(t *testing.T) {
	if g := newPacer(map[string]any{"rps": 0.5}).gap; g != 2*time.Second {
		t.Errorf("0.5 per second waits %s", g)
	}
	if g := newPacer(map[string]any{"rps": 500.0}).gap; g != 100*time.Millisecond {
		t.Errorf("the ceiling is not applied: %s", g)
	}
	if g := newPacer(map[string]any{}).gap; g != 500*time.Millisecond {
		t.Errorf("default gap %s", g)
	}
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback here")
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { htmlPage(w, "x") }))
	srv.Listener = l
	srv.Start()
	defer srv.Close()
	quick(t)
	d := readDoc(t, runGraphQL(context.Background(), checkArgs(srv.URL+"/graphql", nil), ""))
	if d.Results[0].State != stateNotFound || d.Results[0].Host != "::1" {
		t.Errorf("IPv6: %+v", d.Results[0])
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	r := readDoc(t, runParams(ctx, checkArgs(srv.URL, nil), "")).Results[0]
	if r.State != stateUntested || time.Since(start) > 2*time.Second {
		t.Errorf("cancelled task: %s after %s", r.State, time.Since(start))
	}
}

// ---------------------------------------------------------------- jwt

func makeJWT(header, claims, sig string) string {
	e := base64.RawURLEncoding.EncodeToString
	return e([]byte(header)) + "." + e([]byte(claims)) + "." + sig
}

func TestAssessJWT(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ids := func(r checkResult) string {
		var out []string
		for _, f := range r.Findings {
			out = append(out, f.ID)
		}
		return strings.Join(out, ",")
	}
	for name, c := range map[string]struct{ tok, state, ids string }{
		"sound":       {makeJWT(`{"alg":"HS256"}`, `{"exp":1800000600,"iat":1800000000,"iss":"a","aud":"b"}`, "c2ln"), stateNotFound, ""},
		"no expiry":   {makeJWT(`{"alg":"HS256"}`, `{"sub":"1"}`, "c2ln"), stateFound, "jwt-no-expiry"},
		"long":        {makeJWT(`{"alg":"HS256"}`, `{"exp":1900000000,"iat":1800000000}`, "c2ln"), stateFound, "jwt-long-lived"},
		"unsigned":    {makeJWT(`{"alg":"none"}`, `{"exp":1800000600}`, ""), stateFound, "jwt-unsigned"},
		"odd expiry":  {makeJWT(`{"alg":"HS256"}`, `{"exp":"soon"}`, "c2ln"), stateNotFound, ""},
		"not a token": {"a.b.c", stateUntested, ""},
	} {
		r := assessJWT(c.tok, now)
		if r.State != c.state || ids(r) != c.ids {
			t.Errorf("%s: %s %q, want %s %q", name, r.State, ids(r), c.state, c.ids)
		}
	}
}

func TestJWTNeverReportsTheToken(t *testing.T) {
	tok := makeJWT(`{"alg":"RS256","jku":"https://x.acme.example"}`, `{"sub":"private-subject","password":"private-value"}`, "c2lnbmF0dXJl")
	r := runJWT(context.Background(), map[string]any{"targets": []any{"https://app.acme.example/?t=" + tok}, "token": tok}, "")
	for _, secret := range append(strings.Split(tok, "."), "private-subject", "private-value") {
		if strings.Contains(r.Output+r.Summary, secret) {
			t.Errorf("the report holds %q", secret)
		}
	}
	if !strings.Contains(r.Output, "password") || !strings.Contains(r.Output, "jku") {
		t.Errorf("the claim's name and the header should be there: %s", r.Output)
	}
	if runJWT(context.Background(), map[string]any{"targets": []any{"https://app.acme.example/"}}, "").Status != "failed" {
		t.Error("no token should fail the task")
	}
}

func TestJWTActive(t *testing.T) {
	quick(t)
	tok := makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"1"}`, "Z29vZC1zaWduYXR1cmU")
	head := func(s string) string {
		b, _ := base64.RawURLEncoding.DecodeString(strings.SplitN(s, ".", 2)[0])
		return string(b)
	}
	bearer := func(r *http.Request) string { return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") }
	cookie := func(r *http.Request) string {
		if c, err := r.Cookie("sess"); err == nil {
			return c.Value
		}
		return ""
	}
	hdr := map[string]any{"token_in": "header", "token_name": "Authorization", "token_prefix": "Bearer "}
	for name, c := range map[string]struct {
		read      func(*http.Request) string
		accept    func(string) bool
		args      map[string]any
		state, id string
	}{
		"checks it": {bearer, func(s string) bool { return s == tok }, hdr, stateNotFound, ""},
		"alg none": {bearer, func(s string) bool {
			return s == tok || (strings.Contains(head(s), `"none"`) && strings.HasSuffix(s, "."))
		}, hdr, stateFound, "jwt-alg-none"},
		"stripped": {bearer, func(s string) bool { return s == tok || s == tok[:strings.LastIndex(tok, ".")+1] }, hdr, stateFound, "jwt-signature-stripped"},
		"ignored, in a cookie": {cookie, func(s string) bool { return strings.HasPrefix(s, tok[:20]) },
			map[string]any{"token_in": "cookie", "token_name": "sess"}, stateFound, "jwt-signature-not-checked"},
		"expired":     {bearer, func(string) bool { return false }, hdr, stateUntested, ""},
		"public page": {bearer, func(string) bool { return true }, hdr, stateUntested, ""},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Errorf("%s: sent %s", name, r.Method)
			}
			if !c.accept(c.read(r)) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, "welcome back, here is your account page")
		}))
		c.args["token"] = tok
		out := runJWTActive(context.Background(), checkArgs(srv.URL+"/me", c.args), "")
		srv.Close()
		r := readDoc(t, out).Results[0]
		id := ""
		if len(r.Findings) > 0 {
			id = r.Findings[0].ID
		}
		if r.State != c.state || id != c.id {
			t.Errorf("%s: %s %q (%s), want %s %q", name, r.State, id, r.Reason, c.state, c.id)
		}
		if strings.Contains(out.Output, tok) {
			t.Errorf("%s: the report holds the token", name)
		}
	}
}

// ------------------------------------------------------------ graphql

func gqlServer(t *testing.T, introspection bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/graphql" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		s := string(body)
		if strings.Contains(s, "mutation ") || strings.Contains(s, "subscription") {
			t.Errorf("sent %s", s)
		}
		w.Header().Set("Content-Type", "application/json")
		one := `{"data":{"__typename":"Query"}}`
		switch {
		case strings.HasPrefix(s, "["):
			_, _ = io.WriteString(w, "["+strings.TrimSuffix(strings.Repeat(one+",", strings.Count(s, "__typename")), ",")+"]")
		case strings.Contains(s, "__schema") && introspection:
			_, _ = io.WriteString(w, `{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"M"},"types":[{"name":"User"},{"name":"__Type"}]}}}`)
		case strings.Contains(s, "__schema"):
			_, _ = io.WriteString(w, `{"errors":[{"message":"introspection is disabled"}]}`)
		case strings.Contains(s, "usr"):
			_, _ = io.WriteString(w, `{"errors":[{"message":"Cannot query field \"usr\". Did you mean \"user\"?"}]}`)
		case strings.Contains(s, "a0:"):
			m := map[string]string{}
			for i := range strings.Count(s, "__typename") {
				m[fmt.Sprintf("a%d", i)] = "Query"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": m})
		case strings.Contains(s, "__type("):
			_, _ = io.WriteString(w, `{"data":{"__type":null}}`)
		default:
			_, _ = io.WriteString(w, one)
		}
	}))
}

func TestGraphQL(t *testing.T) {
	quick(t)
	for open, want := range map[bool]string{
		true: "graphql-introspection,graphql-batching", false: "graphql-suggestions,graphql-batching"} {
		srv := gqlServer(t, open)
		d := readDoc(t, runGraphQL(context.Background(), checkArgs(srv.URL, nil), ""))
		srv.Close()
		r := d.Results[0]
		var ids []string
		for _, f := range r.Findings {
			ids = append(ids, f.ID)
		}
		if strings.Join(ids, ",") != want || !strings.HasSuffix(r.URL, "/api/graphql") {
			t.Errorf("introspection %v: %v at %s, want %s", open, ids, r.URL, want)
		}
		if r.Info["aliases"] != "no limit seen up to 20" {
			t.Errorf("aliases: %v", r.Info["aliases"])
		}
		if d.Requests > graphqlBudget {
			t.Errorf("%d requests", d.Requests)
		}
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	if r := readDoc(t, runGraphQL(context.Background(), checkArgs(srv.URL, nil), "")).Results[0]; r.State != stateNotFound {
		t.Errorf("no endpoint: %+v", r)
	}
	srv.Close()
	if r := readDoc(t, runGraphQL(context.Background(), checkArgs(srv.URL, nil), "")).Results[0]; r.State != stateUntested {
		t.Errorf("a dead host: %+v", r)
	}
}

// ---------------------------------------------------------------- xss

// needBrowser skips where there is none, except in the image, where CI sets
// ODDJOB_NEED_BROWSER: there a missing browser is the bug.
func needBrowser(t *testing.T) {
	t.Helper()
	if exe, _ := browserPath(nil); exe == "" {
		if os.Getenv("ODDJOB_NEED_BROWSER") != "" {
			t.Fatal("no browser in the image")
		}
		t.Skip("no browser on this host")
	}
}

func TestXSSBrowser(t *testing.T) {
	needBrowser(t)
	quick(t)
	var off atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { off.Add(1) }))
	defer other.Close()
	var posts atomic.Int64
	esc := strings.NewReplacer("<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace
	mux := http.NewServeMux()
	page := func(path, format string, f func(string) string) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				posts.Add(1)
			}
			htmlPage(w, format, f(r.URL.Query().Get("q")))
		})
	}
	raw := func(s string) string { return s }
	leave := `<script src="` + other.URL + `/x.js"></script><script>fetch('/post',{method:'POST'});new Image().src='` + other.URL + `';` +
		`window.open('` + other.URL + `/popup');window.open('/post')</script>` +
		`<form id=f method=post action=/post target=_blank></form><script>f.submit()</script>` +
		`<iframe src="` + other.URL + `/frame"></iframe>`
	page("/html", leave+"<p>%s</p>", raw)
	page("/attr", `<input value="%s">`, func(s string) string { return strings.NewReplacer("<", "", ">", "").Replace(s) })
	page("/script", `<script>var q = '%s';</script>`, func(s string) string { return strings.ReplaceAll(s, "<", "") })
	page("/escaped", "<p>%s</p>", esc)
	page("/dom", `<div id=o></div><script>o.innerHTML = new URLSearchParams(location.search).get('q')</script>%.0s`, raw)
	page("/hash", `<div id=o></div><script>o.innerHTML = decodeURIComponent(location.hash.slice(1))</script>%.0s`, raw)
	mux.HandleFunc("/csp", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		htmlPage(w, "<p>%s</p>", r.URL.Query().Get("q"))
	})
	mux.HandleFunc("/json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"q":"`+r.URL.Query().Get("q")+`"}`) // #nosec G705 -- on purpose, as above
	})
	mux.HandleFunc("/post", func(_ http.ResponseWriter, r *http.Request) { posts.Add(1) })
	srv := httptest.NewServer(mux)
	defer srv.Close()

	paths := map[string]string{"/html": "q", "/attr": "q", "/script": "q", "/dom": "q", "/hash": xssFragment,
		"/escaped": "", "/csp": "", "/json": ""}
	var tg []any
	for p := range paths {
		tg = append(tg, srv.URL+p+"?q=1")
	}
	d := readDoc(t, runXSS(context.Background(), map[string]any{"targets": tg, "rps": 10.0}, ""))
	for _, r := range d.Results {
		path := strings.TrimSuffix(strings.TrimPrefix(r.Target, srv.URL), "?q=1")
		got := ""
		for _, f := range r.Findings {
			got += f.Param
		}
		if got != paths[path] {
			t.Errorf("%s: finding on %q, want %q (%s %s %v)", path, got, paths[path], r.State, r.Reason, r.Info)
		}
		if path == "/csp" && r.Info["reflected_not_run"] == nil {
			t.Errorf("/csp: a value that came back but did not run should be said: %+v", r)
		}
		if paths[path] == "" && r.State != stateNotFound {
			t.Errorf("%s: %s (%s)", path, r.State, r.Reason)
		}
	}
	if off.Load() != 0 || posts.Load() != 0 {
		t.Errorf("the browser sent %d requests to another host and %d that were not reads", off.Load(), posts.Load())
	}
}

func TestXSSPlaces(t *testing.T) {
	for before, want := range map[string]int{
		"<p>": inHTML, `<a href="/x?q=`: inDoubleQuotes, `<a title='`: inSingleQuotes, "<input value=": inUnquoted,
		"<!-- ": inComment, `<script>var a="`: inScript, `<script src="`: inDoubleQuotes,
		"<script>a</script><b>": inHTML, `<a title="a > b" class="`: inDoubleQuotes, "": inHTML,
	} {
		if got := placeAt(before); got != want {
			t.Errorf("%q: place %d, want %d", before, got, want)
		}
	}
	if n := len(payloadsFor("<p>MARK</p>", "MARK", "")); n != 0 {
		t.Errorf("escaped text still gave %d payloads", n)
	}
}

// ---------------------------------------------------------------- shares

func TestSharesUntestedWhenNothingAnswers(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-not-smb\r\n"))
			_ = c.Close()
		}
	}()
	r := readDoc(t, runSMBShares(context.Background(), map[string]any{"targets": []any{addr}}, "")).Results[0]
	if r.State != stateUntested {
		t.Errorf("not SMB: %+v", r)
	}
	_ = l.Close()
	r = readDoc(t, runSMBShares(context.Background(), map[string]any{"targets": []any{addr}}, "")).Results[0]
	if r.State != stateUntested || len(r.Findings) != 0 {
		t.Errorf("closed port: %+v", r)
	}
}

// Every length in a share list is the server's word. None may read past it.
func FuzzParseShareEnum(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = parseShareEnum(b) })
}

// ------------------------------------------------------- certificates

// A host with a certificate nobody can check is still tested, but gets
// neither a captured token nor the project's own sign-in.
func TestCheckBadCertificate(t *testing.T) {
	quick(t)
	var hits, signedIn atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			signedIn.Add(1)
		}
		htmlPage(w, "<p>%s</p>", "hello")
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	defer srv.Close()

	r := readDoc(t, runParams(context.Background(), map[string]any{"targets": []any{srv.URL + "/a"},
		"headers": []any{"Authorization: Bearer stored"}, "cookies": "s=1"}, "")).Results[0]
	if r.State != stateNotFound || hits.Load() == 0 {
		t.Errorf("params: %s (%s), %d requests", r.State, r.Reason, hits.Load())
	}
	if c, _ := r.Info["certificate"].(string); !strings.HasPrefix(c, "not valid: ") || r.Info["not_sent"] == nil {
		t.Errorf("the result does not say so: %v", r.Info)
	}

	hits.Store(0)
	r = readDoc(t, runJWTActive(context.Background(), map[string]any{"targets": []any{srv.URL + "/a"},
		"token": makeJWT(`{"alg":"HS256"}`, `{"sub":"1"}`, "c2ln")}, "")).Results[0]
	if r.State != stateUntested || !strings.Contains(r.Reason, "certificate is not valid") {
		t.Errorf("jwt_active: %s (%s)", r.State, r.Reason)
	}
	if hits.Load() != 0 || signedIn.Load() != 0 {
		t.Errorf("%d requests from jwt_active and %d with a sign-in reached a host with no valid certificate",
			hits.Load(), signedIn.Load())
	}
}

// With a certificate that checks out, the token and the sign-in are sent.
func TestCheckGoodCertificate(t *testing.T) {
	quick(t)
	var got string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Key")
		htmlPage(w, "%s", "ok")
	}))
	defer srv.Close()
	u, _ := neturl.Parse(srv.URL)
	rt := newVerifyFirst()
	rt.checked.TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	rt.checked.TLSClientConfig.RootCAs.AddCert(srv.Certificate())
	cl := &http.Client{Transport: rt}
	left, sent := 5, 0
	p := newProber(cl, map[string]any{"headers": []any{"X-Key: k"}}, u, newPacer(nil), &left, &sent)
	if _, err := p.get(context.Background(), srv.URL); err != nil || got != "k" || p.badCert != "" {
		t.Errorf("err %v, header %q, badCert %q", err, got, p.badCert)
	}
}

func TestXSSBrowserBadCertificate(t *testing.T) {
	needBrowser(t)
	quick(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			t.Error("the stored sign-in was sent")
		}
		htmlPage(w, "<p>%s</p><script>document.write(decodeURIComponent(location.hash.slice(1)))</script>", r.URL.Query().Get("q"))
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	defer srv.Close()
	d := readDoc(t, runXSS(context.Background(), map[string]any{
		"targets": []any{srv.URL + "/a?q=1", srv.URL + "/b"}, "cookies": "s=1"}, ""))
	for i, want := range []int{2, 1} {
		if r := d.Results[i]; len(r.Findings) != want || r.Info["certificate"] == nil {
			t.Errorf("%s: %d findings, want %d: %s (%s) %v", r.Target, len(r.Findings), want, r.State, r.Reason, r.Info)
		}
	}
}

// The browser cannot use the Ghost's proxy, so nothing may go out past it.
func TestXSSRefusesBehindProxy(t *testing.T) {
	needBrowser(t)
	quick(t)
	via, _ := neturl.Parse("http://proxy.acme.example:3128")
	was := egressProxy
	egressProxy = func(*http.Request) (*neturl.URL, error) { return via, nil }
	defer func() { egressProxy = was }()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	r := readDoc(t, runXSS(context.Background(), map[string]any{"targets": []any{srv.URL + "/?q=1"}}, "")).Results[0]
	if r.State != stateUntested || !strings.Contains(r.Reason, "HTTPS_PROXY") || hits.Load() != 0 {
		t.Errorf("%s (%s), %d requests", r.State, r.Reason, hits.Load())
	}
	if got := Unsupported(); !slices.Contains(got, "xss") || slices.Contains(got, "screenshot") {
		t.Errorf("Unsupported() = %v", got)
	}
}
