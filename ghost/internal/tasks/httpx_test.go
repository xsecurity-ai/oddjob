package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	httpxcommon "github.com/projectdiscovery/httpx/common/httpx"
	"github.com/projectdiscovery/httpx/runner"
)

// The probes are the behaviour. Asserted on the options rather than
// through a scan, because a scan can only show what one response
// happened to contain -- the binary run returned a title for years
// while never once asking for the certificate.
func TestHTTPXOptionsAskForEveryCheapProbe(t *testing.T) {
	o, set, err := httpxOptions(map[string]any{}, []string{"https://a.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	on := map[string]bool{
		"status": o.StatusCode, "length": o.ContentLength, "type": o.OutputContentType,
		"title": o.ExtractTitle, "server": o.OutputServerHeader, "tech": o.TechDetect,
		"method": o.OutputMethod, "ip": o.OutputIP, "cname": o.OutputCName,
		"time": o.OutputResponseTime, "lines": o.OutputLinesCount,
		"words": o.OutputWordsCount, "websocket": o.OutputWebSocket,
		"cpe": o.CPEDetect, "wordpress": o.WordPress, "fqdn": o.ExtractFqdn,
		"tls": o.TLSGrab, "exchange": o.ResponseInStdout, "chain": o.ChainInStdout,
		"same-host redirects": o.FollowHostRedirects, "favicon": o.Favicon,
		"jarm": o.Jarm, "http2": o.HTTP2Probe, "no stdin": o.DisableStdin,
		"no update check": o.DisableUpdateCheck,
	}
	for k, v := range on {
		if !v {
			t.Errorf("%s is off", k)
		}
	}
	if o.OutputCDN != "true" {
		t.Errorf("cdn = %q", o.OutputCDN)
	}
	if o.Hashes == "" {
		t.Error("no body/header hashes asked for")
	}
	// Off unless asked: each reaches beyond the host or adds traffic of
	// a kind a client would notice.
	off := map[string]bool{
		"asn (third-party lookup)": o.Asn, "tls-probe": o.TLSProbe,
		"csp-probe": o.CSPProbe, "follow off-host": o.FollowRedirects,
		"pipeline": o.Pipeline, "vhost": o.VHost, "screenshot": o.Screenshot,
		"random agent": o.RandomAgent, "store response": o.StoreResponse,
	}
	for k, v := range off {
		if v {
			t.Errorf("%s is on by default", k)
		}
	}
	if o.Methods != "" || o.RequestURIs != "" || len(set.ports) != 0 {
		t.Errorf("methods/paths/ports set by default: %q %q %v", o.Methods, o.RequestURIs, set.ports)
	}
	// The zero-value traps: a library caller gets none of the CLI's
	// defaults, and both of these fail silently.
	if o.MaxResponseBodySizeToRead <= 0 {
		t.Error("body read size is zero: httpx would read no body at all")
	}
	if o.HostMaxErrors <= 0 {
		t.Error("HostMaxErrors is zero: one error would skip the host")
	}
	if o.Threads <= 0 || o.Timeout <= 0 || o.RateLimit <= 0 {
		t.Errorf("threads/timeout/rate unset: %d %d %d", o.Threads, o.Timeout, o.RateLimit)
	}
	if err := o.ValidateOptions(); err != nil {
		t.Errorf("our own options do not validate: %v", err)
	}
}

func TestHTTPXOptionsSwitches(t *testing.T) {
	o, _, err := httpxOptions(map[string]any{
		"fingerprint": false, "http2": false, "pipeline": true, "vhost": true,
		"follow_redirects": "none",
	}, []string{"a.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	if o.Favicon || o.Jarm || o.HTTP2Probe {
		t.Error("fingerprint/http2 switches ignored")
	}
	if !o.Pipeline || !o.VHost {
		t.Error("pipeline/vhost opt-in ignored")
	}
	if o.FollowHostRedirects || o.FollowRedirects {
		t.Error("follow_redirects=none still follows")
	}
	o, _, _ = httpxOptions(map[string]any{"follow_redirects": "all"}, []string{"a.acme.example"})
	if !o.FollowRedirects || o.FollowHostRedirects {
		t.Error("follow_redirects=all did not switch to following everything")
	}
	if _, _, err := httpxOptions(map[string]any{"follow_redirects": "sometimes"},
		[]string{"a.acme.example"}); err == nil {
		t.Error("a misspelt follow_redirects was accepted")
	}
}

// The user agent, the task's headers and the cookie all reach the
// library, as they reached the binary through -H.
func TestHTTPXOptionsCarryHeaders(t *testing.T) {
	o, _, err := httpxOptions(map[string]any{
		"user_agent": "Acme authorised test",
		"headers":    []any{"Authorization: Bearer abc", "junk-without-colon"},
		"cookies":    "sid=1",
	}, []string{"a.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(o.CustomHeaders, "\n")
	for _, want := range []string{"User-Agent: ", "Authorization: Bearer abc", "Cookie: sid=1"} {
		if !strings.Contains(got, want) {
			t.Errorf("headers %q lack %q", got, want)
		}
	}
	if strings.Contains(got, "junk") {
		t.Errorf("a header with no colon was passed: %q", got)
	}
	if !strings.HasPrefix(o.CustomHeaders[0], "User-Agent: ") {
		t.Errorf("first header is not the UA: %q", o.CustomHeaders[0])
	}
}

func TestHTTPXExtraFlags(t *testing.T) {
	o, set, err := httpxOptions(map[string]any{
		"extra": "-json -irr -duc -silent -ports http:8080,8443 -path /admin -path=/login " +
			"-mc 200,302 -t 10 -rl 5 -timeout 7 -fr -er token=[a-z]+ -x GET,HEAD",
	}, []string{"a.acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	if len(set.ports) != 1 || set.ports[0] != "http:8080,8443" {
		t.Errorf("ports = %v", set.ports)
	}
	if o.RequestURIs != "/admin,/login" {
		t.Errorf("paths = %q", o.RequestURIs)
	}
	// Not left to httpx, which drops what they remove without a word.
	if o.OutputMatchStatusCode != "" || len(set.filter.matchCode) != 2 || o.Threads != 10 || o.RateLimit != 5 ||
		o.Timeout != 7 || !o.FollowRedirects || o.FollowHostRedirects ||
		o.Methods != "GET,HEAD" || len(o.OutputExtractRegexs) != 1 {
		t.Errorf("extra flags not applied: %+v", o)
	}
	// An unknown flag fails the task by name. Ignoring it would run a
	// different scan from the one asked for and report it as that one.
	for _, bad := range []string{"-screenshot", "-o /tmp/x", "-t", "-t many"} {
		if _, _, err := httpxOptions(map[string]any{"extra": bad},
			[]string{"a.acme.example"}); err == nil {
			t.Errorf("extra %q was accepted", bad)
		}
	}
}

func TestHTTPXLineCarriesTheExchange(t *testing.T) {
	r := runner.Result{
		URL: "https://a.acme.example", Input: "a.acme.example", Host: "a.acme.example",
		HostIP: "198.51.100.7", Port: "443", Scheme: "https", Method: "GET",
		StatusCode: 200, Title: "Welcome", WebServer: "nginx", ContentType: "text/html",
		// httpx's top-level request after a redirect is the FIRST one.
		Request:      "GET / HTTP/1.1\r\nHost: first-hop.acme.example\r\n\r\n",
		RawHeaders:   "HTTP/1.1 200 OK\r\nSet-Cookie: s=1; HttpOnly\r\n\r\n",
		ResponseBody: "<title>Welcome</title>",
		Hashes:       map[string]any{"body_sha256": "ab"},
		Lines:        1, Words: 1, ResponseTime: "12ms", HTTP2: true,
		Technologies: []string{"Nginx"},
		Chain: []httpxcommon.ChainItem{
			{RequestURL: "http://a.acme.example", StatusCode: 301,
				Location: "https://a.acme.example/", Request: "GET / HTTP/1.1\r\nAuthorization: Bearer t\r\n\r\n",
				Response: "HTTP/1.1 301 Moved\r\nLocation: https://a.acme.example/\r\n\r\n"},
			{RequestURL: "https://a.acme.example/", StatusCode: 200,
				Request:  "GET / HTTP/1.1\r\nHost: a.acme.example\r\nCookie: sid=secret\r\n\r\n",
				Response: "HTTP/1.1 200 OK\r\n\r\n"},
		},
	}
	b := &httpxBudget{maxBody: 1 << 20, left: 1 << 20}
	js, err := json.Marshal(toHTTPXLine(r, b))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(js, &got); err != nil {
		t.Fatal(err)
	}
	resp := sv(got, "response")
	if !strings.HasPrefix(resp, "HTTP/1.1 200 OK") || !strings.HasSuffix(resp, "<title>Welcome</title>") {
		t.Errorf("response = %q", resp)
	}
	// A Set-Cookie is the server's, and evidence: kept.
	if !strings.Contains(resp, "Set-Cookie: s=1; HttpOnly") {
		t.Error("the server's Set-Cookie was redacted")
	}
	// The Cookie is ours: redacted, but the line stays.
	req := sv(got, "request")
	if strings.Contains(req, "secret") || !strings.Contains(req, "Cookie: [redacted]") {
		t.Errorf("request cookie not redacted: %q", req)
	}
	// The stored pair is the one that happened: the response at the
	// end of the chain with the request that asked for it.
	if strings.Contains(req, "first-hop") {
		t.Errorf("the first hop's request was paired with the last hop's response: %q", req)
	}
	// httpx's own copies are not carried alongside.
	for _, k := range []string{"body", "raw_header", "header"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s carried twice", k)
		}
	}
	for _, k := range []string{"title", "webserver", "tech", "hash", "lines", "words",
		"time", "http2", "host_ip", "method", "status_code"} {
		if _, ok := got[k]; !ok {
			t.Errorf("%s missing from the line", k)
		}
	}
	chain, _ := got["chain"].([]any)
	if len(chain) != 2 {
		t.Fatalf("chain = %v", got["chain"])
	}
	hop, _ := chain[0].(map[string]any)
	if hop["request-url"] != "http://a.acme.example" || hop["status_code"] != float64(301) {
		t.Errorf("hop = %v", hop)
	}
	if r := sv(hop, "request"); r == "" || strings.Contains(r, "Bearer t") {
		t.Errorf("hop request missing or not redacted: %q", r)
	}
	// The last hop is the top-level exchange; not carried twice.
	last, _ := chain[1].(map[string]any)
	if _, ok := last["response"]; ok {
		t.Errorf("last hop carried its exchange a second time: %v", last)
	}
}

func TestHTTPXBudget(t *testing.T) {
	b := &httpxBudget{maxBody: 4, left: 6}
	s, cut, skip := b.take("abcdefgh")
	if s != "abcd" || !cut || skip {
		t.Errorf("cap: %q %v %v", s, cut, skip)
	}
	s, cut, skip = b.take("xyz")
	if s != "xyz" || cut || skip {
		t.Errorf("within budget: %q %v %v", s, cut, skip)
	}
	s, _, skip = b.take("more")
	if s != "" || !skip {
		t.Errorf("past the budget: %q %v", s, skip)
	}
	if b.captured != 2 || b.trunc != 1 || b.skipped != 1 {
		t.Errorf("counts: %+v", b)
	}
}

func TestJoinResponse(t *testing.T) {
	if got := joinResponse("HTTP/1.1 200 OK\r\nA: b\r\n", "x"); got != "HTTP/1.1 200 OK\r\nA: b\r\n\r\nx" {
		t.Errorf("%q", got)
	}
	if got := joinResponse("HTTP/1.1 204 No Content\r\n\r\n", ""); got != "HTTP/1.1 204 No Content\r\n\r\n" {
		t.Errorf("%q", got)
	}
}

// End to end against a local server, through the real library: the
// thing a stubbed test cannot show is that httpx, built from Options
// rather than flags, actually reads a body, follows a same-host
// redirect and hands back both exchanges.
func TestRunHTTPXAgainstALocalServer(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/home", http.StatusFound)
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "acme-test")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><head><title>Acme Home</title></head><body>hi</body></html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := runHTTPX(t.Context(), map[string]any{
		"targets": []any{srv.URL}, "fingerprint": false, "http2": false,
		"cookies": "sid=secret",
	}, t.TempDir())
	if res.Status != "done" {
		t.Fatalf("status %s: %s", res.Status, res.Error)
	}
	if strings.Count(strings.TrimSpace(res.Output), "\n") != 0 || res.Output == "" {
		t.Fatalf("want one line, got %q (%s)", res.Output, res.Summary)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(res.Output), &got); err != nil {
		t.Fatal(err)
	}
	if got["title"] != "Acme Home" || got["webserver"] != "acme-test" ||
		got["status_code"] != float64(200) {
		t.Errorf("title/server/status = %v %v %v", got["title"], got["webserver"], got["status_code"])
	}
	if !strings.Contains(sv(got, "response"), "<title>Acme Home</title>") {
		t.Errorf("response body not carried: %q", got["response"])
	}
	if strings.Contains(sv(got, "request"), "secret") {
		t.Error("the task's cookie reached the stored request")
	}
	if !strings.HasPrefix(sv(got, "request"), "GET /home ") {
		t.Errorf("the 200 is not paired with the request for it: %q", got["request"])
	}
	chain, _ := got["chain"].([]any)
	if len(chain) != 2 {
		t.Fatalf("want a two-hop chain, got %v", got["chain"])
	}
	first, _ := chain[0].(map[string]any)
	if first["status_code"] != float64(302) {
		t.Errorf("first hop = %v", first)
	}
	for _, k := range []string{"hash", "lines", "words", "time", "final_url", "method"} {
		if _, ok := got[k]; !ok {
			t.Errorf("%s missing", k)
		}
	}
}

// sv reads a string out of a decoded JSON object, "" when absent.
func sv(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// A target that does not answer is named with a reason, not lost (#44).
func TestHTTPXSaysWhyATargetGaveNothing(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	gone := srv.URL
	srv.Close()
	res := runHTTPX(context.Background(), map[string]any{
		"targets": []any{gone}, "fingerprint": false, "timeout_s": 3,
	}, t.TempDir())
	if res.Status != "done" || res.Output != "" ||
		!strings.Contains(res.Summary, "1 gave no answer: ") {
		t.Fatalf("status %q, output %q, summary %q", res.Status, res.Output, res.Summary)
	}
	if strings.Contains(res.Summary, "://") {
		t.Errorf("summary repeats the URL: %q", res.Summary)
	}
}

func TestHTTPXReasonDropsTheWholeURL(t *testing.T) {
	for _, u := range []string{
		`http://app.acme.example/?q="value"&token=s3cret`,
		`http://app.acme.example/a b?token=s3cret`,
	} {
		got := httpxReason(&url.Error{Op: "Get", URL: u, Err: errors.New("refused")})
		if got != "Get <url>: refused" {
			t.Errorf("reason = %q", got)
		}
	}
	for _, msg := range []string{
		`failed to parse Location header "/callback/%zz?token=s3cret": parse "/callback/%zz?token=s3cret": invalid URL escape "%zz"`,
		`bad redirect to /callback/s3cret`,
		`bad redirect to callback?token=s3cret`,
	} {
		if got := httpxReason(errors.New(msg)); strings.Contains(got, "s3cret") {
			t.Errorf("reason = %q", got)
		}
	}
	if got := httpxReason(errors.New("read tcp: i/o timeout")); got != "read tcp: i/o timeout" {
		t.Errorf("reason = %q", got)
	}
	got := httpxReason(errors.New("GET http://app.acme.example/?token=s3cret giving up"))
	if got != "GET <url> giving up" {
		t.Errorf("reason = %q", got)
	}
}
