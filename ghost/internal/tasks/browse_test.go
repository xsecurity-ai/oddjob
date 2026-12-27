package tasks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
)

func TestBrowseScript(t *testing.T) {
	const at = "https://app.acme.example/a"
	many := make([]any, browseMaxSteps+1)
	for i := range many {
		many[i] = map[string]any{"action": "read"}
	}
	shot := map[string]any{"action": "screenshot"}
	for name, c := range map[string]struct {
		url   string
		steps any
		want  string
	}{
		"nothing but the page":   {at, nil, ""},
		"another page":           {at, []any{map[string]any{"action": "goto", "url": "https://app.acme.example:443/b"}}, ""},
		"a file":                 {"file:///etc/passwd", nil, "http or https"},
		"a login in the URL":     {"https://a:b@app.acme.example/", nil, "login"},
		"another host":           {at, []any{map[string]any{"action": "goto", "url": "https://www.acme.example/"}}, "leaves"},
		"another port":           {at, []any{map[string]any{"action": "goto", "url": "https://app.acme.example:8443/"}}, "leaves"},
		"another scheme":         {at, []any{map[string]any{"action": "goto", "url": "http://app.acme.example/"}}, "leaves"},
		"a script address":       {at, []any{map[string]any{"action": "goto", "url": "javascript:alert(1)"}}, "http or https"},
		"code":                   {at, []any{map[string]any{"action": "evaluate", "value": "1"}}, "not a step"},
		"a key by its character": {at, []any{map[string]any{"action": "press", "key": "a"}}, "named keys"},
		"no selector":            {at, []any{map[string]any{"action": "click"}}, "selector"},
		"too many steps":         {at, many, "at most 25"},
		"too many pictures":      {at, []any{shot, shot, shot, shot}, "at most 3"},
		"not a list":             {at, "click", "not a list"},
	} {
		_, _, err := browseScript(map[string]any{"dest_url": c.url, "steps": c.steps})
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestBrowseDialCheck(t *testing.T) {
	for addr, ok := range map[string]bool{
		"198.51.100.7:443": true, "10.0.0.5:80": true, "[2001:db8::1]:443": true,
		"169.254.169.254:80": false, "127.0.0.1:80": false, "[::1]:80": false, "0.0.0.0:80": false,
		"[fe80::1%eth0]:80": false, "[fd00:ec2::254]:80": false, "[::ffff:169.254.169.254]:80": false, "224.0.0.1:80": false,
	} {
		if err := browseDialCheck("tcp", addr, nil); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

func TestBrowseSignIn(t *testing.T) {
	req := func(url, body string, h network.Headers) *network.Request {
		q := &network.Request{URL: url, Method: "POST", Headers: h, HasPostData: body != ""}
		if body != "" {
			q.PostDataEntries = []*network.PostDataEntry{{Bytes: b64(body)}}
		}
		return q
	}
	const at = "https://app.acme.example/x"
	for name, q := range map[string]*network.Request{
		"a form":         req(at, "user=a&password=b", nil),
		"an empty one":   req(at, "user=a&password=", nil),
		"JSON":           req(at, `{"user":{"passwd":"b"}}`, nil),
		"JSON in JSON":   req(at, `{"q":"{\"password\":\"b\"}"}`, nil),
		"GraphQL":        req(at, `{"query":"mutation { login(user:\"a\", password: \"b\") { id } }"}`, nil),
		"multipart":      req(at, "--x\r\nContent-Disposition: form-data; name=\"user[password]\"\r\n\r\nb\r\n--x--", nil),
		"XML":            req(at, "<l><Password>b</Password></l>", nil),
		"a code":         req(at, "otp=123456", nil),
		"a query":        req(at+"?login_pwd=b", "", nil),
		"a header":       req(at, "", network.Headers{"authorization": "Basic YTpi"}),
		"an unread body": {URL: at, Method: "POST", HasPostData: true},
	} {
		if signsIn(q) == "" {
			t.Errorf("%s is sent", name)
		}
	}
	for name, q := range map[string]*network.Request{
		"a search":        req(at+"?q=password", "q=password", nil),
		"a country code":  req(at, "code=US&spin=1", nil),
		"a bearer header": req(at, `{"name":"a"}`, network.Headers{"Authorization": "Bearer x"}),
	} {
		if why := signsIn(q); why != "" {
			t.Errorf("%s is refused: %s", name, why)
		}
	}
}

// --------------------------------------------------- in a browser (CI runs these in the image)

func browse(t *testing.T, args map[string]any) browseDoc {
	t.Helper()
	old := browseLoopback
	browseLoopback = true
	defer func() { browseLoopback = old }()
	r := runBrowse(context.Background(), args, "")
	if r.Status != "done" {
		t.Fatalf("task %s: %s", r.Status, r.Error)
	}
	var d browseDoc
	var flat bytes.Buffer
	if err := errors.Join(json.Compact(&flat, []byte(r.Output)), json.Unmarshal(flat.Bytes(), &d)); err != nil {
		t.Fatal(err)
	}
	return d
}

func steps(s ...map[string]any) []any {
	out := []any{}
	for _, x := range s {
		out = append(out, x)
	}
	return out
}

type hits struct {
	sync.Mutex
	seen []string
}

func (h *hits) add(r *http.Request, body string) {
	h.Lock()
	defer h.Unlock()
	h.seen = append(h.seen, strings.TrimSpace(r.Method+" "+r.URL.RequestURI()+" "+body))
}

func (h *hits) has(prefix string) bool {
	h.Lock()
	defer h.Unlock()
	return slices.ContainsFunc(h.seen, func(s string) bool { return strings.HasPrefix(s, prefix) })
}

func browseSite(t *testing.T, pages map[string]string) (*httptest.Server, *hits) {
	h := &hits{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		h.add(r, r.PostForm.Encode())
		page, ok := pages[r.URL.Path]
		if to, found := strings.CutPrefix(page, "-> "); found {
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc123", HttpOnly: true}) // #nosec G124 -- a test server without TLS
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, page)
	}))
	t.Cleanup(srv.Close)
	return srv, h
}

func TestBrowseBrowserForm(t *testing.T) {
	needBrowser(t)
	quick(t)
	srv, seen := browseSite(t, map[string]string{
		"/": `<title>Orders</title><h1>Find an order</h1><a href="/help">Help</a>
<form method=post action=/find><label for=q>Order</label><input id=q name=order>
<select name=state><option value=open>Open</option><option value=done>Done</option></select>
<button>Search</button></form><button disabled>Off</button>
<script>console.error('broken widget'); alert('hello'); fetch('/api/me')</script>`,
		"/find": `<title>Result</title><p id=r>One order found</p>`,
		"/help": `<title>Help</title>help text`,
	})
	d := browse(t, map[string]any{"dest_url": srv.URL + "/", "steps": steps(
		map[string]any{"action": "forms"}, map[string]any{"action": "links"},
		map[string]any{"action": "type", "selector": "#q", "value": "A-1 'x' evil.example"},
		map[string]any{"action": "select", "selector": "select[name=state]", "value": "Done"},
		map[string]any{"action": "screenshot"},
		map[string]any{"action": "click", "selector": "text=Search"},
		map[string]any{"action": "wait_for", "text": "One order"},
		map[string]any{"action": "read", "selector": "#r"},
	)})
	if d.Stopped != "" || len(d.Steps) != 9 || d.ReadOnly {
		t.Fatalf("stopped: %q, %d steps", d.Stopped, len(d.Steps))
	}
	if !seen.has("POST /find order=A-1+%27x%27+evil.example&state=done") {
		t.Errorf("the form was not sent as filled in: %v", seen.seen)
	}
	if d.Steps[8].Text != "One order found" || d.Title != "Result" || d.FinalURL != srv.URL+"/find" || d.Status != 200 {
		t.Errorf("read %q on %q %s %d", d.Steps[8].Text, d.Title, d.FinalURL, d.Status)
	}
	if !strings.Contains(string(d.Steps[1].Forms), `"selector":"#q"`) || !strings.Contains(string(d.Steps[2].Links), "/help") {
		t.Errorf("forms %s links %s", d.Steps[1].Forms, d.Steps[2].Links)
	}
	if len(d.Shots) != 1 || d.Steps[5].Screenshot != 1 || !strings.HasPrefix(d.Shots[0].PNG, "iVBOR") {
		t.Errorf("%d screenshots", len(d.Shots))
	}
	if !slices.ContainsFunc(d.Console, func(s string) bool { return strings.Contains(s, "broken widget") }) ||
		!slices.Contains(d.Dialogs, "alert: hello") {
		t.Errorf("console %v dialogs %v", d.Console, d.Dialogs)
	}
	post := slices.IndexFunc(d.Exchanges, func(e browseExchange) bool { return e.Method == "POST" })
	if post < 0 || !strings.Contains(d.Exchanges[post].Request, "order=A-1") ||
		!strings.Contains(d.Exchanges[post].Response, "One order found") ||
		!strings.Contains(strings.ToLower(d.Exchanges[post].Response), "set-cookie: sid=abc123") {
		t.Errorf("the exchange was not kept: %+v", d.Exchanges)
	}
	if !slices.ContainsFunc(d.Requests, func(q browseRequest) bool { return strings.HasSuffix(q.URL, "/api/me") && q.Status == 404 }) {
		t.Errorf("requests %+v", d.Requests)
	}

	d = browse(t, map[string]any{"dest_url": srv.URL + "/", "steps": steps()})
	for _, want := range []string{`"selector":"#q"`, `"selector":"text=Search"`, `a[href=\"/help\"]`, `"disabled":true`} {
		if !strings.Contains(string(d.Outline), want) {
			t.Errorf("the outline lacks %s: %s", want, d.Outline)
		}
	}
	if !d.ReadOnly || !strings.Contains(d.Text, "Find an order") {
		t.Errorf("read only %v, text %q", d.ReadOnly, d.Text)
	}
}

// Everything that would leave the origin, however the page tries.
func TestBrowseBrowserStaysOnOrigin(t *testing.T) {
	needBrowser(t)
	quick(t)
	other, off := browseSite(t, nil)
	srv, _ := browseSite(t, map[string]string{
		"/": `<title>in</title><link rel=preconnect href="` + other.URL + `"><img src="` + other.URL + `/i.png"><script src="` + other.URL + `/x.js"></script>
<iframe src="` + other.URL + `/frame"></iframe><iframe src="/hop"></iframe>
<iframe sandbox="allow-scripts" srcdoc="<script>fetch('` + other.URL + `/box')</script>"></iframe>
<a id=out href="` + other.URL + `/link">out</a><a id=pop target=_blank href="` + other.URL + `/pop">pop</a>
<button id=win onclick="window.open('` + other.URL + `/win')">win</button>
<script>fetch('` + other.URL + `/fetch',{mode:'no-cors'});navigator.sendBeacon('` + other.URL + `/beacon','x');
try { new WebSocket('` + strings.Replace(other.URL, "http", "ws", 1) + `/ws') } catch (e) {}</script>`,
		"/hop":  "-> " + other.URL + "/redirected",
		"/meta": `<meta http-equiv=refresh content="0;url=` + other.URL + `/meta">still here`,
	})
	for _, s := range [][]any{
		steps(),
		steps(map[string]any{"action": "goto", "url": srv.URL + "/hop"}),
		steps(map[string]any{"action": "goto", "url": srv.URL + "/meta"}, map[string]any{"action": "wait_for", "selector": "#never", "timeout_ms": 500}),
		steps(map[string]any{"action": "click", "selector": "#out"}),
		steps(map[string]any{"action": "click", "selector": "#pop"}),
		steps(map[string]any{"action": "click", "selector": "#win"}),
	} {
		d := browse(t, map[string]any{"dest_url": srv.URL + "/", "steps": s})
		if !slices.ContainsFunc(d.Requests, func(q browseRequest) bool { return strings.HasPrefix(q.Blocked, "outside ") }) {
			t.Errorf("%v: nothing is reported as blocked: %+v", s, d.Requests)
		}
		if slices.ContainsFunc(d.Exchanges, func(e browseExchange) bool { return !strings.HasPrefix(e.URL, srv.URL) }) {
			t.Errorf("%v: another origin's exchange was kept", s)
		}
		if len(s) == 1 && !strings.Contains(fmt.Sprint(s), "#win") && !strings.Contains(d.Stopped, "outside ") {
			t.Errorf("%v: stopped %q", s, d.Stopped)
		}
	}
	if len(off.seen) != 0 {
		t.Errorf("the other server was reached: %v", off.seen)
	}
}

// A script nobody approved as changing something sends nothing but reads.
func TestBrowseBrowserReadOnly(t *testing.T) {
	needBrowser(t)
	quick(t)
	srv, seen := browseSite(t, map[string]string{
		"/": `<form id=f method=post action=/save><input name=a value=1></form>
<iframe name=x sandbox="allow-scripts allow-forms allow-same-origin" srcdoc="<form id=g method=post action='/box'></form><script>g.submit()</script>"></iframe>
<script>fetch('/put',{method:'PUT'});navigator.sendBeacon('/beacon','x');window.open('/popup');f.submit()</script>`,
	})
	d := browse(t, map[string]any{"dest_url": srv.URL + "/", "steps": steps(map[string]any{"action": "read"})})
	for _, s := range seen.seen {
		if !strings.HasPrefix(s, "GET ") || strings.HasPrefix(s, "GET /popup") {
			t.Errorf("sent: %s", s)
		}
	}
	if !slices.ContainsFunc(d.Requests, func(q browseRequest) bool { return q.Method == "PUT" && strings.Contains(q.Blocked, "only reads") }) {
		t.Errorf("requests %+v", d.Requests)
	}
}

func TestBrowseBrowserNeverSignsIn(t *testing.T) {
	needBrowser(t)
	quick(t)
	srv, seen := browseSite(t, map[string]string{
		"/": `<form method=post action=/login><input id=u name=user><input id=p type=password name=p1>
<input id=o name=n2 autocomplete=one-time-code><input id=c name=code><button id=b>Sign in</button></form>`,
		"/filled": `<form method=post action=/login><input name=user value=admin><input type=password name=password value=admin><button id=b>Sign in</button></form>`,
		"/turns":  `<input id=t name=note onfocus="this.type='password'">`,
	})
	for _, sel := range []string{"#p", "#o", "#c", "text=Sign in"} {
		d := browse(t, map[string]any{"dest_url": srv.URL + "/", "steps": steps(
			map[string]any{"action": "type", "selector": "#u", "value": "admin"},
			map[string]any{"action": "type", "selector": sel, "value": "admin"},
			map[string]any{"action": "click", "selector": "#b"})})
		if d.Stopped == "" || len(d.Steps) != 3 {
			t.Errorf("%s was typed into", sel)
		}
	}
	d := browse(t, map[string]any{"dest_url": srv.URL + "/turns", "steps": steps(
		map[string]any{"action": "type", "selector": "#t", "value": "x"})})
	if !strings.Contains(d.Stopped, "password") {
		t.Errorf("a field that turned into a password field: %q", d.Stopped)
	}
	d = browse(t, map[string]any{"dest_url": srv.URL + "/filled", "steps": steps(map[string]any{"action": "click", "selector": "#b"})})
	if !strings.Contains(d.Stopped, "sign in") || strings.Contains(string(d.Outline), `"value":"admin"}]`) {
		t.Errorf("stopped %q", d.Stopped)
	}
	if seen.has("POST") {
		t.Errorf("a login was sent: %v", seen.seen)
	}
}

func TestBrowseBrowserLimits(t *testing.T) {
	needBrowser(t)
	quick(t)
	srv, seen := browseSite(t, map[string]string{
		"/":      `<script>for (let i = 0; i < 400; i++) fetch('/n?i=' + i)</script><p>` + strings.Repeat("long text ", 5000) + `</p><button id=under>x</button><div style="position:fixed;inset:0"></div>`,
		"/plain": `<title>plain</title>`,
	})
	d := browse(t, map[string]any{"dest_url": srv.URL + "/", "steps": steps(map[string]any{"action": "click", "selector": "#under"})})
	seen.Lock()
	n := len(seen.seen)
	seen.Unlock()
	if n > browseMaxRequests || len(d.Requests) > browseMaxListed || d.Unlisted == 0 || len(d.Exchanges) > browseMaxSaved {
		t.Errorf("%d sent, %d listed, %d kept", n, len(d.Requests), len(d.Exchanges))
	}
	if !d.Clipped || len(d.Text) > browseTextCap || !strings.Contains(d.Stopped, "covers it") {
		t.Errorf("%d bytes of text, stopped %q", len(d.Text), d.Stopped)
	}

	// The project's rate holds for every request, not only for the page.
	var times []time.Time
	var mu sync.Mutex
	paced := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		htmlPage(w, "%s", `<link rel=icon href=data:,><script src=/a.js></script><script src=/b.js></script>`)
	}))
	defer paced.Close()
	unpacedForTest = false
	browse(t, map[string]any{"dest_url": paced.URL, "rps": 4.0})
	mu.Lock()
	defer mu.Unlock()
	if len(times) != 3 || times[2].Sub(times[0]) < 450*time.Millisecond {
		t.Errorf("%d requests at %v", len(times), times)
	}
}

func TestBrowseBrowserRefusesAddress(t *testing.T) {
	needBrowser(t)
	quick(t)
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n.Add(1) }))
	defer srv.Close()
	r := runBrowse(context.Background(), map[string]any{"dest_url": srv.URL}, "")
	if n.Load() != 0 {
		t.Errorf("this machine was reached: %s", r.Output)
	}
	via, _ := neturl.Parse("http://proxy.acme.example:3128")
	was := egressProxy
	egressProxy = func(*http.Request) (*neturl.URL, error) { return via, nil }
	defer func() { egressProxy = was }()
	if r := runBrowse(context.Background(), map[string]any{"dest_url": srv.URL}, ""); r.Status != "failed" || !strings.Contains(r.Error, "HTTPS_PROXY") {
		t.Errorf("behind a proxy: %s %s", r.Status, r.Error)
	}
	if got := Unsupported(); !slices.Contains(got, "browse") {
		t.Errorf("Unsupported() = %v", got)
	}
}

// A window the page opens is closed before it asks for anything, and the
// script goes on.
func TestBrowseBrowserPopup(t *testing.T) {
	needBrowser(t)
	quick(t)
	srv, seen := browseSite(t, map[string]string{"/": `<button id=a onclick="window.open('/win')">a</button>
<form id=f method=post target=_blank action=/win></form><button id=b onclick="f.submit()">b</button><p>still here</p>`})
	d := browse(t, map[string]any{"dest_url": srv.URL + "/", "steps": steps(
		map[string]any{"action": "click", "selector": "#a"}, map[string]any{"action": "click", "selector": "#b"},
		map[string]any{"action": "read", "selector": "p"})})
	if d.Stopped != "" || len(d.Steps) != 4 || d.Steps[3].Text != "still here" || len(d.Notes) != 1 {
		t.Errorf("stopped %q, notes %v", d.Stopped, d.Notes)
	}
	if seen.has("GET /win") || seen.has("POST /win") {
		t.Errorf("the window was opened: %v", seen.seen)
	}
}
