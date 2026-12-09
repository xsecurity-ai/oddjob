package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ttypes "github.com/praetorian-inc/titus/pkg/types"
	"github.com/praetorian-inc/titus/pkg/validator"
)

// No test in this package may reach the internet. The classifier
// model is the one thing a katana task would otherwise fetch, so the
// fetch is replaced for the whole package: every crawl test runs as a
// ghost with egress blocked, which is also the case worth proving.
func init() {
	ditDownload = func(string) error { return errors.New("no network in tests") }
}

func TestKatanaConfigDefaults(t *testing.T) {
	c, err := parseKatanaConfig(map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Depth != 10 {
		t.Errorf("depth = %d, want 10", c.Depth)
	}
	for name, on := range map[string]bool{
		"js_crawl": c.JSCrawl, "jsluice": c.JSLuice,
		"form_extraction": c.FormExtraction, "tech_detect": c.TechDetect,
		"knowledge_base": c.KnowledgeBase, "endpoints": c.Endpoints,
		"secrets": c.Secrets, "openapi": c.OpenAPI,
	} {
		if !on {
			t.Errorf("%s should default on", name)
		}
	}
	for name, on := range map[string]bool{
		"form_fill": c.FormFill, "validate_secrets": c.ValidateSecrets,
	} {
		if on {
			t.Errorf("%s must default OFF", name)
		}
	}
	if c.Headless != "off" || c.FieldScope != "rdn" {
		t.Errorf("headless=%q field_scope=%q", c.Headless, c.FieldScope)
	}
	// The depth-10 default is bounded by the URL cap, per domain too,
	// and by the deadline.
	if c.MaxURLs != 5000 || c.MaxDomainPages != 5000 || c.Deadline != 45*time.Minute {
		t.Errorf("caps: urls=%d domain=%d deadline=%s",
			c.MaxURLs, c.MaxDomainPages, c.Deadline)
	}

	o := c.options()
	if !o.ScrapeJSResponses || !o.ScrapeJSLuiceResponses || !o.FormExtraction ||
		!o.TechDetect || !o.Endpoints || !o.XhrExtraction {
		t.Errorf("read-only analysis not switched on: %+v", o)
	}
	if o.AutomaticFormFill || o.Headless || o.HeadlessHybrid {
		t.Error("an intrusive option is on by default")
	}
	// Loaded by us, from the work dir -- katana must not do it.
	if o.KnowledgeBase || o.Secrets || o.ValidateSecrets {
		t.Error("katana would load the model from $HOME or drop secret values")
	}
	if o.MaxDepth != 10 || o.MaxDomainPages != 5000 || o.CrawlDuration != 45*time.Minute {
		t.Errorf("caps not passed to katana: depth=%d pages=%d dur=%s",
			o.MaxDepth, o.MaxDomainPages, o.CrawlDuration)
	}
	if o.KnownFiles != "all" || o.BodyReadSize == 0 || o.FieldScope != "rdn" {
		t.Errorf("known=%q body=%d scope=%q", o.KnownFiles, o.BodyReadSize, o.FieldScope)
	}
}

func TestKatanaConfigOverrides(t *testing.T) {
	c, err := parseKatanaConfig(map[string]any{
		"depth": float64(2), "js_crawl": false, "jsluice": "false",
		"form_fill": true, "headless": "hybrid", "field_scope": "fqdn",
		"scope":        []any{`^https://www\.acme\.example/app/`},
		"out_of_scope": []any{`/logout`},
		"max_urls":     float64(50), "validate_secrets": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	o := c.options()
	if o.MaxDepth != 2 || o.ScrapeJSResponses || o.ScrapeJSLuiceResponses {
		t.Errorf("overrides ignored: %+v", o)
	}
	// Below depth 3 katana's known-files probe finds nothing; off.
	if o.KnownFiles != "" {
		t.Errorf("known files at depth 2: %q", o.KnownFiles)
	}
	if !o.HeadlessHybrid || o.Headless {
		t.Error("hybrid not selected")
	}
	// katana's runner refuses form fill under hybrid; so do we.
	if o.AutomaticFormFill {
		t.Error("form fill left on under hybrid")
	}
	if o.FieldScope != "fqdn" || len(o.Scope) != 1 || len(o.OutOfScope) != 1 {
		t.Errorf("scope: %q %v %v", o.FieldScope, o.Scope, o.OutOfScope)
	}
	if o.MaxDomainPages != 50 {
		t.Errorf("max_domain_pages should follow max_urls: %d", o.MaxDomainPages)
	}
	if !c.ValidateSecrets {
		t.Error("validate_secrets not read")
	}

	c, _ = parseKatanaConfig(map[string]any{"form_fill": true, "headless": true})
	if o := c.options(); !o.AutomaticFormFill || !o.Headless {
		t.Errorf("form fill under pure headless: %+v", o)
	}
}

func TestKatanaConfigNeverWidensScope(t *testing.T) {
	for _, bad := range []map[string]any{
		{"field_scope": "dn"},
		{"field_scope": `.*`},
		{"scope": []any{"(unclosed"}},
		{"headless": "sometimes"},
		{"strategy": "random"},
		{"known_files": "everything"},
	} {
		if _, err := parseKatanaConfig(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	// `subdomains` used to select the keyword `dn` scope.
	c, err := parseKatanaConfig(map[string]any{"subdomains": true})
	if err != nil || c.options().FieldScope != "rdn" {
		t.Errorf("subdomains -> %q, %v", c.FieldScope, err)
	}
}

func TestParseSpecOpenAPI3(t *testing.T) {
	spec := `{"openapi":"3.0.1","servers":[{"url":"/api/{ver}",
	  "variables":{"ver":{"default":"v2"}}}],
	  "components":{"parameters":{"Org":{"name":"org","in":"path",
	    "schema":{"type":"string","enum":["acme","other"]}}}},
	  "paths":{
	    "/items/{id}":{"parameters":[{"name":"id","in":"path","example":7}],
	      "get":{},"delete":{}},
	    "/orgs/{org}/users":{"get":{"parameters":[{"$ref":"#/components/parameters/Org"}]}},
	    "/users/{uid}":{"get":{}},
	    "/health":{"get":{}}}}`
	eps, ok := parseSpec("https://www.acme.example/docs/openapi.json",
		"application/json", spec)
	if !ok {
		t.Fatal("not recognised as a spec")
	}
	got := map[string]specEndpoint{}
	for _, e := range eps {
		got[e.Method+" "+e.Path] = e
	}
	want := map[string]string{
		"GET /items/{id}":       "https://www.acme.example/api/v2/items/7",
		"DELETE /items/{id}":    "https://www.acme.example/api/v2/items/7",
		"GET /orgs/{org}/users": "https://www.acme.example/api/v2/orgs/acme/users",
		"GET /health":           "https://www.acme.example/api/v2/health",
	}
	for k, u := range want {
		if got[k].URL != u {
			t.Errorf("%s -> %q, want %q", k, got[k].URL, u)
		}
	}
	// Never invented: no example, no URL.
	if e := got["GET /users/{uid}"]; e.URL != "" || !strings.Contains(e.Why, "uid") {
		t.Errorf("unfillable path got %+v", e)
	}
	if !strings.Contains(got["DELETE /items/{id}"].Why, "only GET") {
		t.Errorf("non-GET not marked: %+v", got["DELETE /items/{id}"])
	}
}

func TestParseSpecSwagger2YAML(t *testing.T) {
	spec := "swagger: '2.0'\nhost: api.acme.example\nbasePath: /v1\n" +
		"schemes: [https]\npaths:\n  /pets:\n    get: {}\n    post: {}\n"
	eps, ok := parseSpec("http://www.acme.example/swagger.yaml", "text/plain", spec)
	if !ok || len(eps) != 2 {
		t.Fatalf("ok=%v eps=%+v", ok, eps)
	}
	if eps[0].URL != "https://api.acme.example/v1/pets" {
		t.Errorf("base: %q", eps[0].URL)
	}
	// HTML is not parsed as YAML.
	if _, ok := parseSpec("https://www.acme.example/", "text/html",
		"<html>swagger openapi paths</html>"); ok {
		t.Error("HTML read as a spec")
	}
}

func TestSecretValidatorAllowlist(t *testing.T) {
	vs, err := validator.LoadEmbeddedValidators()
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, v := range vs {
		have[v.Name()] = true
	}
	for name, host := range secretValidatorHosts {
		if !have[name] {
			t.Errorf("titus has no validator %q any more", name)
		}
		if host == "" || strings.ContainsAny(host, "{}/:") {
			t.Errorf("%s: host %q is not a fixed hostname", name, host)
		}
	}
	allowed, err := allowedValidators()
	if err != nil || len(allowed) != len(secretValidatorHosts) {
		t.Errorf("allowed=%d want %d err=%v", len(allowed), len(secretValidatorHosts), err)
	}
}

// A validator that requests whatever URL it was built with.
type fakeValidator struct{ url string }

func (f fakeValidator) Name() string              { return "fake" }
func (f fakeValidator) CanValidate(r string) bool { return r == "rule.fake" }
func (f fakeValidator) Validate(ctx context.Context, _ *ttypes.Match) (*ttypes.ValidationResult, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	return ttypes.NewValidationResult(ttypes.StatusValid, 1, "ok"), nil
}

func TestRunValidatorConfinedToItsHost(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	defer srv.Close()

	// Allowed elsewhere: refused before it is sent.
	v := runValidator(context.Background(), fakeValidator{srv.URL},
		&ttypes.Match{RuleID: "rule.fake"}, "api.acme.example", 5*time.Second)
	if v.Status != "undetermined" || len(v.Refused) != 1 || len(v.Contacted) != 0 {
		t.Errorf("not refused: %+v", v)
	}
	mu.Lock()
	if hits != 0 {
		t.Errorf("the refused validator reached the server %d time(s)", hits)
	}
	mu.Unlock()

	// Allowed here: runs, and the host it reached is recorded.
	v = runValidator(context.Background(), fakeValidator{srv.URL},
		&ttypes.Match{RuleID: "rule.fake"}, "127.0.0.1", 5*time.Second)
	if v.Status != "valid" || len(v.Contacted) != 1 ||
		!strings.HasPrefix(v.Contacted[0], "127.0.0.1:") {
		t.Errorf("allowed check: %+v", v)
	}

	// A secret no permitted validator handles is skipped, not sent.
	h := []*secretHit{{Rule: "rule.other", match: &ttypes.Match{RuleID: "rule.other"}}}
	validateSecrets(context.Background(), h,
		[]validator.Validator{fakeValidator{srv.URL}}, time.Second)
	if h[0].Validation == nil || h[0].Validation.Status != "skipped" {
		t.Errorf("unhandled secret: %+v", h[0].Validation)
	}
}

func TestKatanaClassifierWithoutEgress(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	old := ditDownload
	defer func() { ditDownload = old }()
	ditDownload = func(dest string) error {
		calls++
		// A partial file left by an interrupted fetch must not be
		// adopted as the model.
		_ = os.WriteFile(dest, []byte("{"), 0o600)
		return errors.New("egress blocked")
	}
	if _, err := katanaClassifier(dir); err == nil {
		t.Fatal("no error without the model")
	}
	if _, err := os.Stat(filepath.Join(dir, "dit", "model.json")); err == nil {
		t.Error("a failed fetch left a model file behind")
	}
	// Not retried on every crawl.
	if _, err := katanaClassifier(dir); err == nil || calls != 1 {
		t.Errorf("retried immediately: calls=%d err=%v", calls, err)
	}

	// A model that downloads but will not load is removed.
	dir2 := t.TempDir()
	ditDownload = func(dest string) error { return os.WriteFile(dest, []byte("not json"), 0o600) }
	if _, err := katanaClassifier(dir2); err == nil {
		t.Fatal("garbage model loaded")
	}
	if _, err := os.Stat(filepath.Join(dir2, "dit", "model.json")); err == nil {
		t.Error("a broken model was kept")
	}
}

func TestBinaryBodiesCarryHeadersOnly(t *testing.T) {
	if !binaryType("image/png") || !binaryType("application/zip; x=y") ||
		binaryType("text/html") || binaryType("image/svg+xml") || binaryType("") {
		t.Error("binaryType")
	}
	raw := "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\x89PNG..."
	if got := headerBlock(raw); got != "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n" {
		t.Errorf("headerBlock = %q", got)
	}
}

// Against a real site: the features have to show up in what the task
// REPORTS, which is the only thing the server sees.
func TestKatanaFeaturesEndToEnd(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	posts := 0
	// Shaped like a GitHub token. Not a credential: it is in a test.
	token := "ghp_" + strings.Repeat("Ab3dE", 7) + "x"
	mux := http.NewServeMux()
	serve := func(ct, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits[r.URL.Path]++
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				posts++
			}
			mu.Unlock()
			w.Header().Set("Content-Type", ct)
			_, _ = fmt.Fprint(w, body)
		}
	}
	mux.HandleFunc("/", serve("text/html", `<html><head><title>Home</title></head><body>
		<a href="/docs/openapi.json">api</a> <a href="/login">login</a>
		<img src="/logo.png">
		<script>var cfg = {"gh": "`+token+`"};</script></body></html>`))
	mux.HandleFunc("/login", serve("text/html", `<html><body>
		<form method="post" action="/session"><input name="user">
		<input type="password" name="pass"><input type="submit"></form></body></html>`))
	mux.HandleFunc("/session", serve("text/html", "submitted"))
	mux.HandleFunc("/logo.png", serve("image/png", "\x89PNG\r\n\x1a\nbinarybytes"))
	mux.HandleFunc("/docs/openapi.json", serve("application/json", `{"openapi":"3.0.0",
		"servers":[{"url":"/api"}],"paths":{
		"/items/{id}":{"get":{"parameters":[{"name":"id","in":"path","example":"42"}]},
		              "delete":{}},
		"/secret/{x}":{"get":{}}}}`))
	mux.HandleFunc("/api/items/42", serve("application/json", `{"id":42}`))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res := runKatana(context.Background(), map[string]any{
		"url": srv.URL,
		// Asked for; no browser of that name exists, so the crawl
		// must still run, in standard mode, and say so.
		"headless": true, "browser": "no-such-browser-oddjob-test",
	}, t.TempDir())
	if res.Status != "done" {
		t.Fatalf("status=%s err=%s stderr=%s", res.Status, res.Error, res.Stderr)
	}
	var out struct {
		Engine string   `json:"engine"`
		Notes  []string `json:"notes"`
		Pages  []struct {
			URL        string `json:"url"`
			Response   string `json:"response"`
			BodyBinary bool   `json:"body_binary"`
			Spec       bool   `json:"spec"`
			Forms      []struct {
				Method     string   `json:"method"`
				Parameters []string `json:"parameters"`
			} `json:"forms"`
		} `json:"pages"`
		Secrets []struct {
			Rule   string `json:"rule"`
			Secret string `json:"secret"`
			URL    string `json:"url"`
		} `json:"secrets"`
		Specs []specEndpoint `json:"spec_endpoints"`
		KB    struct {
			Status string `json:"status"`
		} `json:"knowledge_base"`
	}
	if err := json.Unmarshal([]byte(res.Output), &out); err != nil {
		t.Fatal(err)
	}

	if out.Engine != "standard" || !strings.Contains(strings.Join(out.Notes, "\n"), "no browser") {
		t.Errorf("headless fallback not recorded: engine=%q notes=%v", out.Engine, out.Notes)
	}
	// Egress blocked (see init): classification off, crawl unaffected.
	if out.KB.Status != "unavailable" {
		t.Errorf("knowledge base status %q", out.KB.Status)
	}

	byURL := map[string]int{}
	for i, p := range out.Pages {
		byURL[strings.TrimPrefix(p.URL, srv.URL)] = i
	}
	// Forms extracted...
	if i, ok := byURL["/login"]; !ok || len(out.Pages[i].Forms) != 1 ||
		len(out.Pages[i].Forms[0].Parameters) < 2 {
		t.Errorf("login form not extracted: %+v", out.Pages)
	}
	// ...and not submitted.
	mu.Lock()
	if posts != 0 || hits["/session"] != 0 {
		t.Errorf("a form was submitted without form_fill: posts=%d", posts)
	}
	// The spec's fillable GET was requested; its DELETE was not.
	if hits["/api/items/42"] == 0 {
		t.Errorf("spec GET endpoint not requested; hits=%v", hits)
	}
	mu.Unlock()
	if i, ok := byURL["/docs/openapi.json"]; !ok || !out.Pages[i].Spec {
		t.Error("spec page not marked")
	}
	var get, del, unfilled bool
	for _, e := range out.Specs {
		switch {
		case e.Method == "GET" && e.Path == "/items/{id}":
			get = e.Requested
		case e.Method == "DELETE":
			del = !e.Requested
		case e.Path == "/secret/{x}":
			unfilled = !e.Requested && e.URL == ""
		}
	}
	if !get || !del || !unfilled {
		t.Errorf("spec endpoints: %+v", out.Specs)
	}
	// Binary body: headers only.
	if i, ok := byURL["/logo.png"]; ok {
		p := out.Pages[i]
		if !p.BodyBinary || strings.Contains(p.Response, "binarybytes") {
			t.Errorf("binary body carried: %+v", p)
		}
	}
	// The secret, with its value and the page it was on.
	found := false
	for _, s := range out.Secrets {
		if s.Secret == token && strings.TrimSuffix(s.URL, "/") == srv.URL {
			found = true
		}
	}
	if !found {
		t.Errorf("secret not reported: %+v", out.Secrets)
	}
}
