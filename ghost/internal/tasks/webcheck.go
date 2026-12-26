package tasks

// What the web checks (params, xss, jwt_active, graphql) share: one paced
// client that talks to one host, and the document they all report in.
//
// Each check sends requests nobody clicked, so the limits live here rather
// than in each of them: one request at a time, a rate the server sets from
// the project's noise profile, a cap on requests per task, no redirect
// followed, no other host contacted, and a stop when the host refuses us.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/browserfetch"
	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// The three answers a check can give about one target. They are never
// merged: "nothing there" and "we could not look" lead to different work.
const (
	stateFound    = "found"
	stateNotFound = "not_found"
	stateUntested = "could_not_test"
)

const (
	defaultCheckRPS  = 2.0
	maxCheckRPS      = 10.0
	checkBodyLimit   = 1 << 20
	checkReqTimeout  = 20 * time.Second
	maxCheckTargets  = 50
	maxRetryAfter    = 15 * time.Second
	maxRefusedInARow = 3
)

// checkFinding is one proven thing. It becomes a Vuln in the importer.
type checkFinding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Param    string `json:"param,omitempty"`
}

// foundParam is one parameter a page reacts to.
type foundParam struct {
	Name string `json:"name"`
	// How it showed itself: "reflected" or "changes the response".
	How    string `json:"how"`
	Detail string `json:"detail,omitempty"`
}

// checkResult is what one target answered.
type checkResult struct {
	Target   string         `json:"target"`
	URL      string         `json:"url,omitempty"`
	Host     string         `json:"host,omitempty"`
	Port     int            `json:"port,omitempty"`
	State    string         `json:"state"`
	Reason   string         `json:"reason,omitempty"`
	Findings []checkFinding `json:"findings,omitempty"`
	Params   []foundParam   `json:"params,omitempty"`
	Shares   []smbShare     `json:"shares,omitempty"`
	Info     map[string]any `json:"info,omitempty"`
}

// checkDoc is the whole output. `oddjob_check` names the kind and is what
// the server recognizes the document by.
type checkDoc struct {
	Check    string        `json:"oddjob_check"`
	Results  []checkResult `json:"results"`
	Requests int           `json:"requests"`
	Skipped  int           `json:"skipped,omitempty"`
}

func untested(target, format string, a ...any) checkResult {
	return checkResult{Target: target, State: stateUntested,
		Reason: trunc(fmt.Sprintf(format, a...), 300)}
}

// finish turns the document into a Result with a summary that keeps the
// three states apart.
func (d checkDoc) finish() Result {
	n := map[string]int{}
	findings := 0
	reason := ""
	for _, r := range d.Results {
		n[r.State]++
		findings += len(r.Findings)
		if r.State == stateUntested && reason == "" {
			reason = r.Reason
		}
	}
	sum := fmt.Sprintf("%s: %d found, %d not found, %d could not be tested; "+
		"%d finding(s), %d request(s)", d.Check, n[stateFound],
		n[stateNotFound], n[stateUntested], findings, d.Requests)
	if reason != "" {
		sum += " (" + trunc(reason, 160) + ")"
	}
	if d.Skipped > 0 {
		sum += fmt.Sprintf("; %d past the limit of %d targets", d.Skipped, maxCheckTargets)
	}
	return Result{Status: "done", Output: recon.JSON(d), Summary: sum}
}

// checkTargets is a task's targets, bounded.
func checkTargets(args map[string]any, names ...string) (kept []string, skipped int) {
	all := subjects(args, names...)
	if len(all) > maxCheckTargets {
		return all[:maxCheckTargets], len(all) - maxCheckTargets
	}
	return all, 0
}

func floatArg(args map[string]any, key string, def float64) float64 {
	if v, ok := args[key].(float64); ok && v > 0 {
		return v
	}
	return def
}

// marker is a random token that means nothing to any application.
func marker() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "oj" + hex.EncodeToString(b)
}

var (
	errBudget  = errors.New("the task's request limit was reached")
	errOffHost = errors.New("refused to leave the target host")
)

// blockedErr is a host that is refusing us rather than answering.
type blockedErr struct{ who string }

func (e blockedErr) Error() string { return "the host is refusing this Ghost (" + e.who + ")" }

// pacer spaces requests out. One request at a time, for every kind here.
type pacer struct {
	gap  time.Duration
	last time.Time
}

func newPacer(args map[string]any) *pacer {
	rps := min(floatArg(args, "rps", defaultCheckRPS), maxCheckRPS)
	if unpacedForTest {
		return &pacer{}
	}
	return &pacer{gap: time.Duration(float64(time.Second) / rps)}
}

// unpacedForTest removes the wait between requests to a test server.
var unpacedForTest bool

func (p *pacer) wait(ctx context.Context) error {
	if d := time.Until(p.last.Add(p.gap)); !p.last.IsZero() && d > 0 {
		if err := sleepCtx(ctx, d); err != nil {
			return err
		}
	}
	p.last = time.Now()
	return ctx.Err()
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// prober is the client. It is bound to one host by newProber and refuses
// every other one, so a check cannot follow a page out of scope.
type prober struct {
	host   string // host:port, as the URL has it
	client *http.Client
	// badCert is why the host's certificate is not valid, once it has been
	// seen not to be. From then on nothing of the project's is sent.
	badCert string
	// secret: this check sends a captured token, so a host that cannot
	// prove its name ends it.
	secret  bool
	ua      string
	headers http.Header
	pace    *pacer
	left    *int // shared request budget
	sent    *int
	refused int
}

// checkAnswer is one response, bounded.
type checkAnswer struct {
	Status   int
	Header   http.Header
	Body     string
	Location string
}

func (a *checkAnswer) contentType() string {
	return strings.ToLower(strings.TrimSpace(
		strings.SplitN(a.Header.Get("Content-Type"), ";", 2)[0]))
}

func (a *checkAnswer) html() bool {
	ct := a.contentType()
	return ct == "text/html" || ct == "application/xhtml+xml" ||
		(ct == "" && strings.Contains(strings.ToLower(trunc(a.Body, 2048)), "<html"))
}

// egressProxy is the proxy this host's web traffic goes out through, if it
// has one (HTTP_PROXY, HTTPS_PROXY, NO_PROXY). A variable for the tests.
var egressProxy = http.ProxyFromEnvironment

// errCert ends a check that may not go on without a valid certificate.
var errCert = errors.New("the host's certificate is not valid, so the token was not sent")

// verifyFirst checks the host's certificate, and goes on without only when
// that fails, saying so on the prober.
type verifyFirst struct{ checked, unchecked *http.Transport }

func newVerifyFirst() *verifyFirst {
	v := &verifyFirst{&http.Transport{}, unverifiedTransport()}
	for _, t := range []*http.Transport{v.checked, v.unchecked} {
		t.Proxy = egressProxy
		t.DialContext = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
		t.TLSHandshakeTimeout = 10 * time.Second
		t.MaxIdleConns = 4
		t.IdleConnTimeout = 30 * time.Second
	}
	return v
}

func (v *verifyFirst) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Context().Value(uncheckedKey{}) != nil {
		return v.unchecked.RoundTrip(r)
	}
	return v.checked.RoundTrip(r)
}

func (v *verifyFirst) CloseIdleConnections() {
	v.checked.CloseIdleConnections()
	v.unchecked.CloseIdleConnections()
}

// uncheckedKey marks a request that may go to a host whose certificate is
// not valid. Only prober.once sets it, after dropping what is not for them.
type uncheckedKey struct{}

// checkClient is shared by the targets of one task.
func checkClient() *http.Client {
	return &http.Client{
		Timeout: checkReqTimeout, Transport: newVerifyFirst(),
		// The redirect is the answer. Following it could reach another
		// host, or a logout.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newProber(cl *http.Client, args map[string]any, u *neturl.URL,
	pace *pacer, left, sent *int) *prober {
	h := http.Header{}
	pairs := extraHeaderArgs(args)
	for i := 1; i < len(pairs); i += 2 {
		name, value, ok := strings.Cut(pairs[i], ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.EqualFold(name, "host") ||
			strings.EqualFold(name, "user-agent") {
			continue
		}
		h.Add(name, strings.TrimSpace(value))
	}
	return &prober{host: strings.ToLower(u.Host), client: cl, ua: userAgent(args),
		headers: h, pace: pace, left: left, sent: sent}
}

// do sends one request. A refusal (WAF page, or 429/503 that does not go
// away) is an error, never an answer about the application.
func (p *prober) do(ctx context.Context, method, rawURL, body string,
	hdr map[string]string) (*checkAnswer, error) {
	for attempt := 0; ; attempt++ {
		a, err := p.once(ctx, method, rawURL, body, hdr)
		if err != nil {
			return nil, err
		}
		who := browserfetch.Blocked(a.Status, a.Header, []byte(a.Body))
		browserfetch.Observe(hostOnly(p.host), who, a.Status)
		if who != "" {
			return nil, blockedErr{who}
		}
		if a.Status != http.StatusTooManyRequests && a.Status != http.StatusServiceUnavailable {
			p.refused = 0
			return a, nil
		}
		p.refused++
		if attempt >= 1 || p.refused >= maxRefusedInARow {
			return nil, blockedErr{fmt.Sprintf("HTTP %d", a.Status)}
		}
		// Slower for the rest of the task as well, not only once.
		p.pace.gap *= 2
		d := 2 * time.Second
		if n, err := strconv.Atoi(a.Header.Get("Retry-After")); err == nil && n > 0 {
			d = time.Duration(n) * time.Second
		}
		if err := sleepCtx(ctx, min(d, maxRetryAfter)); err != nil {
			return nil, err
		}
	}
}

func (p *prober) once(ctx context.Context, method, rawURL, body string,
	hdr map[string]string) (*checkAnswer, error) {
	if p.badCert != "" {
		if p.secret {
			return nil, errCert
		}
		ctx = context.WithValue(ctx, uncheckedKey{}, true)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	if strings.ToLower(req.URL.Host) != p.host {
		return nil, errOffHost
	}
	if *p.left <= 0 {
		return nil, errBudget
	}
	for k, vs := range p.sendable() {
		req.Header[k] = append([]string(nil), vs...)
	}
	req.Header.Set("User-Agent", p.ua)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if err := p.pace.wait(ctx); err != nil {
		return nil, err
	}
	*p.left--
	*p.sent++
	resp, err := p.client.Do(req)
	if err != nil {
		// The handshake failed, so nothing of the request was sent.
		var bad *tls.CertificateVerificationError
		if p.badCert == "" && errors.As(err, &bad) {
			p.badCert = trunc(bad.Err.Error(), 200)
			return p.once(ctx, method, rawURL, body, hdr)
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, checkBodyLimit))
	return &checkAnswer{Status: resp.StatusCode, Header: resp.Header,
		Body: string(b), Location: resp.Header.Get("Location")}, nil
}

// sendable is the project's own headers for this host. They can hold its
// sign-in, so a host that cannot prove its name gets none of them.
func (p *prober) sendable() http.Header {
	if p.badCert != "" {
		return nil
	}
	return p.headers
}

func (p *prober) get(ctx context.Context, u string) (*checkAnswer, error) {
	return p.do(ctx, http.MethodGet, u, "", nil)
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

// checkURL parses a target that must be an http(s) URL.
func checkURL(raw string) (*neturl.URL, error) {
	if !webURL(raw) {
		return nil, errors.New("not an http(s) URL")
	}
	u, err := neturl.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	u.User, u.Fragment, u.RawFragment = nil, "", ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

func urlPort(u *neturl.URL) int {
	if n, err := strconv.Atoi(u.Port()); err == nil {
		return n
	}
	if u.Scheme == "http" {
		return 80
	}
	return 443
}

// withParams is `u` with these query parameters set, existing ones kept.
func withParams(u *neturl.URL, set map[string]string) string {
	c := *u
	q := c.Query()
	for k, v := range set {
		q.Set(k, v)
	}
	c.RawQuery = q.Encode()
	return c.String()
}

// runWebCheck runs `one` against each URL of a task. It is where every web
// check gets its limits, its deadline and its cancellation.
func runWebCheck(ctx context.Context, args map[string]any, kind string,
	budget int, limit time.Duration,
	one func(context.Context, *prober, *neturl.URL) checkResult) Result {

	tg, skipped := checkTargets(args, "url", "urls")
	if len(tg) == 0 {
		return failed("%s needs `targets` (http(s) URLs)", kind)
	}
	if str(args, "proxy") != "" {
		return failed("%s does not go through a proxy, and nothing was sent without it", kind)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout(args, limit))
	defer cancel()

	doc := checkDoc{Check: kind, Skipped: skipped}
	pace, cl := newPacer(args), checkClient()
	defer cl.CloseIdleConnections()
	for _, t := range tg {
		if ctx.Err() != nil {
			doc.Results = append(doc.Results, untested(t, "the task ran out of time first"))
			continue
		}
		u, err := checkURL(t)
		if err != nil {
			doc.Results = append(doc.Results, untested(t, "%v", err))
			continue
		}
		// Per target, so one large page cannot spend its neighbors'.
		left := intOr(args, "max_requests", budget)
		p := newProber(cl, args, u, pace, &left, &doc.Requests)
		r := one(ctx, p, u)
		if p.badCert != "" {
			if r.Info == nil {
				r.Info = map[string]any{}
			}
			r.Info["certificate"] = "not valid: " + p.badCert
			if len(p.headers) > 0 && !p.secret {
				r.Info["not_sent"] = "the project's sign-in and headers, because of the certificate"
			}
		}
		r.Target, r.Host, r.Port = t, u.Hostname(), urlPort(u)
		if r.URL == "" {
			r.URL = u.String()
		}
		doc.Results = append(doc.Results, r)
	}
	return doc.finish()
}

// alike reports whether two answers are the same page. `slack` is how much
// the page's length moves between two identical requests.
func alike(a, b *checkAnswer, slack int) bool {
	if a.Status != b.Status || a.contentType() != b.contentType() {
		return false
	}
	d := len(a.Body) - len(b.Body)
	if d < 0 {
		d = -d
	}
	return d <= slack
}
