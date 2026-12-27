package tasks

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/OJ/gobuster/v3/libgobuster"
)

// What a site says when there is nothing there.
//
// Content and virtual-host discovery both ask for thousands of names and
// keep the ones that answer. That only means something once it is known how
// the site answers a name that does NOT exist, and plenty of sites do not
// say 404: a single-page app serves its shell for every path, a login wall
// redirects every path, a gateway says 403 to every path. gobuster's own
// check sends one such request and gives up if the answer is not a 404.
//
// So the not-found answer is learned first, from a bounded number of random
// names, and answers that match it are left out of the results. A rule is
// always narrower than a status code: hiding "every 403" would hide the
// protected pages this exists to find.
//
// The same check runs again when a run of identical answers suggests the
// site changed its mind partway, which is what a WAF does.

const (
	// Requests spent learning, the front page included. Six extensions is
	// the most that fits; more than that are not sampled.
	maxCalibration = 20
	maxExtensions  = 6
	// Requests spent asking again during the run, and at the end of it.
	maxRechecks = 8
	// This many identical answers in a row is worth asking about. Doubled
	// each time the answer is "no": `.git/` and its neighbors are dozens of
	// adjacent entries that a server may refuse alike.
	recheckAfter = 20
	recheckMost  = 160
	recheckAtEnd = 10
	// How much of a body is compared. Up to recheckMost of them are held.
	compareCap = 64 << 10
)

// How a result opens when the site could not be tested, or not all of it.
// The status stays `done`, which every server accepts: one that knows these
// (backend/app/tasking.py) records the task as `not_tested`, an older one
// shows a finished task with this as its note.
const (
	notTestedMark    = "not tested: "
	partlyTestedMark = "not fully tested: "
)

// answer is one response, reduced to what a comparison needs.
type answer struct {
	name string // what was asked for, as the wordlist has it
	// The two spellings of the name a page may echo: whole, and without its
	// extension or slash (for a virtual host, the label alone).
	full, stem string

	status int
	size   int64
	header http.Header
	body   string // up to compareCap
	cut    bool
	// Where it redirected, when it ended up somewhere other than the page
	// asked for. followed says the answer is the destination's.
	target   string
	followed bool

	seq int
}

// Stand-ins for the requested name in a learned page. Private-use
// characters, so nothing in a real page is mistaken for one.
const (
	fullMark = "\uE000F\uE001"
	stemMark = "\uE000S\uE001"
)

// spellings are the ways a server writes a name back.
var spellings = []func(string) string{
	func(s string) string { return s },
	neturl.PathEscape,
	neturl.QueryEscape,
	html.EscapeString,
	func(s string) string { return strings.ReplaceAll(s, "/", `\/`) },
}

// template replaces the requested name with a stand-in. Only for probes: a
// wordlist entry can be a single letter, and replacing that would shred the
// page. A real answer is compared by filling the stand-ins in.
func template(text string, a *answer) string {
	for _, p := range [][2]string{{a.full, fullMark}, {a.stem, stemMark}} {
		if len(p[0]) < 8 {
			continue
		}
		for _, spell := range spellings {
			text = strings.ReplaceAll(text, spell(p[0]), p[1])
		}
	}
	return text
}

// clocks matches times of day and epoch-sized numbers, which differ between
// two copies of one page.
var clocks = regexp.MustCompile(`\d{1,2}:\d{2}(:\d{2})?|\d{9,}`)

func sameText(tmpl, text string, a *answer) bool {
	if tmpl == text {
		return true
	}
	if strings.Contains(tmpl, "\uE000") {
		for _, spell := range spellings {
			filled := strings.NewReplacer(fullMark, spell(a.full),
				stemMark, spell(a.stem)).Replace(tmpl)
			if filled == text || sameClock(filled, text) {
				return true
			}
		}
		return false
	}
	return sameClock(tmpl, text)
}

func sameClock(a, b string) bool {
	return clocks.MatchString(a) &&
		clocks.ReplaceAllString(a, "#") == clocks.ReplaceAllString(b, "#")
}

// pieces splits a page where markup and prose do, so that a nonce or a
// request id is one piece and can be ignored without ignoring its neighbors.
func pieces(body string) []string {
	return strings.FieldsFunc(body, func(r rune) bool {
		return strings.ContainsRune(" \t\r\n\"'<>", r)
	})
}

func withoutQuery(u string) string {
	u, _, _ = strings.Cut(u, "?")
	return u
}

// missRule is one learned not-found answer.
type missRule struct {
	kind   string // redirect | body | length
	status int
	size   int64

	target  string // redirect, as a template
	noQuery bool   // compare the target without its query

	page   []string // body, as template pieces
	varies map[int]bool
	cut    bool
}

func (r *missRule) match(a *answer) bool {
	if a.status != r.status {
		return false
	}
	switch r.kind {
	case "redirect":
		if a.target == "" {
			return false
		}
		if r.noQuery {
			return sameText(r.target, withoutQuery(a.target), a)
		}
		return sameText(r.target, a.target, a)
	case "length":
		return a.target == "" && a.size == r.size
	}
	got := pieces(a.body)
	n := len(r.page)
	if r.cut != a.cut {
		return false
	}
	if a.cut {
		// Cut mid-piece, and an echoed name moves the cut.
		if n = min(n, len(got)-1); n < len(r.page)*9/10 {
			return false
		}
	} else if len(got) != n {
		return false
	}
	for i := range n {
		if !r.varies[i] && !sameText(r.page[i], got[i], a) {
			return false
		}
	}
	return true
}

func (r *missRule) String() string {
	switch r.kind {
	case "redirect":
		t := strings.NewReplacer(fullMark, "{name}", stemMark, "{name}").
			Replace(r.target)
		if r.noQuery {
			t += " (any query)"
		}
		return fmt.Sprintf("status %d, redirect to %s", r.status, t)
	case "length":
		return fmt.Sprintf("status %d, exactly %d bytes", r.status, r.size)
	}
	s := fmt.Sprintf("status %d, the same page (about %d bytes)", r.status, r.size)
	if n := len(r.varies); n > 0 {
		s += fmt.Sprintf(" apart from %d value(s) that change every time", n)
	}
	return s
}

// learn finds rules that between them cover every answer, or reports that
// there are none. One rule for each kind of answer (status, and whether it
// redirected), because a site may have several.
func learn(as []*answer) ([]*missRule, bool) {
	groups := map[string][]*answer{}
	for _, a := range as {
		groups[a.shape()] = append(groups[a.shape()], a)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []*missRule
	for _, k := range keys {
		r := learnOne(groups[k])
		if r == nil {
			return nil, false
		}
		out = append(out, r)
	}
	return out, true
}

// shape is the coarsest thing two alike answers share.
func (a *answer) shape() string {
	return fmt.Sprintf("%d %t", a.status, a.byTarget())
}

// byTarget says the redirect is what identifies this answer. Not when it was
// followed to a page of the same name: `/about` to `/en/about` is how that
// site serves its real pages too, so there the page has to be compared.
func (a *answer) byTarget() bool {
	return a.target != "" && (!a.followed || a.full == "" ||
		!strings.Contains(withoutQuery(a.target), "/"+a.full))
}

func learnOne(as []*answer) *missRule {
	first := as[0]
	if first.byTarget() {
		r := &missRule{kind: "redirect", status: first.status, size: first.size,
			target: template(first.target, first)}
		same := func() bool {
			for _, a := range as[1:] {
				if !r.match(a) {
					return false
				}
			}
			return true
		}
		if same() {
			return r
		}
		r.noQuery, r.target = true, withoutQuery(r.target)
		if same() {
			return r
		}
		return nil
	}

	r := &missRule{kind: "body", status: first.status, size: first.size,
		cut: first.cut, page: pieces(template(first.body, first)),
		varies: map[int]bool{}}
	if r.cut && len(r.page) > 0 {
		r.page = r.page[:len(r.page)-1]
	}
	alike := true
	for _, a := range as[1:] {
		got := pieces(a.body)
		if a.cut != r.cut || (!r.cut && len(got) != len(r.page)) {
			alike = false
			break
		}
		if r.cut {
			r.page = r.page[:max(0, min(len(r.page), len(got)-1))]
		}
		for i := range r.page {
			if !sameText(r.page[i], got[i], a) {
				r.varies[i] = true
			}
		}
	}
	// A page that is mostly "varies" would match anything of its shape.
	if fixed := len(r.page) - len(r.varies); alike &&
		(len(r.varies) == 0 || fixed >= 3 && fixed >= len(r.varies)) {
		return r
	}
	for _, a := range as {
		if a.size != first.size || a.size == 0 || a.target != "" {
			return nil
		}
	}
	return &missRule{kind: "length", status: first.status, size: first.size}
}

// guard learns the not-found answer and keeps what does not match it.
type guard struct {
	fetch func(ctx context.Context, name string) (*answer, error)
	// absent is a status that already says "nothing here".
	absent  func(status int) bool
	delay   time.Duration
	threads int
	stop    context.CancelFunc

	rules []*missRule
	spent int // calibration requests

	mu       sync.Mutex
	hits     []*answer
	answered int
	filtered int
	streak   []*answer
	wait     int
	rechecks int
	stopped  *stopNote
}

// stopNote is why a run ended early.
type stopNote struct {
	after  int
	status int
	size   int64
}

func (g *guard) match(a *answer) bool { return g.known(a) != nil }

// known is the rule an answer matches, or nil.
func (g *guard) known(a *answer) *missRule {
	for _, r := range g.rules {
		if r.match(a) {
			return r
		}
	}
	return nil
}

// randomName is n letters and digits that no site has a page called.
func randomName(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = letters[int(b[i])%len(letters)]
	}
	b[0] = 'q' // never all digits
	return string(b)
}

// probe asks for one name, at the task's own pace.
func (g *guard) probe(ctx context.Context, name string) (*answer, error) {
	if g.spent >= maxCalibration {
		return nil, errors.New("calibration budget spent")
	}
	if g.spent > 0 {
		pause(ctx, g.delay)
	}
	g.spent++
	return g.fetch(ctx, name)
}

func pause(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// calibrate learns from names that cannot exist: two lengths, and each form
// the run will use. It answers with why the site cannot be tested, or an
// error when it could not be reached.
func (g *guard) calibrate(ctx context.Context, forms []string) (string, error) {
	for i, form := range append([]string{""}, forms...) {
		lengths := []int{8, 24}
		if i == 0 {
			lengths = []int{8, 8, 24}
		}
		var fresh []*answer
		var last error
		failures := 0
		for _, n := range lengths {
			a, err := g.probe(ctx, randomName(n)+form)
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if err != nil {
				last = err
				failures++
				continue
			}
			if !g.absent(a.status) && !g.match(a) {
				fresh = append(fresh, a)
			}
		}
		if i == 0 && failures > 1 {
			return "", last
		}
		if len(fresh) == 0 {
			continue
		}
		rules, ok := learn(fresh)
		if !ok {
			return unsteady(fresh), nil
		}
		g.rules = append(g.rules, rules...)
	}
	if len(g.rules) == 0 {
		return "", nil
	}
	// Held against names it was not learned from.
	for _, n := range []int{12, 32} {
		a, err := g.probe(ctx, randomName(n))
		if err == nil && !g.absent(a.status) && !g.match(a) {
			return unsteady([]*answer{a}), nil
		}
	}
	return "", ctx.Err()
}

func unsteady(as []*answer) string {
	var seen []string
	for _, a := range as {
		seen = append(seen, fmt.Sprintf("%d, %d bytes", a.status, a.size))
	}
	return "names that do not exist get a different answer each time (" +
		strings.Join(seen, "; ") + "), so a real page cannot be told apart"
}

// observe takes one answer from the run.
func (g *guard) observe(ctx context.Context, a *answer) {
	absent := g.absent(a.status)
	missing := !absent && g.match(a)

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped != nil {
		return
	}
	g.answered++
	a.seq = g.answered
	if absent || missing {
		if missing {
			g.filtered++
		}
		g.settle()
		return
	}
	g.hits = append(g.hits, a)
	if len(g.streak) > 0 && g.streak[0].shape() != a.shape() {
		g.settle()
	}
	if g.wait == 0 {
		g.wait = recheckAfter
	}
	if g.wait > recheckMost {
		a.body = "" // asked often enough about this one
		return
	}
	g.streak = append(g.streak, a)
	if len(g.streak) >= g.wait && g.rechecks < maxRechecks {
		g.rechecks++
		g.wait *= 2
		g.recheck(ctx)
	}
}

// settle ends a run of like answers and lets go of the bodies held for it.
func (g *guard) settle() {
	for _, a := range g.streak {
		a.body = ""
	}
	g.streak, g.wait = nil, 0
}

// finish asks once more if the run ended on a suspicious note.
func (g *guard) finish(ctx context.Context) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopped == nil && ctx.Err() == nil && len(g.streak) >= recheckAtEnd {
		g.recheck(ctx)
	}
	g.settle()
}

// recheck asks whether names that do not exist now get the answer the last
// few did. If so the site changed partway, everything since is that answer
// and not a discovery, and the run stops. Called with the lock held, so the
// other workers wait for the verdict.
func (g *guard) recheck(ctx context.Context) {
	var now []*answer
	for _, n := range []int{8, 24} {
		pause(ctx, g.delay)
		a, err := g.fetch(ctx, randomName(n))
		if err != nil || g.absent(a.status) || g.match(a) ||
			a.shape() != g.streak[0].shape() {
			return
		}
		now = append(now, a)
	}
	rules, ok := learn(now)
	if ok && !rules[0].match(g.streak[len(g.streak)-1]) {
		return
	}
	start := 0
	sizes := map[int64]bool{}
	drop := map[*answer]bool{}
	for _, a := range g.streak {
		if !ok || rules[0].match(a) {
			if start == 0 {
				start = a.seq
			}
			drop[a] = true
			sizes[a.size] = true
		}
	}
	// Workers finish out of order: answers asked for before the change can
	// arrive among the first ones after it, at most one from each other worker.
	late := g.threads - 1
	for i := len(g.hits) - 1; i >= 0; i-- {
		a := g.hits[i]
		if a.seq >= start {
			continue
		}
		between := start - a.seq - 1
		if between > late {
			break
		}
		if a.shape() == now[0].shape() && sizes[a.size] {
			late -= between
			drop[a], start = true, a.seq
		}
	}
	kept := g.hits[:0]
	for _, a := range g.hits {
		if !drop[a] {
			kept = append(kept, a)
		}
	}
	g.hits = kept
	g.stopped = &stopNote{after: start - 1, status: now[0].status, size: now[0].size}
	g.stop()
}

// report is what the filter did, for the result: a reader has to be able to
// see what was left out.
func (g *guard) report() map[string]any {
	rules := make([]map[string]any, 0, len(g.rules))
	for _, r := range g.rules {
		rules = append(rules, map[string]any{"status": r.status,
			"size": r.size, "by": r.kind, "excluded": r.String()})
	}
	return map[string]any{"rules": rules, "filtered": g.filtered,
		"probes": g.spent}
}

// left says what was filtered, for the summary line.
func (g *guard) left() string {
	if g.filtered == 0 {
		return ""
	}
	said := make([]string, 0, len(g.rules))
	for _, r := range g.rules {
		said = append(said, r.String())
	}
	return fmt.Sprintf(" — left out %d answer(s) that match its not-found "+
		"response (%s)", g.filtered, strings.Join(said, "; "))
}

// partly is the note for a run that stopped early.
func (g *guard) partly(total, kept int, what string) string {
	found := "nothing was found before that"
	if kept > 0 {
		found = fmt.Sprintf("the %d found before that were kept", kept)
	}
	return fmt.Sprintf("%safter %d of %d %s the site began giving every name "+
		"the same answer (status %d, %d bytes), as a WAF does, so the run "+
		"stopped; %s", partlyTestedMark, g.stopped.after, total, what,
		g.stopped.status, g.stopped.size, found)
}

// sweep is the gobuster plugin: its wordlist feeder and workers, this guard.
type sweep struct {
	name       string
	extensions []string
	*guard
}

func (s *sweep) Name() string { return s.name }

func (s *sweep) PreRun(context.Context, *libgobuster.Progress) error { return nil }

func (s *sweep) ProcessWord(ctx context.Context, word string,
	_ *libgobuster.Progress) (libgobuster.Result, error) {
	a, err := s.fetch(ctx, word)
	if ctx.Err() != nil {
		return nil, nil //nolint:nilerr // the run is over; nothing is wrong with the site
	}
	if err != nil {
		return nil, plainError(err)
	}
	s.observe(ctx, a)
	return nil, nil //nolint:nilnil // kept by the guard, not the channel
}

func (s *sweep) AdditionalWordsLen() int { return len(s.extensions) }

func (s *sweep) AdditionalWords(word string) []string {
	out := make([]string, 0, len(s.extensions))
	for _, e := range s.extensions {
		out = append(out, word+"."+e)
	}
	return out
}

func (s *sweep) AdditionalSuccessWords(string) []string { return nil }

func (s *sweep) GetConfigString() (string, error) { return "", nil }

// run works through the wordlist. It returns the size of the whole job and
// what went wrong along the way.
func (s *sweep) run(ctx context.Context, opts *libgobuster.Options) (int, []string, error) {
	ctx, s.stop = context.WithCancel(ctx)
	defer s.stop()
	g, err := libgobuster.NewGobuster(opts, s, libgobuster.NewLogger(false))
	if err != nil {
		return 0, nil, err
	}
	// Drained until gobuster closes them, a cancelled run included: the
	// channels are unbuffered, and a worker left holding one never returns.
	var errs []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for e := range g.Progress.ErrorChan {
			if len(errs) < 64 {
				errs = append(errs, e.Error())
			}
		}
	}()
	err = g.Run(ctx)
	<-done
	s.finish(ctx)
	return g.Progress.RequestsExpected(), errs, err
}

// plainError keeps gobuster's own words for the common failures.
func plainError(err error) error {
	switch {
	case errors.Is(err, io.EOF):
		return libgobuster.ErrEOF
	case os.IsTimeout(err):
		return libgobuster.ErrTimeout
	case errors.Is(err, syscall.ECONNREFUSED):
		return libgobuster.ErrConnectionRefused
	}
	return err
}

// siteClient sends a sweep's requests.
//
// Redirects are followed only on the host the task named, as httpx does by
// default: another host may be outside the engagement, and one request to it
// for every word is a lot of traffic to send to a stranger's login page. The
// redirect itself is then the answer. So it is after ten of them, which used
// to fail the task.
func siteClient(args map[string]any, follow bool) *http.Client {
	return &http.Client{
		Timeout: time.Duration(intArg(args, "timeout_s", 10)) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !follow || len(via) >= 10 ||
				!strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
		Transport: &siteTransport{
			modern: sweepTransport(args, false),
			legacy: sweepTransport(args, true),
		},
	}
}

// siteTransport speaks current TLS, and falls back to TLS 1.0 and 1.1 only for
// a site that has nothing newer. Such a site still has to be tested.
type siteTransport struct {
	modern, legacy *http.Transport
	old            atomic.Bool
}

func (t *siteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.old.Load() {
		return t.legacy.RoundTrip(req)
	}
	resp, err := t.modern.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "protocol version") {
		return resp, err
	}
	// A sweep sends no bodies, so the request can simply go again.
	resp, err = t.legacy.RoundTrip(req)
	if err == nil {
		t.old.Store(true)
	}
	return resp, err
}

func sweepTransport(args map[string]any, legacyTLS bool) *http.Transport {
	conf := &tls.Config{
		// Off unless the task asks, as in replay: certificates inside a
		// client's estate are routinely self-signed or expired, and for a
		// virtual host the name is wrong by design.
		InsecureSkipVerify: !boolArg(args, "verify_tls", false), //nolint:gosec // G402: the task's own switch
	}
	if legacyTLS {
		conf.MinVersion = tls.VersionTLS10 //nolint:gosec // G402: only for a target that speaks nothing newer
	}
	return &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100,
		TLSClientConfig:     conf,
	}
}

// ask sends one request and reduces the response.
func ask(ctx context.Context, cl *http.Client, args map[string]any,
	u neturl.URL, host string) (*answer, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = host
	req.Header.Set("User-Agent", userAgent(args))
	if c := str(args, "cookies"); c != "" {
		req.Header.Set("Cookie", c)
	}
	if user := str(args, "username"); user != "" {
		req.SetBasicAuth(user, str(args, "password"))
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	head, err := io.ReadAll(io.LimitReader(resp.Body, compareCap))
	if err != nil {
		return nil, err
	}
	// The rest is counted and not kept; reading it also frees the connection.
	rest, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		return nil, err
	}
	a := &answer{status: resp.StatusCode, header: resp.Header,
		size: int64(len(head)) + rest, body: string(head), cut: rest > 0}
	if loc, err := resp.Location(); err == nil && resp.StatusCode/100 == 3 {
		a.target = loc.String()
	} else if at := resp.Request.URL; strings.TrimRight(at.Path, "/") !=
		strings.TrimRight(u.Path, "/") || at.RawQuery != u.RawQuery {
		a.target, a.followed = at.String(), true
	}
	return a, nil
}

// commonExtensions are the ones a wordlist's own entries use most, for a run
// that was not given any: servers often hand `.php` to something else.
func commonExtensions(path string, most int) []string {
	f, err := os.Open(path) // #nosec G304 -- the wordlist this task runs
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	count := map[string]int{}
	sc := bufio.NewScanner(f)
	for n := 0; n < 50000 && sc.Scan(); n++ {
		w := strings.TrimSpace(sc.Text())
		if i := strings.LastIndexByte(w, '.'); i > 0 && len(w)-i <= 6 &&
			!strings.ContainsRune(w[i:], '/') {
			count[w[i+1:]]++
		}
	}
	var out []string
	for e, n := range count {
		if n >= 5 && e != "" {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if count[out[i]] != count[out[j]] {
			return count[out[i]] > count[out[j]]
		}
		return out[i] < out[j]
	})
	return out[:min(most, len(out))]
}
