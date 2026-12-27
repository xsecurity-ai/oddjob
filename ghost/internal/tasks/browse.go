package tasks

// browse: one short script of steps in a fresh headless Chromium.
//
// The steps are data. There is no step that runs a script, opens a file or
// keeps a download. The browser may talk to one origin only, held by the same
// two gates as xss.go: a proxy on loopback that dials nothing else, and a gate
// on the tab. A script with no step that acts on the page may only read, so
// there the gate also refuses everything but GET and HEAD.
//
// Nothing here signs in: no step types into a password or code field, and a
// request that carries one is not sent.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	neturl "net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/input"
	cdplog "github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	cdppage "github.com/chromedp/cdproto/page"
	cdpruntime "github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"

	"github.com/xsecurity-ai/oddjob/ghost/internal/livedriver"
	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

const (
	browseTimeout     = 120 * time.Second
	browseMaxSteps    = 25
	browseMaxShots    = 3
	browseMaxRequests = 150
	browseMaxListed   = 200
	browseMaxSaved    = 60
	browseBodyCap     = 256 << 10
	browseBodyBudget  = 6 << 20
	browseTextCap     = 20 << 10
	browseStepText    = 40 << 10 // all steps together
	browseNavTimeout  = 60 * time.Second
	browseIdleMax     = 10 * time.Second
	browseFindMax     = 10 * time.Second
	browseWaitMax     = 30 * time.Second
)

// browseLoopback lets a test use a server on this machine.
var browseLoopback bool

// browseKeys are the keys a script may press. Named keys only: text goes
// through `type`, which looks at the field first.
var browseKeys = map[string]string{
	"Enter": kb.Enter, "Tab": kb.Tab, "Escape": kb.Escape, "Space": " ",
	"Backspace": kb.Backspace, "Delete": kb.Delete, "ArrowUp": kb.ArrowUp,
	"ArrowDown": kb.ArrowDown, "ArrowLeft": kb.ArrowLeft, "ArrowRight": kb.ArrowRight,
	"Home": kb.Home, "End": kb.End, "PageUp": kb.PageUp, "PageDown": kb.PageDown,
}

type browseStep struct {
	Action    string `json:"action"`
	URL       string `json:"url,omitempty"`
	Selector  string `json:"selector,omitempty"`
	Value     string `json:"value,omitempty"`
	Text      string `json:"text,omitempty"`
	Key       string `json:"key,omitempty"`
	TimeoutMs int    `json:"timeout_ms,omitempty"`
}

func (s browseStep) acts() bool {
	switch s.Action {
	case "click", "type", "select", "press":
		return true
	}
	return false
}

type browseStepResult struct {
	Action     string          `json:"action"`
	Selector   string          `json:"selector,omitempty"`
	OK         bool            `json:"ok"`
	Error      string          `json:"error,omitempty"`
	Note       string          `json:"note,omitempty"`
	URL        string          `json:"url,omitempty"`
	Title      string          `json:"title,omitempty"`
	Status     int             `json:"status,omitempty"`
	Text       string          `json:"text,omitempty"`
	Clipped    bool            `json:"clipped,omitempty"`
	Links      json.RawMessage `json:"links,omitempty"`
	Forms      json.RawMessage `json:"forms,omitempty"`
	Screenshot int             `json:"screenshot,omitempty"` // 1-based
}

type browseRequest struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	Type    string `json:"type,omitempty"`
	Status  int    `json:"status,omitempty"`
	Error   string `json:"error,omitempty"`
	Blocked string `json:"blocked,omitempty"`
}

// browseExchange is one request and its answer, as text.
type browseExchange struct {
	Method    string `json:"method"`
	URL       string `json:"url"`
	Type      string `json:"type"`
	Status    int    `json:"status"`
	Request   string `json:"request"`
	Response  string `json:"response"`
	Truncated bool   `json:"truncated,omitempty"`
}

type browseShot struct {
	shot
	Step int `json:"step"`
}

type browseDoc struct {
	URL       string             `json:"url"`
	ReadOnly  bool               `json:"read_only"`
	Steps     []browseStepResult `json:"steps"`
	Stopped   string             `json:"stopped,omitempty"`
	FinalURL  string             `json:"final_url,omitempty"`
	Title     string             `json:"title,omitempty"`
	Status    int                `json:"status,omitempty"`
	Text      string             `json:"text,omitempty"`
	Clipped   bool               `json:"clipped,omitempty"`
	Outline   json.RawMessage    `json:"outline,omitempty"`
	Console   []string           `json:"console,omitempty"`
	Dialogs   []string           `json:"dialogs,omitempty"`
	Notes     []string           `json:"notes,omitempty"`
	Requests  []browseRequest    `json:"requests"`
	Unlisted  int                `json:"requests_not_listed,omitempty"`
	Exchanges []browseExchange   `json:"exchanges"`
	Shots     []browseShot       `json:"screenshots,omitempty"`
}

// browseScript reads and checks the steps. The server checked them too.
func browseScript(args map[string]any) (*neturl.URL, []browseStep, error) {
	start := str(args, "dest_url")
	if !webURL(start) {
		return nil, nil, errors.New("`dest_url` has to be a full http or https URL")
	}
	u, err := neturl.Parse(start)
	if err != nil || u.User != nil {
		return nil, nil, errors.New("`dest_url` cannot be used: it does not parse, or it holds a login")
	}
	raw, err := json.Marshal(args["steps"])
	if err != nil {
		return nil, nil, err
	}
	var steps []browseStep
	if args["steps"] != nil {
		if err := json.Unmarshal(raw, &steps); err != nil {
			return nil, nil, errors.New("`steps` is not a list of steps")
		}
	}
	if len(steps) > browseMaxSteps {
		return nil, nil, fmt.Errorf("%d steps, and at most %d may run", len(steps), browseMaxSteps)
	}
	origin, shots := livedriver.OriginKey(start), 0
	for i, s := range steps {
		bad := ""
		switch s.Action {
		case "goto":
			to, err := neturl.Parse(s.URL)
			if err != nil || !webURL(s.URL) || to.User != nil {
				bad = "needs a full http or https `url` without a login"
			} else if livedriver.OriginKey(s.URL) != origin {
				bad = "leaves " + origin + ". One script stays on one scheme, host and port"
			}
		case "click":
			if s.Selector == "" {
				bad = "needs a `selector`"
			}
		case "type", "select":
			if s.Selector == "" {
				bad = "needs a `selector`"
			} else if len(s.Value) > 4000 {
				bad = "has a `value` over 4,000 characters"
			}
		case "press":
			if browseKeys[s.Key] == "" {
				bad = "needs a `key` from the list of named keys"
			}
		case "wait_for":
			if (s.Selector == "") == (s.Text == "") {
				bad = "needs a `selector` or a `text`, not both"
			}
		case "read", "links", "forms":
		case "screenshot":
			if shots++; shots > browseMaxShots {
				bad = fmt.Sprintf("is one too many: at most %d", browseMaxShots)
			}
		default:
			bad = "is not a step this Ghost knows"
		}
		if bad != "" {
			return nil, nil, fmt.Errorf("step %d (%s) %s", i+1, trunc(s.Action, 20), bad)
		}
	}
	return u, steps, nil
}

// browseDialCheck refuses an address no task may reach: this host, link-local
// (cloud metadata), multicast. A private address is a normal target.
func browseDialCheck(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	host, _, _ = strings.Cut(host, "%")
	ip := net.ParseIP(host)
	if v4, v6 := allowedAddresses([]net.IP{ip}, browseLoopback); ip == nil || len(v4)+len(v6) == 0 {
		return fmt.Errorf("%s is not an address a task may reach", host)
	}
	return nil
}

func runBrowse(ctx context.Context, args map[string]any, _ string) Result {
	u, steps, err := browseScript(args)
	if err != nil {
		return failed("browse: %v", err)
	}
	if err := directOnly(u); err != nil {
		return failed("browse: %v", err)
	}
	exe, _ := browserPath(nil)
	if exe == "" {
		return failed("browse: no browser on this host (tried %s)", strings.Join(browserNames, ", "))
	}
	r := &browseRun{
		origin: livedriver.OriginKey(u.String()), pace: newPacer(args),
		readOnly: !slices.ContainsFunc(steps, browseStep.acts),
		blocked:  map[string]string{}, live: map[network.RequestID]*browseHop{},
		extra: map[network.RequestID][]network.Headers{}, bodies: browseBodyBudget,
		stepText: browseStepText, queue: make(chan *fetch.EventRequestPaused, 1000),
	}
	r.doc = browseDoc{URL: u.String(), ReadOnly: r.readOnly, Requests: []browseRequest{}, Exchanges: []browseExchange{}}
	if err := r.run(ctx, exe, userAgent(args), u.String(), steps); err != nil {
		return failed("browse: %s", trimErr(err))
	}
	done := 0
	for _, s := range r.doc.Steps {
		if s.OK {
			done++
		}
	}
	res := Result{Status: "done", Output: recon.JSON(r.doc),
		Summary: fmt.Sprintf("browse: %d of %d step(s), %d request(s), %d screenshot(s)",
			done, len(r.doc.Steps), r.asked, len(r.doc.Shots))}
	if r.doc.Stopped != "" {
		res.Summary += "; stopped: " + trunc(r.doc.Stopped, 200)
	}
	return res
}

// browseHop is one request on the wire. A redirect is a hop of its own.
type browseHop struct {
	id      network.RequestID
	n       int // which hop of its request
	method  string
	url     string
	kind    network.ResourceType
	headers network.Headers
	body    string
	resp    *network.Response
}

type browseRun struct {
	origin   string
	readOnly bool
	pace     *pacer
	tab      context.Context
	frame    cdp.FrameID
	queue    chan *fetch.EventRequestPaused
	stepText int

	mu       sync.Mutex
	doc      browseDoc
	asked    int
	waiting  int // held by the gate
	blocked  map[string]string
	refused  string // why the last page load was refused
	live     map[network.RequestID]*browseHop
	extra    map[network.RequestID][]network.Headers
	hops     map[network.RequestID]int
	finished []*browseHop
	texts    map[*browseHop]string
	bodies   int
	status   int
	reading  sync.WaitGroup
	closing  sync.WaitGroup // windows being closed
	leaving  bool
}

func (r *browseRun) run(parent context.Context, exe, ua, start string, steps []browseStep) error {
	// Not canceled with the task: the tab is closed first, with its gate on.
	base := context.WithoutCancel(parent)
	proxy, stopProxy, err := livedriver.ScopedProxyChecked(base, r.origin, browseDialCheck)
	if err != nil {
		return err
	}
	defer stopProxy()
	alloc, stopAlloc := chromedp.NewExecAllocator(base, browseFlags(exe, ua, proxy)...)
	defer stopAlloc()
	tab, detach := chromedp.NewContext(alloc)
	defer closeTab(tab, detach)
	if err := chromedp.Run(tab); err != nil {
		return fmt.Errorf("the browser would not start: %w", err)
	}
	ctx, cancel := context.WithTimeout(tab, browseTimeout)
	defer cancel()
	defer context.AfterFunc(parent, cancel)()
	r.tab = ctx
	r.hops, r.texts = map[network.RequestID]int{}, map[*browseHop]string{}
	chromedp.ListenTarget(ctx, r.event)
	defer func() {
		r.mu.Lock()
		r.leaving = true
		r.mu.Unlock()
		cancel()
		r.closing.Wait()
	}()
	r.closeOthers(ctx, tab)
	go r.gate(ctx)
	if err := chromedp.Run(ctx, r.prepare()...); err != nil {
		return fmt.Errorf("the browser could not be confined, so nothing was sent: %w", err)
	}

	all := append([]browseStep{{Action: "goto", URL: start}}, steps...)
	for i, s := range all {
		res := browseStepResult{Action: s.Action, Selector: s.Selector}
		err := r.step(ctx, i, s, &res)
		if err == nil {
			err = ctx.Err()
		}
		res.OK = err == nil
		if err != nil {
			res.Error = r.why(ctx, err)
		}
		r.where(&res)
		r.doc.Steps = append(r.doc.Steps, res)
		if err != nil {
			r.doc.Stopped = fmt.Sprintf("step %d (%s): %s", i, s.Action, res.Error)
			if left := len(all) - i - 1; left > 0 {
				r.doc.Stopped += fmt.Sprintf(". %d step(s) did not run", left)
			}
			break
		}
	}
	r.finish(tab)
	return parent.Err()
}

func browseFlags(exe, ua, proxy string) []chromedp.ExecAllocatorOption {
	// The reasons for each of these are in screenshot.go and xss.go.
	return append(chromedp.DefaultExecAllocatorOptions[:len(chromedp.DefaultExecAllocatorOptions):len(chromedp.DefaultExecAllocatorOptions)],
		chromedp.ExecPath(exe), chromedp.UserAgent(ua), chromedp.NoSandbox,
		chromedp.Flag("disable-dev-shm-usage", true), chromedp.DisableGPU,
		chromedp.IgnoreCertErrors, chromedp.WSURLReadTimeout(90*time.Second),
		chromedp.WindowSize(1280, 800),
		chromedp.ProxyServer(proxy), chromedp.Flag("proxy-bypass-list", "<-loopback>"),
		chromedp.Flag("disable-quic", true), chromedp.Flag("disable-http2", true),
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("host-resolver-rules", "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"),
		chromedp.Flag("disable-popup-blocking", false),
		// A frame in a process of its own, sandboxed or the error page of a
		// blocked one, would have no gate: it stays paused and so does the page.
		chromedp.Flag("disable-features", "site-per-process,IsolateSandboxedIframes,IsolateSubframeErrorPages,Translate,BlinkGenPropertyTrees"))
}

func (r *browseRun) prepare() []chromedp.Action {
	return []chromedp.Action{
		// Anything the page opens beside this tab starts paused, and stays so.
		target.SetAutoAttach(true, true).WithFlatten(true),
		chromedp.ActionFunc(func(ctx context.Context) error {
			b := cdp.WithExecutor(ctx, chromedp.FromContext(ctx).Browser)
			if err := target.SetAutoAttach(true, true).WithFlatten(true).Do(b); err != nil {
				return err
			}
			return browser.SetDownloadBehavior(browser.SetDownloadBehaviorBehaviorDeny).Do(b)
		}),
		network.Enable(), network.SetBypassServiceWorker(true), fetch.Enable(),
		cdpruntime.Enable(), cdplog.Enable(),
		cdppage.SetInterceptFileChooserDialog(true),
		emulation.SetFocusEmulationEnabled(true),
		chromedp.EmulateViewport(1280, 800),
		chromedp.ActionFunc(func(ctx context.Context) error {
			if _, err := cdppage.AddScriptToEvaluateOnNewDocument(noNetwork).Do(ctx); err != nil {
				return err
			}
			tree, err := cdppage.GetFrameTree().Do(ctx)
			if err == nil {
				r.frame = tree.Frame.ID
			}
			return err
		}),
	}
}

// closeOthers closes every window that is not the script's own.
func (r *browseRun) closeOthers(ctx, tab context.Context) {
	c := chromedp.FromContext(ctx)
	own := c.Target.TargetID
	chromedp.ListenBrowser(ctx, func(ev any) {
		e, ok := ev.(*target.EventAttachedToTarget)
		if !ok || e.TargetInfo.TargetID == own || e.TargetInfo.Type != "page" {
			return
		}
		r.note("the page opened another window, which was closed. Use goto for its address")
		r.mu.Lock()
		defer r.mu.Unlock()
		if !r.leaving {
			r.closing.Add(1)
			go r.closeWindow(tab, e.TargetInfo.TargetID)
		}
	})
}

// closeWindow closes a window that is still paused. It has to be let go to
// close, behind a gate that refuses everything, and the page that opened it
// waits until it is.
func (r *browseRun) closeWindow(tab context.Context, id target.ID) {
	defer r.closing.Done()
	win, detach := chromedp.NewContext(tab, chromedp.WithTargetID(id))
	defer closeTab(win, detach)
	chromedp.ListenTarget(win, func(ev any) {
		if e, ok := ev.(*fetch.EventRequestPaused); ok {
			go func() {
				_ = chromedp.Run(win, fetch.FailRequest(e.RequestID, network.ErrorReasonBlockedByClient))
			}()
		}
	})
	ctx, cancel := context.WithTimeout(win, 10*time.Second)
	defer cancel()
	defer context.AfterFunc(r.tab, cancel)()
	_ = chromedp.Run(ctx, fetch.Enable(), cdpruntime.RunIfWaitingForDebugger())
}

func (r *browseRun) note(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.doc.Notes) < 20 && !slices.Contains(r.doc.Notes, s) {
		r.doc.Notes = append(r.doc.Notes, s)
	}
}

// ------------------------------------------------------------------ requests

// gate lets requests out one at a time, at the project's rate.
func (r *browseRun) gate(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-r.queue:
			why := r.refuse(e)
			if why == "" && r.pace.wait(ctx) != nil {
				return
			}
			r.mu.Lock()
			r.waiting--
			if why == "" {
				r.asked++
			} else {
				if e.NetworkID == "" {
					r.list(browseRequest{Method: e.Request.Method, URL: e.Request.URL,
						Type: string(e.ResourceType), Blocked: why})
				}
				r.blocked[string(e.NetworkID)+" "+e.Request.URL] = why
				if e.ResourceType == network.ResourceTypeDocument && e.FrameID == r.frame {
					r.refused = trunc(e.Request.URL, 300) + " was not opened: " + why
				}
			}
			r.mu.Unlock()
			if why == "" {
				_ = chromedp.Run(ctx, fetch.ContinueRequest(e.RequestID))
			} else {
				_ = chromedp.Run(ctx, fetch.FailRequest(e.RequestID, network.ErrorReasonBlockedByClient))
			}
		}
	}
}

// refuse says why a request may not go out, or "".
func (r *browseRun) refuse(e *fetch.EventRequestPaused) string {
	if livedriver.OriginKey(e.Request.URL) != r.origin {
		return "outside " + r.origin
	}
	if r.readOnly && e.Request.Method != http.MethodGet && e.Request.Method != http.MethodHead {
		return "this script only reads, and " + e.Request.Method + " can change something"
	}
	if why := signsIn(e.Request); why != "" {
		return why
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.asked >= browseMaxRequests {
		return fmt.Sprintf("the script already sent %d requests", browseMaxRequests)
	}
	return ""
}

var (
	browseField = regexp.MustCompile(`([A-Za-z_][\w.$:\[\]-]{0,80})\\*["']?\s*[:=]`)
	browsePart  = regexp.MustCompile(`(?i)\bname="([^"\r\n]{1,80})"`)
	browseTag   = regexp.MustCompile(`<(?:\w+:)?(\w{1,80})[\s>]`)
	notLetters  = regexp.MustCompile(`[^a-z]`)
	secretEnds  = []string{"password", "passwd", "pwd", "passphrase", "passcode", "pincode", "otp",
		"verificationcode", "securitycode", "mfacode", "authcode", "logincode", "smscode"}
)

// secretField reports whether a request field holds a password or a code.
// The names are those of backend/app/loginguess.py, without the ones that
// often mean something else in a request, such as `code`.
func secretField(name string) bool {
	name = strings.TrimRight(name, "]")
	if i := strings.LastIndexAny(name, ".$:["); i >= 0 {
		name = name[i+1:]
	}
	name = notLetters.ReplaceAllString(strings.ToLower(name), "")
	if slices.Contains([]string{"pass", "pw", "psw", "pin", "mfa"}, name) {
		return true
	}
	return slices.ContainsFunc(secretEnds, func(end string) bool { return strings.HasSuffix(name, end) })
}

// signsIn says why a request is a login attempt, or "".
func signsIn(q *network.Request) string {
	for name := range q.Headers {
		if n := strings.ToLower(name); n == "authorization" || n == "proxy-authorization" {
			if v := strings.ToLower(fmt.Sprint(q.Headers[name])); strings.HasPrefix(strings.TrimSpace(v), "basic") {
				return "it carries a login"
			}
		}
	}
	const why = "it carries a password or a one-time code, and a script may not sign in"
	u, err := neturl.Parse(q.URL)
	if err != nil {
		return "its address does not parse"
	}
	for name := range u.Query() {
		if secretField(name) {
			return why
		}
	}
	body, ok := postData(q)
	if !ok {
		return "its body could not be read, so it could not be checked"
	}
	if form, err := neturl.ParseQuery(body); err == nil {
		for name := range form {
			if secretField(name) {
				return why
			}
		}
	}
	for _, re := range []*regexp.Regexp{browseField, browsePart, browseTag} {
		for _, m := range re.FindAllStringSubmatch(body, -1) {
			if secretField(m[1]) {
				return why
			}
		}
	}
	return ""
}

func postData(q *network.Request) (string, bool) {
	if !q.HasPostData {
		return "", true
	}
	var b strings.Builder
	for _, e := range q.PostDataEntries {
		part, err := base64.StdEncoding.DecodeString(e.Bytes)
		if err != nil || len(part) == 0 {
			return "", false
		}
		b.Write(part)
	}
	return b.String(), b.Len() > 0
}

func (r *browseRun) list(q browseRequest) {
	q.URL = trunc(q.URL, 2000)
	if len(r.doc.Requests) >= browseMaxListed {
		r.doc.Unlisted++
		return
	}
	r.doc.Requests = append(r.doc.Requests, q)
}

func (r *browseRun) event(ev any) {
	switch e := ev.(type) {
	case *fetch.EventRequestPaused:
		r.mu.Lock()
		r.waiting++
		r.mu.Unlock()
		select {
		case r.queue <- e:
		default:
			// Left paused: it never goes out.
		}
	case *network.EventRequestWillBeSent:
		r.sent(e)
	case *network.EventResponseReceivedExtraInfo:
		r.mu.Lock()
		r.extra[e.RequestID] = append(r.extra[e.RequestID], e.Headers)
		r.mu.Unlock()
	case *network.EventResponseReceived:
		r.mu.Lock()
		if h := r.live[e.RequestID]; h != nil {
			h.resp, h.kind = e.Response, e.Type
		}
		if e.Type == network.ResourceTypeDocument && e.FrameID == r.frame && e.Response != nil {
			r.status = int(e.Response.Status)
		}
		r.mu.Unlock()
	case *network.EventLoadingFinished:
		r.ended(e.RequestID, "", true)
	case *network.EventLoadingFailed:
		r.ended(e.RequestID, e.ErrorText, false)
	case *cdppage.EventJavascriptDialogOpening:
		r.mu.Lock()
		if len(r.doc.Dialogs) < 20 {
			r.doc.Dialogs = append(r.doc.Dialogs, string(e.Type)+": "+clip(e.Message, 300))
		}
		r.mu.Unlock()
		go func() { _ = chromedp.Run(r.tab, cdppage.HandleJavaScriptDialog(false)) }()
	case *cdpruntime.EventExceptionThrown:
		if d := e.ExceptionDetails; d != nil {
			text := d.Text
			if d.Exception != nil && d.Exception.Description != "" {
				text += " " + d.Exception.Description
			}
			r.console(text)
		}
	case *cdpruntime.EventConsoleAPICalled:
		if e.Type != cdpruntime.APITypeError {
			return
		}
		var parts []string
		for _, a := range e.Args {
			if a.Description != "" {
				parts = append(parts, a.Description)
			} else {
				parts = append(parts, strings.Trim(string(a.Value), `"`))
			}
		}
		r.console(strings.Join(parts, " "))
	case *cdplog.EventEntryAdded:
		if e.Entry != nil && e.Entry.Level == cdplog.LevelError {
			r.console(e.Entry.Text + " " + e.Entry.URL)
		}
	}
}

func (r *browseRun) console(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s = clip(strings.TrimSpace(s), 400); len(r.doc.Console) < 30 && s != "" {
		r.doc.Console = append(r.doc.Console, s)
	}
}

func (r *browseRun) sent(e *network.EventRequestWillBeSent) {
	if !webURL(e.Request.URL) {
		return // data: and blob: never leave the browser
	}
	body, _ := postData(e.Request)
	r.mu.Lock()
	defer r.mu.Unlock()
	if was := r.live[e.RequestID]; was != nil && e.RedirectResponse != nil {
		was.resp = e.RedirectResponse
		r.file(was, "")
		r.hops[e.RequestID]++
	}
	r.live[e.RequestID] = &browseHop{id: e.RequestID, n: r.hops[e.RequestID], method: e.Request.Method,
		url: e.Request.URL, kind: e.Type, headers: e.Request.Headers, body: body}
}

// file lists a hop that has ended. The caller holds the lock.
func (r *browseRun) file(h *browseHop, failure string) {
	q := browseRequest{Method: h.method, URL: h.url, Type: string(h.kind)}
	if why := r.blocked[string(h.id)+" "+h.url]; why != "" {
		q.Blocked = why
		r.list(q)
		return
	}
	if h.resp != nil {
		q.Status = int(h.resp.Status)
		r.finished = append(r.finished, h)
	}
	q.Error = failure
	r.list(q)
}

func (r *browseRun) ended(id network.RequestID, failure string, ok bool) {
	r.mu.Lock()
	h := r.live[id]
	if h == nil {
		r.mu.Unlock()
		return
	}
	delete(r.live, id)
	r.file(h, failure)
	want := ok && h.resp != nil && readable(h.resp.MimeType) && r.bodies > 0
	if want {
		r.reading.Add(1)
	}
	r.mu.Unlock()
	if !want {
		return
	}
	// Now, while the browser still has it: the next page drops it.
	go func() {
		defer r.reading.Done()
		var body []byte
		if chromedp.Run(r.tab, chromedp.ActionFunc(func(ctx context.Context) (err error) {
			body, err = network.GetResponseBody(id).Do(ctx)
			return err
		})) != nil {
			return
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		text := string(body[:min(len(body), browseBodyCap+1, max(r.bodies, 0))])
		r.bodies -= len(text)
		r.texts[h] = text
	}()
}

// readable is whether a body is text worth keeping.
func readable(mime string) bool {
	m := strings.ToLower(mime)
	return strings.HasPrefix(m, "text/") || strings.Contains(m, "json") || strings.Contains(m, "xml") ||
		strings.Contains(m, "javascript") || strings.Contains(m, "x-www-form-urlencoded")
}

// exchanges writes the finished requests as text: pages and calls first, then
// what they load.
func (r *browseRun) exchanges() {
	rank := func(h *browseHop) int {
		switch h.kind {
		case network.ResourceTypeDocument, network.ResourceTypeXHR, network.ResourceTypeFetch:
			return 0
		case network.ResourceTypeImage, network.ResourceTypeFont, network.ResourceTypeMedia:
			return 2
		}
		return 1
	}
	slices.SortStableFunc(r.finished, func(a, b *browseHop) int { return rank(a) - rank(b) })
	for _, h := range r.finished {
		if len(r.doc.Exchanges) >= browseMaxSaved || rank(h) == 2 {
			break
		}
		u, err := neturl.Parse(h.url)
		if err != nil {
			continue
		}
		var q, a strings.Builder
		fmt.Fprintf(&q, "%s %s HTTP/1.1\r\nHost: %s\r\n", h.method, u.RequestURI(), u.Host)
		writeHeaders(&q, h.headers)
		q.WriteString("\r\n" + trunc(h.body, browseBodyCap))
		// The headers as they arrived, which is where Set-Cookie is.
		headers := h.resp.Headers
		if seen := r.extra[h.id]; h.n < len(seen) {
			headers = seen[h.n]
		}
		fmt.Fprintf(&a, "HTTP/1.1 %d %s\r\n", h.resp.Status, h.resp.StatusText)
		writeHeaders(&a, headers)
		body, got := r.texts[h]
		cut := len(body) > browseBodyCap || (!got && readable(h.resp.MimeType) && h.resp.Status/100 != 3)
		a.WriteString("\r\n" + clip(body, browseBodyCap))
		r.doc.Exchanges = append(r.doc.Exchanges, browseExchange{Method: h.method, URL: h.url,
			Type: string(h.kind), Status: int(h.resp.Status), Request: q.String(), Response: a.String(), Truncated: cut})
	}
}

func writeHeaders(b *strings.Builder, headers network.Headers) {
	names := make([]string, 0, len(headers))
	for n := range headers {
		if !strings.HasPrefix(n, ":") && !strings.EqualFold(n, "host") {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	for _, n := range names {
		for _, v := range strings.Split(fmt.Sprint(headers[n]), "\n") {
			fmt.Fprintf(b, "%s: %s\r\n", n, strings.TrimSpace(v))
		}
	}
}

// ---------------------------------------------------------------------- page

// eval runs one of the expressions below in a world of its own, where the
// page's changes to built-in functions are not seen. Each returns a JSON text.
func (r *browseRun) eval(ctx context.Context, expr string, out any) error {
	var last error
	for range 20 {
		var text string
		last = chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
			world, err := cdppage.CreateIsolatedWorld(r.frame).WithWorldName("oddjob").Do(ctx)
			if err != nil {
				return err
			}
			v, ex, err := cdpruntime.Evaluate(expr).WithContextID(world).WithReturnByValue(true).Do(ctx)
			if err != nil {
				return err
			}
			if ex != nil {
				return ex
			}
			return json.Unmarshal(v.Value, &text)
		}))
		if last == nil {
			return json.Unmarshal([]byte(text), out)
		}
		// The page was replaced under the call.
		if sleepCtx(ctx, 100*time.Millisecond) != nil {
			break
		}
	}
	return last
}

// browseJS is what every expression starts with. `find` returns the element a
// selector names, or a reason. `text=Save` names a control by its exact text.
const browseJS = `
const selectorFor = ` + livedriver.SelectorJS + `;
const CONTROLS = 'a[href],button,input:not([type=hidden]),select,textarea,summary,[role=button],[role=link],[role=tab],[role=menuitem],[role=checkbox],[role=option],[onclick],[contenteditable=""],[contenteditable=true]';
const squash = (s) => String(s || '').replace(/\s+/g, ' ').trim();
const visible = (el) => {
  const r = el.getBoundingClientRect(), s = getComputedStyle(el);
  return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
};
const label = (el) => {
  const t = (el.getAttribute('type') || '').toLowerCase();
  if (el.tagName === 'INPUT') {
    if (['submit', 'button', 'reset'].includes(t)) return squash(el.value);
    const l = el.labels && el.labels[0];
    return squash((l && l.innerText) || el.getAttribute('aria-label') || el.placeholder);
  }
  if (el.tagName === 'SELECT' || el.tagName === 'TEXTAREA') {
    const l = el.labels && el.labels[0];
    return squash((l && l.innerText) || el.getAttribute('aria-label') || el.placeholder);
  }
  return squash(el.innerText || el.getAttribute('aria-label') || el.title);
};
const byText = (t) => [...document.querySelectorAll(CONTROLS)].filter((e) => visible(e) && label(e) === t);
const find = (sel) => {
  if (sel.startsWith('text=')) {
    const all = byText(squash(sel.slice(5)));
    if (all.length === 1) return [all[0], ''];
    return [null, all.length ? all.length + ' controls have that text' : 'no control has that text'];
  }
  let all;
  try { all = [...document.querySelectorAll(sel)]; } catch (e) { return [null, 'not a valid CSS selector']; }
  const el = all.find(visible) || all[0];
  return el ? [el, ''] : [null, 'nothing on the page matches it'];
};
const nameOf = (el) => {
  let s = selectorFor(el)[0];
  if (s) return s;
  const href = el.tagName === 'A' && el.getAttribute('href');
  if (href && href.length <= 200) {
    s = 'a[href="' + href.replace(/["\\]/g, '\\$&') + '"]';
    try { if (document.querySelectorAll(s).length === 1) return s; } catch (e) {}
  }
  const t = label(el);
  return t && t.length <= 80 && byText(t).length === 1 ? 'text=' + t : '';
};
const isSecret = (el) => {
  const type = (el.getAttribute('type') || '').toLowerCase();
  const auto = (el.getAttribute('autocomplete') || '').toLowerCase();
  if (type === 'password' || /password|one-time-code/.test(auto)) return true;
  if (!/^(INPUT|TEXTAREA)$/.test(el.tagName)) return false;
  return [el.name, el.id, el.getAttribute('aria-label'), el.placeholder, el.labels && el.labels[0] && el.labels[0].innerText]
    .some((v) => { const n = String(v || '').toLowerCase().replace(/[^a-z]/g, '');
      return /^(pass|pw|psw|pin|code|mfa|secret|community)$/.test(n) ||
        /(password|passwd|pwd|passphrase|passcode|pincode|otp|verificationcode|securitycode|mfacode|authcode|logincode|smscode|communitystring)$/.test(n); });
};
`

func browseCall(body string, arg any) string {
	a, _ := json.Marshal(arg)
	return "(() => {" + browseJS + "const arg = " + string(a) + "; return JSON.stringify((() => {" + body + "})()); })()"
}

const (
	jsPoint = `
const [el, why] = find(arg); if (!el) return {why};
if (!visible(el)) return {why: 'it is not visible'};
if (el.disabled) return {why: 'it is disabled'};
if (el.tagName === 'INPUT' && el.type === 'file') return {why: 'a file cannot be chosen'};
// A new window would be closed, so a link opens here.
const holder = el.closest('[target]') || (el.form && el.form.target ? el.form : null);
if (holder && holder.target !== '_self') holder.target = '_self';
if (el.getAttribute('formtarget')) el.setAttribute('formtarget', '_self');
el.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});
const box = [...el.getClientRects()].find((r) => r.width > 0 && r.height > 0) || el.getBoundingClientRect();
const x = box.left + box.width / 2, y = box.top + box.height / 2;
const top = document.elementFromPoint(x, y);
if (!top) return {why: 'it is outside the window'};
if (top !== el && !el.contains(top) && !top.contains(el) && !(top.closest('label') && top.closest('label').control === el))
  return {why: 'another element covers it: ' + (nameOf(top) || top.tagName.toLowerCase())};
return {x, y};`
	jsFocus = `
const [el, why] = find(arg); if (!el) return {why};
if (isSecret(el)) return {why: 'it is a password or one-time code field, and a script may not sign in', final: true};
if (!visible(el)) return {why: 'it is not visible'};
if (el.disabled || el.readOnly) return {why: 'it cannot be edited'};
const kind = (el.getAttribute('type') || 'text').toLowerCase();
const field = el.tagName === 'TEXTAREA' || el.isContentEditable || (el.tagName === 'INPUT' &&
  !['checkbox', 'radio', 'file', 'submit', 'button', 'reset', 'image', 'range', 'color', 'hidden'].includes(kind));
if (!field) return {why: 'it is not a text field', final: true};
el.scrollIntoView({block: 'center', behavior: 'instant'});
el.focus();
if (document.activeElement !== el) return {why: 'it does not take the focus'};
if (isSecret(el)) return {why: 'it became a password field', final: true};
if (el.select) el.select(); else getSelection().selectAllChildren(el);
return {};`
	// A date or a time has no text to insert.
	jsPicker = `
const [el, why] = find(arg.selector); if (!el) return {why};
if (!['date', 'time', 'month', 'week', 'datetime-local'].includes((el.type || '').toLowerCase())) return {no: true};
el.value = arg.value;
if (el.value !== arg.value) return {why: 'the field does not accept that value', final: true};
for (const t of ['input', 'change']) el.dispatchEvent(new Event(t, {bubbles: true}));
return {};`
	jsSelect = `
const [el, why] = find(arg.selector); if (!el) return {why};
if (el.tagName !== 'SELECT') return {why: 'it is not a list', final: true};
if (el.disabled) return {why: 'it is disabled'};
const o = [...el.options].find((o) => o.value === arg.value) || [...el.options].find((o) => squash(o.text) === squash(arg.value));
if (!o) return {why: 'it has no such option. It has: ' + [...el.options].slice(0, 20).map((o) => o.value).join(', ')};
o.selected = true;
for (const t of ['input', 'change']) el.dispatchEvent(new Event(t, {bubbles: true}));
return {};`
	jsPresent = `
if (arg.text) return {ok: squash(document.body && document.body.innerText).includes(squash(arg.text))};
const [el] = find(arg.selector); return {ok: !!el && visible(el)};`
	jsText = `
let el = document.body, why = 'the page has no body';
if (arg) [el, why] = find(arg);
return el ? {text: String(el.innerText === undefined ? el.textContent : el.innerText).slice(0, 200000)} : {why};`
	jsLinks = `
const out = [], seen = new Set();
for (const a of document.querySelectorAll('a[href],area[href]')) {
  const href = String(a.href).slice(0, 1000);
  if (seen.has(href) || out.length >= 200) continue;
  seen.add(href); out.push({text: label(a).slice(0, 120), url: href, selector: nameOf(a)});
}
return out;`
	jsForms = `
return [...document.forms].slice(0, 20).map((f) => ({
  selector: nameOf(f), method: (f.getAttribute('method') || 'get').toLowerCase(),
  action: String(f.getAttribute('action') ? new URL(f.getAttribute('action'), document.baseURI) : document.location).slice(0, 1000),
  fields: [...f.elements].slice(0, 60).map((e) => ({
    name: String(e.name || '').slice(0, 120), type: e.type || e.tagName.toLowerCase(), label: label(e).slice(0, 120), selector: nameOf(e),
    required: !!e.required || undefined, secret: isSecret(e) || undefined,
    value: isSecret(e) ? undefined : String(e.value || '').slice(0, 200) || undefined,
    options: e.tagName === 'SELECT' ? [...e.options].slice(0, 30).map((o) => o.value.slice(0, 80)) : undefined,
  }))}));`
	jsOutline = `
const all = [...document.querySelectorAll(CONTROLS)].filter(visible);
const out = all.slice(0, 120).map((e) => ({
  tag: e.tagName.toLowerCase(), type: e.getAttribute('type') || e.getAttribute('role') || undefined,
  text: label(e).slice(0, 120), selector: nameOf(e),
  url: e.tagName === 'A' ? String(e.href).slice(0, 500) : undefined,
  disabled: e.disabled || undefined, checked: e.checked || undefined, secret: isSecret(e) || undefined,
  value: /^(INPUT|TEXTAREA|SELECT)$/.test(e.tagName) && !isSecret(e) ? String(e.value || '').slice(0, 200) || undefined : undefined}));
return {all: all.length, out};`
	jsWhere = `return {url: String(location.href), title: document.title, ready: document.readyState};`
)

type browseAnswer struct {
	X, Y  float64
	Why   string
	Final bool // waiting will not help
	No    bool
	OK    bool
	Text  string
}

// ask repeats an expression until it finds its element, for up to `limit`.
func (r *browseRun) ask(ctx context.Context, limit time.Duration, expr string) (browseAnswer, error) {
	for end := time.Now().Add(limit); ; {
		var a browseAnswer
		if err := r.eval(ctx, expr, &a); err != nil {
			return a, err
		}
		if a.Why == "" {
			return a, nil
		}
		if a.Final || time.Now().After(end) {
			return a, errors.New(a.Why)
		}
		if err := sleepCtx(ctx, 250*time.Millisecond); err != nil {
			return a, err
		}
	}
}

// settle waits until the page stops asking for things, or long enough.
func (r *browseRun) settle(ctx context.Context) {
	_ = sleepCtx(ctx, 300*time.Millisecond)
	quiet := time.Now()
	// While the gate holds requests back for the rate, the page is not slow.
	for end := time.Now().Add(browseIdleMax); ctx.Err() == nil; _ = sleepCtx(ctx, 100*time.Millisecond) {
		r.mu.Lock()
		held, busy := r.waiting > 0, r.waiting+len(r.live) > 0
		r.mu.Unlock()
		if held {
			end = time.Now().Add(browseIdleMax)
		}
		if busy {
			quiet = time.Now()
		}
		if time.Since(quiet) > 500*time.Millisecond || time.Now().After(end) {
			return
		}
	}
}

func (r *browseRun) step(ctx context.Context, i int, s browseStep, res *browseStepResult) error {
	r.mu.Lock()
	r.refused = ""
	r.mu.Unlock()
	switch s.Action {
	case "goto":
		nctx, cancel := context.WithTimeout(ctx, browseNavTimeout)
		defer cancel()
		r.mu.Lock()
		r.status = 0
		r.mu.Unlock()
		err := chromedp.Run(nctx, chromedp.Navigate(s.URL))
		r.mu.Lock()
		status := r.status
		r.mu.Unlock()
		if err != nil && ctx.Err() == nil && nctx.Err() != nil && status != 0 {
			res.Note = "the page was still loading after a minute"
			err = nil
		}
		if err != nil {
			return err
		}
		r.settle(ctx)
	case "click":
		a, err := r.ask(ctx, browseFindMax, browseCall(jsPoint, s.Selector))
		if err != nil {
			return err
		}
		if err := chromedp.Run(ctx, chromedp.MouseClickXY(a.X, a.Y)); err != nil {
			return err
		}
		return r.acted(ctx)
	case "type":
		return r.fill(ctx, s)
	case "select":
		if _, err := r.ask(ctx, browseFindMax, browseCall(jsSelect, s)); err != nil {
			return err
		}
		return r.acted(ctx)
	case "press":
		if s.Selector != "" {
			if _, err := r.ask(ctx, browseFindMax, browseCall(
				`const [el, why] = find(arg); if (!el) return {why}; el.focus(); return {};`, s.Selector)); err != nil {
				return err
			}
		}
		if err := chromedp.Run(ctx, chromedp.KeyEvent(browseKeys[s.Key])); err != nil {
			return err
		}
		return r.acted(ctx)
	case "wait_for":
		limit := browseFindMax
		if s.TimeoutMs > 0 {
			limit = min(time.Duration(s.TimeoutMs)*time.Millisecond, browseWaitMax)
		}
		for end := time.Now().Add(limit); ; {
			var a browseAnswer
			if err := r.eval(ctx, browseCall(jsPresent, s), &a); err != nil {
				return err
			}
			if a.OK {
				return nil
			}
			if time.Now().After(end) {
				return fmt.Errorf("it did not appear in %s", limit)
			}
			if err := sleepCtx(ctx, 250*time.Millisecond); err != nil {
				return err
			}
		}
	case "read":
		a, err := r.ask(ctx, browseFindMax, browseCall(jsText, s.Selector))
		if err != nil {
			return err
		}
		res.Text = clip(a.Text, min(browseTextCap, r.stepText))
		res.Clipped = len(res.Text) < len(a.Text)
		r.stepText -= len(res.Text)
	case "links":
		return r.eval(ctx, browseCall(jsLinks, nil), &res.Links)
	case "forms":
		return r.eval(ctx, browseCall(jsForms, nil), &res.Forms)
	case "screenshot":
		return r.shoot(ctx, i, res)
	}
	return nil
}

func (r *browseRun) fill(ctx context.Context, s browseStep) error {
	if _, err := r.ask(ctx, browseFindMax, browseCall(jsFocus, s.Selector)); err != nil {
		return err
	}
	a, err := r.ask(ctx, 0, browseCall(jsPicker, s))
	if err != nil {
		return err
	}
	if a.No {
		put := chromedp.Action(input.InsertText(s.Value))
		if s.Value == "" {
			put = chromedp.KeyEvent(kb.Backspace)
		}
		if err := chromedp.Run(ctx, put); err != nil {
			return err
		}
	}
	return r.acted(ctx)
}

// acted waits for what a step set off, and reports a page it was refused.
func (r *browseRun) acted(ctx context.Context) error {
	r.settle(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refused != "" {
		return errors.New(r.refused)
	}
	return nil
}

func (r *browseRun) shoot(ctx context.Context, i int, res *browseStepResult) error {
	var png []byte
	if err := chromedp.Run(ctx, chromedp.CaptureScreenshot(&png)); err != nil {
		return err
	}
	if len(png) == 0 || len(png) > defaultMaxBytes {
		return fmt.Errorf("the picture is %d bytes, and at most %d are kept", len(png), defaultMaxBytes)
	}
	r.where(res)
	sum := sha256.Sum256(png)
	r.doc.Shots = append(r.doc.Shots, browseShot{Step: i, shot: shot{URL: res.URL, FinalURL: res.URL,
		Title: res.Title, Status: res.Status, Width: 1280, Height: 800, Bytes: len(png),
		SHA256: hex.EncodeToString(sum[:]), PNG: base64.StdEncoding.EncodeToString(png)}})
	res.Screenshot = len(r.doc.Shots)
	return nil
}

// where fills in the page a step ended on.
func (r *browseRun) where(res *browseStepResult) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.tab), 5*time.Second)
	defer cancel()
	var at struct{ URL, Title string }
	if r.eval(ctx, browseCall(jsWhere, nil), &at) == nil {
		res.URL, res.Title = trunc(at.URL, 2000), clip(at.Title, 300)
	}
	r.mu.Lock()
	res.Status = r.status
	r.mu.Unlock()
}

// why turns an error into one sentence.
func (r *browseRun) why(ctx context.Context, err error) string {
	r.mu.Lock()
	refused := r.refused
	r.mu.Unlock()
	switch {
	case refused != "":
		return refused
	case ctx.Err() != nil:
		return fmt.Sprintf("the script ran out of time (%s)", browseTimeout)
	case strings.Contains(err.Error(), "net::ERR_ABORTED"):
		return "the address did not open as a page. It may be a download, which is not kept"
	}
	return trimErr(err)
}

// finish describes the page the script ended on. The script's time may be up,
// so this has a little of its own.
func (r *browseRun) finish(tab context.Context) {
	ctx, cancel := context.WithTimeout(tab, 10*time.Second)
	defer cancel()
	if n := len(r.doc.Steps); n > 0 {
		last := r.doc.Steps[n-1]
		r.doc.FinalURL, r.doc.Title, r.doc.Status = last.URL, last.Title, last.Status
	}
	var a browseAnswer
	if r.eval(ctx, browseCall(jsText, ""), &a) == nil {
		r.doc.Text = clip(a.Text, browseTextCap)
		r.doc.Clipped = len(r.doc.Text) < len(a.Text)
	}
	var o struct {
		All int
		Out json.RawMessage
	}
	if r.eval(ctx, browseCall(jsOutline, nil), &o) == nil {
		r.doc.Outline = o.Out
		if o.All > 120 {
			r.note(fmt.Sprintf("the outline shows 120 of %d controls", o.All))
		}
	}
	read := make(chan struct{})
	go func() { r.reading.Wait(); close(read) }()
	select {
	case <-read:
	case <-ctx.Done():
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.exchanges()
}

// clip cuts text between characters.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:max(n, 0)]
}
