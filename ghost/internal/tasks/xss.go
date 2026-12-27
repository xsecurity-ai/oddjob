package tasks

// xss: does a value put in a parameter run as script in this page?
//
// The idea of confirming in a browser is Dalfox's (MIT); no code of it is
// used. For each parameter a random marker shows whether, and where, the
// value comes back. A payload for that place is then opened in this host's
// own headless Chromium. The payload calls one function that exists only in
// that browser, with a random number, and does nothing else: in anyone
// else's browser it is an undefined name.
//
// A finding means that call arrived. A value that comes back but does not
// run is reported as reflected and is not a finding.
//
// The browser may talk to the target's origin only, by GET and HEAD, so a
// page that needs a script from a third party to be vulnerable is missed.
// Two gates hold that. A proxy on loopback, which is all the browser can
// reach, dials nothing but the origin; and each tab fails what is not a read
// before it leaves. Either alone has a gap: the proxy does not judge a
// method, and a tab's gate is gone the moment the tab is let go.
//
// Values go in the query string or the fragment, by GET. Nothing is posted
// or stored on purpose, though a site may log or keep a query string.

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	neturl "net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	cdppage "github.com/chromedp/cdproto/page"
	cdpruntime "github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"

	"github.com/xsecurity-ai/oddjob/ghost/internal/livedriver"
)

const (
	xssBudget       = 120
	xssTimeout      = 15 * time.Minute
	xssMaxParams    = 15
	xssPageTimeout  = 25 * time.Second
	xssSettle       = 1500 * time.Millisecond
	xssPageRequests = 60
	xssFragment     = "#fragment"
)

// noNetwork removes the ways a page can open a connection that the Fetch
// domain does not see.
const noNetwork = `for (const n of ['WebSocket','WebTransport','RTCPeerConnection','EventSource','Worker','SharedWorker']) { try { delete window[n] } catch (e) {} }`

func runXSS(ctx context.Context, args map[string]any, _ string) Result {
	exe, _ := browserPath(args)
	if exe == "" {
		return failed("xss: no browser on this host, so nothing can be confirmed (tried %s)",
			strings.Join(browserNames, ", "))
	}
	b := &xssBrowser{exe: exe, args: args}
	defer b.close()
	return runWebCheck(ctx, args, "xss", xssBudget, xssTimeout,
		func(ctx context.Context, p *prober, u *neturl.URL) checkResult {
			if err := directOnly(u); err != nil {
				return untested("", "%v", err)
			}
			return checkXSS(ctx, p, u, b)
		})
}

// directOnly is an error when this host's web traffic to u goes through a
// proxy. The browser here is confined by a proxy of its own that dials the
// target directly, so it would reach the target from another address than
// the one the engagement expects.
func directOnly(u *neturl.URL) error {
	via, err := egressProxy(&http.Request{URL: u})
	if err != nil || via != nil {
		return errors.New("this Ghost goes out through a proxy (HTTP_PROXY or HTTPS_PROXY), which the " +
			"browser for this check does not use, so nothing was sent")
	}
	return nil
}

// xssBrowser is one Chromium per origin, started on first use: most
// parameters come back nowhere and need none.
type xssBrowser struct {
	exe    string
	origin string
	// unchecked: the host's certificate is known not to be valid.
	unchecked bool
	args      map[string]any
	ctx       context.Context
	cancel    func()
}

func (b *xssBrowser) close() {
	if b.cancel != nil {
		b.cancel()
	}
	b.ctx, b.cancel = nil, nil
}

func (b *xssBrowser) start(ctx context.Context, page string, unchecked bool) error {
	origin := livedriver.OriginKey(page)
	if b.ctx != nil && b.origin == origin && b.unchecked == unchecked {
		return nil
	}
	b.close()
	b.origin, b.unchecked = origin, unchecked
	// Not canceled with the task: a tab is closed in order (see closeTab),
	// and then the browser is.
	ctx = context.WithoutCancel(ctx)
	proxy, stopProxy, err := livedriver.ScopedProxy(ctx, origin)
	if err != nil {
		return err
	}
	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	// The reasons for each of these are in screenshot.go.
	opts = append(opts, chromedp.ExecPath(b.exe), chromedp.UserAgent(userAgent(b.args)),
		chromedp.NoSandbox, chromedp.Flag("disable-dev-shm-usage", true), chromedp.DisableGPU,
		chromedp.Flag("ignore-certificate-errors", unchecked), chromedp.WSURLReadTimeout(90*time.Second),
		// The same confinement as livedriver's, for the same reasons.
		chromedp.ProxyServer(proxy), chromedp.Flag("proxy-bypass-list", "<-loopback>"),
		chromedp.Flag("disable-quic", true), chromedp.Flag("disable-http2", true),
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("host-resolver-rules", "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"),
		// chromedp turns the blocker off. A window the page opens is a tab
		// with no gate on it.
		chromedp.Flag("disable-popup-blocking", false))
	alloc, stopAlloc := chromedp.NewExecAllocator(ctx, opts...)
	tab, stopTab := chromedp.NewContext(alloc)
	stop := func() { stopTab(); stopAlloc(); stopProxy() }
	if err := chromedp.Run(tab); err != nil {
		stop()
		return fmt.Errorf("the browser would not start: %w", err)
	}
	b.ctx, b.cancel = tab, stop
	return nil
}

// runs opens `page` and reports whether `fn` was called with `nonce`.
func (b *xssBrowser) runs(ctx context.Context, p *prober, page, fn, nonce string) (bool, error) {
	if err := b.start(ctx, page, p.badCert != ""); err != nil {
		return false, err
	}
	if *p.left <= 0 {
		return false, errBudget
	}
	if err := p.pace.wait(ctx); err != nil {
		return false, err
	}
	*p.left--

	tab, detach := chromedp.NewContext(b.ctx)
	defer closeTab(tab, detach)
	tctx, cancel := context.WithTimeout(tab, xssPageTimeout)
	defer cancel()

	hit := make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	asked, status := 0, 0
	defer func() {
		mu.Lock()
		*p.sent += asked
		mu.Unlock()
	}()
	chromedp.ListenTarget(tctx, func(ev any) {
		switch e := ev.(type) {
		case *cdpruntime.EventBindingCalled:
			if e.Name == fn && e.Payload == nonce {
				once.Do(func() { close(hit) })
			}
		case *network.EventResponseReceived:
			mu.Lock()
			if status == 0 && e.Response != nil && e.Type == network.ResourceTypeDocument {
				status = int(e.Response.Status)
			}
			mu.Unlock()
		case *cdppage.EventJavascriptDialogOpening:
			// The page's own dialog would hold it open for ever.
			go func() { _ = chromedp.Run(tctx, cdppage.HandleJavaScriptDialog(false)) }()
		case *fetch.EventRequestPaused:
			mu.Lock()
			ok := p.allows(e) && asked < xssPageRequests
			if ok {
				asked++
			}
			mu.Unlock()
			go func() {
				if ok {
					_ = chromedp.Run(tctx, fetch.ContinueRequest(e.RequestID))
					return
				}
				_ = chromedp.Run(tctx, fetch.FailRequest(e.RequestID, network.ErrorReasonBlockedByClient))
			}()
		}
	})
	acts := []chromedp.Action{
		network.Enable(),
		network.SetBypassServiceWorker(true),
		network.SetCacheDisabled(true),
		fetch.Enable(),
		// A tab nobody looks at gets no focus events otherwise.
		emulation.SetFocusEmulationEnabled(true),
		cdpruntime.Enable(),
		cdpruntime.AddBinding(fn),
		chromedp.ActionFunc(func(ctx context.Context) error {
			_, err := cdppage.AddScriptToEvaluateOnNewDocument(noNetwork).Do(ctx)
			return err
		}),
	}
	if h := extraHeaders(b.args); len(h) > 0 && p.badCert == "" {
		acts = append(acts, network.SetExtraHTTPHeaders(h))
	}
	if err := chromedp.Run(tctx, acts...); err != nil {
		return false, err
	}
	nav := make(chan error, 1)
	go func() { nav <- chromedp.Run(tctx, chromedp.Navigate(page), chromedp.Sleep(xssSettle)) }()
	select {
	case <-hit:
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	case err := <-nav:
		select {
		case <-hit:
			return true, nil
		default:
		}
		mu.Lock()
		defer mu.Unlock()
		if err != nil && status == 0 {
			return false, fmt.Errorf("the page did not open in the browser: %w", err)
		}
		if status == http.StatusForbidden || status == http.StatusTooManyRequests ||
			status == http.StatusNotAcceptable || status == http.StatusServiceUnavailable {
			return false, blockedErr{fmt.Sprintf("HTTP %d to the test value", status)}
		}
		return false, nil
	}
}

// closeTab closes the page while its gate is still attached. chromedp's own
// cancel detaches first, and Chromium then sends every request the gate was
// holding.
func closeTab(tab context.Context, detach func()) {
	defer detach()
	c := chromedp.FromContext(tab)
	if c == nil || c.Target == nil {
		return
	}
	gone := make(chan struct{})
	var once sync.Once
	ctx, cancel := context.WithTimeout(context.WithoutCancel(tab), 5*time.Second)
	defer cancel()
	chromedp.ListenBrowser(tab, func(ev any) {
		if e, ok := ev.(*target.EventTargetDestroyed); ok && e.TargetID == c.Target.TargetID {
			once.Do(func() { close(gone) })
		}
	})
	if target.CloseTarget(c.Target.TargetID).Do(cdp.WithExecutor(ctx, c.Browser)) != nil {
		return
	}
	select {
	case <-gone:
	case <-ctx.Done():
	}
}

// allows is the browser's scope gate: the target host, by GET or HEAD, and
// nothing that only costs traffic.
func (p *prober) allows(e *fetch.EventRequestPaused) bool {
	u, err := neturl.Parse(e.Request.URL)
	if err != nil || strings.ToLower(u.Host) != p.host {
		return false
	}
	if e.Request.Method != http.MethodGet && e.Request.Method != http.MethodHead {
		return false
	}
	switch e.ResourceType {
	case network.ResourceTypeImage, network.ResourceTypeMedia, network.ResourceTypeFont:
		return false
	}
	return true
}

// Where in a page a value came back.
const (
	inHTML = iota
	inDoubleQuotes
	inSingleQuotes
	inUnquoted
	inComment
	inScript
)

// xssPayload is one harmless call, wrapped for one place in a page.
type xssPayload struct {
	place int
	what  string
	needs string // characters that must come back unescaped
	build func(call string) string
}

func imgTag(call string) string { return "<img src=data:, onerror=" + call + ">" }

func onFocus(call string) string { return " autofocus tabindex=1 onfocus=" + call + " " }

var xssPayloads = []xssPayload{
	{inHTML, "the page's HTML", "<>", imgTag},
	{inHTML, "a title or text area", "<>/", func(c string) string { return "</title></textarea>" + imgTag(c) }},
	{inDoubleQuotes, "a double-quoted attribute", `"<>`, func(c string) string { return `">` + imgTag(c) }},
	{inDoubleQuotes, "a double-quoted attribute", `"`, func(c string) string { return `"` + onFocus(c) + `x="` }},
	{inSingleQuotes, "a single-quoted attribute", `'<>`, func(c string) string { return `'>` + imgTag(c) }},
	{inSingleQuotes, "a single-quoted attribute", `'`, func(c string) string { return `'` + onFocus(c) + `x='` }},
	{inUnquoted, "an unquoted attribute", "<>", func(c string) string { return "x>" + imgTag(c) }},
	{inUnquoted, "an unquoted attribute", "", func(c string) string { return "x" + onFocus(c) + "x=" }},
	{inComment, "an HTML comment", "<>", func(c string) string { return "-->" + imgTag(c) }},
	{inScript, "a script block", "<>/", func(c string) string { return "</script>" + imgTag(c) }},
	{inScript, "a double-quoted script string", `"`, func(c string) string { return `"-` + c + `-"` }},
	{inScript, "a single-quoted script string", `'`, func(c string) string { return `'-` + c + `-'` }},
	{inScript, "a script expression", "", func(c string) string { return c }},
}

// placeAt says what surrounds the end of `before`, the page up to a value.
func placeAt(before string) int {
	low := strings.ToLower(before)
	if strings.LastIndex(low, "<script") > strings.LastIndex(low, "</script") {
		// Inside the tag itself (its src, say) is an attribute.
		if tag := before[strings.LastIndex(low, "<script"):]; strings.Contains(tag, ">") {
			return inScript
		}
	}
	if strings.LastIndex(before, "<!--") > strings.LastIndex(before, "-->") {
		return inComment
	}
	open := strings.LastIndex(before, "<")
	if open < 0 {
		return inHTML
	}
	quote := rune(0)
	for _, r := range before[open:] {
		switch {
		case quote == 0 && r == '>':
			return inHTML
		case quote == 0 && (r == '"' || r == '\''):
			quote = r
		case r == quote:
			quote = 0
		}
	}
	switch quote {
	case '"':
		return inDoubleQuotes
	case '\'':
		return inSingleQuotes
	}
	return inUnquoted
}

// payloadsFor are the payloads worth opening: those for each place the
// marker came back in, whose characters survived. Every place and not only
// the first, because a value is often in a harmless attribute and, further
// down, in a script.
func payloadsFor(body, mark, survived string) []xssPayload {
	places := map[int]bool{}
	for from, n := 0, 0; n < 10; n++ {
		i := strings.Index(body[from:], mark)
		if i < 0 {
			break
		}
		places[placeAt(body[:from+i])] = true
		from += i + len(mark)
	}
	var out []xssPayload
	for _, p := range xssPayloads {
		ok := places[p.place]
		for _, r := range p.needs {
			ok = ok && strings.ContainsRune(survived, r)
		}
		if ok {
			out = append(out, p)
		}
	}
	return out
}

func checkXSS(ctx context.Context, p *prober, u *neturl.URL, b *xssBrowser) checkResult {
	names := make([]string, 0, len(u.Query()))
	for n := range u.Query() {
		names = append(names, n)
	}
	slices.Sort(names)
	total := len(names)
	names = names[:min(total, xssMaxParams)]
	names = append(names, xssFragment)

	res := checkResult{State: stateNotFound, Info: map[string]any{}}
	var reflected, tested []string
	confirm := func(name, value, fn, nonce, where string) (bool, error) {
		target := withParams(u, map[string]string{name: value})
		if name == xssFragment {
			target = u.String() + "#" + value
		}
		ok, err := b.runs(ctx, p, target, fn, nonce)
		if err != nil || !ok {
			return false, err
		}
		what := "parameter `" + name + "`"
		if name == xssFragment {
			what = "URL fragment"
		}
		res.State = stateFound
		res.Findings = append(res.Findings, checkFinding{ID: "xss", Severity: "medium", Param: name,
			Title: "Cross-site scripting through the " + strings.ReplaceAll(what, "`", ""),
			Detail: fmt.Sprintf("The value of the %s ran as script in the page. Place: %s.\n\nGET %s\n\n"+
				"The value calls the function %s, which exists only in the test browser, and that call arrived "+
				"with its random number (%s). To see it by hand, replace %s(String(%s)) with alert(document.domain).",
				what, where, target, fn, nonce, fn, nonce)})
		return true, nil
	}
	fail := func(err error) checkResult {
		if len(res.Findings) > 0 {
			res.Info["stopped"] = trimErr(err)
			return res
		}
		r := untested("", "%v", trimErr(err))
		r.Info = res.Info
		return r
	}
	report := func() {
		if len(reflected) > 0 {
			res.Info["reflected_not_run"] = reflected
		}
		res.Info["tested"] = tested
	}
	defer report()

	if total == 0 {
		// The browser has to be told whether the certificate is valid.
		if _, err := p.get(ctx, u.String()); err != nil {
			return fail(err)
		}
	}
	for _, name := range names {
		// A number to recognize the call by, not a secret.
		fn, nonce := "ojm"+marker()[2:], fmt.Sprint(100000+rand.IntN(900000)) // #nosec G404 -- see above
		call := fn + "(String(" + nonce + "))"
		if name == xssFragment {
			// Never sent to the server, so only the browser can tell.
			if _, err := confirm(name, imgTag(call), fn, nonce, "the page's own script writes it into the page"); err != nil {
				return fail(err)
			}
			tested = append(tested, name)
			continue
		}
		m := marker()
		a, err := p.get(ctx, withParams(u, map[string]string{name: m}))
		if err != nil {
			return fail(err)
		}
		if a.Status >= 300 && a.Status < 400 {
			tested = append(tested, name)
			continue
		}
		if !a.html() {
			res.Reason = "the answer is not a web page (" + trunc(a.contentType(), 60) + ")"
			return res
		}
		if !strings.Contains(a.Body, m) {
			// Not in what the server sent. The page's script may still
			// read it, which one visit answers.
			if _, err := confirm(name, imgTag(call), fn, nonce, "the page's own script writes it into the page"); err != nil {
				return fail(err)
			}
			tested = append(tested, name)
			continue
		}
		// Which characters survive, sent apart from any working payload.
		probe, err := p.get(ctx, withParams(u, map[string]string{name: m + `"'<>/` + m}))
		if err != nil {
			return fail(err)
		}
		survived := ""
		rest := probe.Body
		for {
			_, after, ok := strings.Cut(rest, m)
			if !ok {
				break
			}
			mid, next, ok := strings.Cut(after, m)
			if !ok {
				break
			}
			// An escaped quote is still a quote in HTML but not in script.
			for _, c := range `"'<>/` {
				if strings.ContainsRune(mid, c) && !strings.ContainsRune(survived, c) &&
					!strings.Contains(mid, `\`+string(c)) {
					survived += string(c)
				}
			}
			rest = next
		}
		ran := false
		for _, pl := range payloadsFor(a.Body, m, survived) {
			if ran, err = confirm(name, pl.build(call), fn, nonce, pl.what); err != nil {
				return fail(err)
			}
			if ran {
				break
			}
		}
		tested = append(tested, name)
		if !ran {
			reflected = append(reflected, name)
		}
	}
	if total > xssMaxParams {
		res.Info["params_not_tested"] = total - xssMaxParams
	}
	if len(res.Findings) == 0 && len(reflected) > 0 {
		res.Reason = "a value comes back in the page but did not run: " + trunc(strings.Join(reflected, ", "), 150)
	}
	return res
}
