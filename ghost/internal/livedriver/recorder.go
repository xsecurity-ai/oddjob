package livedriver

// Recorder: the operator's browser, driven over a control stream.
//
// # The shape
//
// The server opens a stream on the Ghost's existing shell tunnel and
// sends JSON lines: `{"a":"start","url":..}`, `{"a":"act",..}`,
// `{"a":"key",..}`, `{"a":"nav",..}`, `{"a":"human",..}`, `{"a":"stop"}`.
// This replies with the browser's own lines (`page`, `step`, `needs`,
// `need_fill`, `bye`). No form value ever comes back, and none of the
// operator's keystrokes are echoed.
//
// # What a step is, and what it is not
//
// A trusted DOM event in an isolated world names its own target. The
// command supplies the operator's optional value name, never the event.
//
// An element that cannot be named stably is NOT recorded, and the
// operator is told which interaction was dropped and why (`need_selector`).
// A positional selector would re-find a different element next render and
// fail as "the password was not typed" on a customer's application.
//
// # One-browser sessions
//
// `NewRecorder` returns a net.Conn, because that is what the proxy
// tunnel's relay hands to whatever opened the stream. Read is the
// browser's lines, Write is the operator's commands, Close stops the
// browser. The profile is fresh per session (see `start`), so a recording
// never inherits a cookie from anything else this Ghost did.
import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"sync"
	"time"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

// Command is one thing the operator asked the browser to do.
type Command struct {
	A      string  `json:"a"`
	URL    string  `json:"url,omitempty"`
	X      float64 `json:"x,omitempty"`
	Y      float64 `json:"y,omitempty"`
	Action string  `json:"action,omitempty"`
	Keys   string  `json:"keys,omitempty"`
	//: The only field that ever carries a value: an MFA code, or an answer
	//: the operator just typed into the dialog. It goes into the page and
	//: is not written anywhere by this process.
	Text string `json:"text,omitempty"`
	Name string `json:"name,omitempty"`
}

// Session is one recorder.
type Session struct {
	opt Options
	//: The app's origin. A recording may shop around inside it and may
	//: not leave it: a sign-in that can be redirected elsewhere is a
	//: sign-in that can be redirected to somebody else's.
	origin string
	settle time.Duration

	cmd    chan Command
	out    chan []byte
	closed chan struct{}

	//: The tab, once it exists. Nil until the browser has started.
	tab context.Context
	//: The screencast, once frames are being asked for.
	cast *screencast
	//: Whether the signed-in moment has been recorded. One is enough: a
	//: second `check` would be a second claim about the same page.
	sawCheck   bool
	mfaShown   bool
	eventMu    sync.Mutex
	activeName string
	pending    *Step
	mark       bool
	marker     string

	// What the recorder has recorded and what the tab is doing. Guarded
	// because the browser loop writes them and a caller reads them; a
	// test reads them through the accessors below, and the agent's own
	// control stream reads the same values out of the lines it was sent,
	// so these are the source of truth rather than a copy made for
	// testing.
	stateMu  sync.Mutex
	steps    []Step
	title    string
	location string
	refusals int
	closeMu  sync.Once
}

// RecorderConn adapts a Session to net.Conn.
type RecorderConn struct {
	s   *Session
	buf []byte
}

func (c *RecorderConn) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		next, ok := <-c.s.out
		if !ok {
			return 0, net.ErrClosed
		}
		c.buf = next
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *RecorderConn) Write(p []byte) (int, error) {
	// The relay writes whatever the other end sent, which may be several
	// commands or a partial one. `bufio.Scanner` on the way in is the
	// caller's; here every complete line is a command and a trailing
	// fragment is discarded -- the control protocol is one line per
	// message and a fragment is a message the caller never finished.
	sc := bufio.NewScanner(bytes.NewReader(p))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var cmd Command
		if err := json.Unmarshal(line, &cmd); err != nil {
			continue
		}
		select {
		case c.s.cmd <- cmd:
		case <-c.s.closed:
			return 0, net.ErrClosed
		}
	}
	return len(p), nil
}

func (c *RecorderConn) Close() error {
	c.s.Close()
	return nil
}

type fakeAddr struct{}

func (fakeAddr) Network() string                         { return "livedriver" }
func (fakeAddr) String() string                          { return "recorder" }
func (c *RecorderConn) LocalAddr() net.Addr              { return fakeAddr{} }
func (c *RecorderConn) RemoteAddr() net.Addr             { return fakeAddr{} }
func (c *RecorderConn) SetDeadline(time.Time) error      { return nil }
func (c *RecorderConn) SetReadDeadline(time.Time) error  { return nil }
func (c *RecorderConn) SetWriteDeadline(time.Time) error { return nil }

// Close stops the browser and everything waiting on it. Idempotent, and
// safe to call from the relay's teardown.
func (s *Session) Close() {
	s.closeMu.Do(func() { close(s.closed) })
}

// evalJSON runs a page function and returns its JSON value.
//
// The recorder's own browser context, for code that has to look at the
// page the way the operator sees it -- a test's click, and anything a
// future step needs to resolve before dispatching.
func (s *Session) evalJSON(expr string, out any) error {
	s.stateMu.Lock()
	tab := s.tab
	s.stateMu.Unlock()
	if tab == nil {
		return fmt.Errorf("the browser is not open")
	}
	return evalJSON(tab, expr, out)
}

// tabCtx is the browser context, for code that has to DRIVE the tab
// rather than read it.
//
// Kept apart from `evalJSON` deliberately: a test that resolves an
// element and then clicks it has to act on the same context the recorder
// works in, and it should be able to do that without the package's own
// action helpers pretending to be public API.
func (s *Session) browserContext() (context.Context, bool) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.tab, s.tab != nil
}

// Steps returns what has been recorded so far.
func (s *Session) Steps() []Step {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	out := make([]Step, len(s.steps))
	copy(out, s.steps)
	return out
}

// TitleOf is the tab's title as of the last page frame.
func (s *Session) TitleOf() string {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.title
}

// LocationOf is the tab's URL as of the last page frame.
func (s *Session) LocationOf() string {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.location
}

// LastFrame is the most recent JPEG the screencast produced, base64.
//
// Read by the wire build (`page` frames carry it) and by the test that
// asserts one ever arrives: a recording with no picture is one an
// operator cannot drive, and it failed silently once already.
func (s *Session) LastFrame() string {
	s.stateMu.Lock()
	cast := s.cast
	s.stateMu.Unlock()
	if cast == nil {
		return ""
	}
	return cast.latest()
}

// Refusals is how many interactions the recorder declined to record --
// a click it could not name, or a navigation off the app's origin. Not
// an error count: each one is an operator-visible sentence on the wire,
// and this only makes "did it refuse?" assertable.
func (s *Session) Refusals() int {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.refusals
}

func (s *Session) note(step Step) {
	s.stateMu.Lock()
	s.steps = append(s.steps, step)
	s.stateMu.Unlock()
}

func (s *Session) refused() {
	s.stateMu.Lock()
	s.refusals++
	s.stateMu.Unlock()
}

// emit queues one line for the control stream.
//
// Dropped rather than blocked when the reader is behind: a stalled
// operator's link must not wedge a browser, and a missing frame is a
// screenshot the dialog will not show -- not a state the recording
// depends on.
func (s *Session) emit(ev Event) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')
	if ev.T == "page" {
		select {
		case s.out <- b:
		case <-s.closed:
		default:
		}
		return
	}
	select {
	case s.out <- b:
	case <-s.closed:
	}

}

// NewRecorder starts a browser on `origin` and returns the control
// connection. `origin` is where the operator said the application is; the
// first navigation happens at once so the dialog has something to show.
func NewRecorder(parent context.Context, opt Options, origin string) (*RecorderConn, *Session, error) {
	if !webURL(origin) {
		return nil, nil, fmt.Errorf("a recording needs an http(s) origin, not %q", origin)
	}
	opt.Origin = origin
	bctx, closeAll, err := start(parent, opt)
	if err != nil {
		return nil, nil, err
	}
	// The recorder's own scoping compares origins, so the origin it holds
	// is normalised the same way every comparison is: a caller that said
	// `http://127.0.0.1:8080/` and a page that is at
	// `http://127.0.0.1:8080/login` must agree about which app this is.
	s := &Session{
		opt: opt, origin: OriginKey(origin), settle: 900 * time.Millisecond,
		cmd:    make(chan Command, 64),
		out:    make(chan []byte, 32),
		closed: make(chan struct{}),
	}
	conn := &RecorderConn{s: s}
	go func() {
		defer closeAll()
		defer close(s.out)
		s.run(bctx)
	}()
	return conn, s, nil
}

// run is the whole recorder: open the app, then take commands.
func (s *Session) run(bctx context.Context) {
	defer s.emit(Event{T: "bye", Why: "the browser closed"})
	// NOT `context.WithCancel(bctx)` first. Chromedp locates its executor by
	// walking up the context, and a plain `WithCancel` between the browser
	// and the tab is a SECOND context that `chromedp.NewContext` treats as
	// another browser -- so the tab belongs to a browser context nobody
	// runs, and while navigation still works through it, `screencastFrame`
	// is never delivered. One tab, directly under the browser context, is
	// what the probe does and what gets frames.
	tabCtx, cancelTab := chromedp.NewContext(bctx)
	defer cancelTab()
	ctx := tabCtx

	cast := &screencast{}
	s.stateMu.Lock()
	s.cast = cast
	s.stateMu.Unlock()
	s.stateMu.Lock()
	s.tab = tabCtx
	s.stateMu.Unlock()

	// Listeners BEFORE the first Run.
	//
	// `chromedp.ListenTarget` resolves the context's Target when it is
	// CALLED. On a tab context that has not been Run, `Target` is still
	// nil, so the listener is filed on the browser-level
	// `targetListeners` list -- and `chromedp.Run` carries those onto the
	// target it creates. Register after Run instead and the listener goes
	// on the target directly, which ALSO works, which is why this looked
	// interchangeable and is not: before Run is the arrangement the
	// records-a-frame test was written against.
	tracker := &StatusTracker{}
	tracker.listen(tabCtx)
	chromedp.ListenTarget(tabCtx, func(ev any) {

		if e, ok := ev.(*runtime.EventBindingCalled); ok && e.Name == "__oddjobEvent" {
			s.observe(e.Payload)
			return
		}
		if e, ok := ev.(*page.EventScreencastFrame); ok {
			cast.frame(e.Data)
			// Acks are REQUIRED: Chromium sends the next frame only when
			// this one is acknowledged, so a missing ack is a stream of
			// exactly one frame -- or, before the first, none at all.
			sid := e.SessionID
			go func() {
				_ = chromedp.Run(tabCtx, chromedp.ActionFunc(
					func(ctx context.Context) error {
						return page.ScreencastFrameAck(sid).Do(ctx)
					}))
			}()
		}
	})

	// Run once, here: the tab does not exist until the browser answers
	// its first command, and anything reading the page before that -- the
	// accessors below, a test -- would have nothing to read.
	if err := chromedp.Run(tabCtx, networkOn(), pageOn()); err != nil {
		s.emit(Event{T: "needs", Why: "failed",
			Detail: "the browser could not be prepared: " + err.Error()})
		return
	}
	if err := gateRequests(tabCtx, s.origin); err != nil {
		s.emit(Event{T: "needs", Why: "failed", Detail: "could not enforce browser origin"})
		return
	}
	if err := viewport(tabCtx, s.opt.w(), s.opt.h()); err != nil {
		s.emit(Event{T: "needs", Why: "failed", Detail: err.Error()})
		return
	}
	if err := chromedp.Run(tabCtx, chromedp.ActionFunc(func(ctx context.Context) error {
		if err := runtime.AddBinding("__oddjobEvent").WithExecutionContextName("oddjob-recorder").Do(ctx); err != nil {
			return err
		}
		_, err := page.AddScriptToEvaluateOnNewDocument(recordingScript()).WithWorldName("oddjob-recorder").Do(ctx)
		return err
	})); err != nil {
		s.emit(Event{T: "needs", Why: "failed", Detail: "could not install the browser event recorder"})
		return
	}
	if err := navigate(tabCtx, s.origin, s.settle); err != nil {
		s.emit(Event{T: "needs", Why: "failed",
			Detail: "could not open " + s.origin + ": " + err.Error()})
		return
	}
	s.record(Step{Kind: "goto", URL: safeURL(finalURL(tabCtx))})
	s.page(tabCtx, tracker, cast)
	if err := cast.start(tabCtx, s.opt.w(), s.opt.h()); err == nil {
		castDone := make(chan struct{})
		go func() { defer close(castDone); s.streamCast(tabCtx, cast) }()
		defer func() { cancelTab(); <-castDone }()
	} else {
		s.emit(Event{T: "needs", Why: "failed",
			Detail: "the browser opened but will not share its screen (" +
				err.Error() + "); clicks still reach the page, but you " +
				"cannot see it"})
	}

	for {
		select {
		case <-s.closed:
			return
		case <-ctx.Done():
			return
		case cmd := <-s.cmd:
			switch cmd.A {
			case "stop":
				return

			case "start", "nav":
				if !webURL(cmd.URL) || safeURL(cmd.URL) != cmd.URL {
					s.emit(Event{T: "needs", Why: "failed",
						Detail: "not an http(s) URL"})
					continue
				}
				u, err := url.Parse(cmd.URL)
				if err == nil && originKey(u) != s.origin {
					// Refused, not followed. See the note on `origin`:
					// this is the recording's own scoping, and the
					// server's flow allowlist is the second half.
					s.refused()
					s.emit(Event{T: "needs", Why: "failed",
						Detail: "this recording is for " + s.origin +
							"; " + originKey(u) + " is a different site"})
					continue
				}
				s.flushObserved()
				if err := navigate(tabCtx, cmd.URL, s.settle); err != nil {
					s.emit(Event{T: "needs", Why: "failed",
						Detail: "could not open the requested page"})
					continue
				}
				s.record(Step{Kind: "goto", URL: safeURL(finalURL(tabCtx))})
				s.page(tabCtx, tracker, cast)

			case "act", "mark":
				s.eventMu.Lock()
				s.mark = cmd.A == "mark"
				s.eventMu.Unlock()
				if err := clickPoint(tabCtx, cmd.X, cmd.Y); err != nil {
					s.emit(Event{T: "needs", Why: "failed", Detail: "the click did not land"})
					continue
				}
				time.Sleep(s.settle)
				s.page(tabCtx, tracker, cast)

			case "key":
				if cmd.Keys == "Tab" || cmd.Keys == "Enter" {
					s.flushObserved()
				}
				if err := pressKey(tabCtx, cmd.Keys); err != nil {
					s.emit(Event{T: "needs", Why: "failed", Detail: err.Error()})
					continue
				}
				time.Sleep(s.settle)
				s.page(tabCtx, tracker, cast)

			case "human":
				if cmd.Text == "" {
					continue
				}
				s.eventMu.Lock()
				s.activeName = cmd.Name
				s.eventMu.Unlock()
				if err := typeText(tabCtx, cmd.Text); err != nil {
					s.emit(Event{T: "needs", Why: "failed", Detail: "typing failed"})
				}
				// Browser event delivery precedes the reply to this barrier.
				_ = chromedp.Run(tabCtx, chromedp.Evaluate("true", nil))
				s.flushObserved()
				s.eventMu.Lock()
				s.activeName = ""
				s.eventMu.Unlock()
				time.Sleep(s.settle)
				s.page(tabCtx, tracker, cast)
			}
		}
	}
}

// A recording step comes from the trusted DOM event in an isolated world.
// The controlling command only supplies an optional secret reference; it
// cannot produce a click or fill when Chromium fires no matching event.
func recordingScript() string {
	return `(() => {
      const selectorFor = ` + jsSelectorFor + `;
      const emit = (kind, e) => {
        if (!e.isTrusted || window !== window.top) return;
        let el = e.target;
        if (kind === 'click') el = el.closest?.('button,a,input,textarea,select,[role=button]') || el;
        if (kind === 'input' && !el.matches?.('input:not([type=checkbox]):not([type=radio]):not([type=button]):not([type=submit]),textarea,select')) return;
        const [selector, why] = selectorFor(el);
        __oddjobEvent(JSON.stringify({kind:kind === 'input' && el.matches?.(` + quote(otpSelector) + `) ? 'human' : kind, selector, why}));
      };
      document.addEventListener('click', e => emit('click', e), true);
      document.addEventListener('input', e => emit('input', e), true);
    })()`
}

func (s *Session) record(step Step) {
	s.note(step)
	s.emit(Event{T: "step", Step: step})
}

func (s *Session) flushObserved() {
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	s.flushLocked()
}

func (s *Session) flushLocked() {
	if s.pending != nil {
		s.record(*s.pending)
		s.pending = nil
	}
}

func (s *Session) observe(payload string) {
	var e struct{ Kind, Selector, Why string }
	if json.Unmarshal([]byte(payload), &e) != nil {
		return
	}
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	if e.Selector == "" {
		if e.Kind == "click" {
			s.refused()
			s.emit(Event{T: "need_selector", Detail: "that click was not recorded: " + e.Why})
		}
		return
	}
	switch e.Kind {
	case "click":
		s.flushLocked()
		if s.mark {
			s.marker = e.Selector
			s.mark = false
			return
		}
		s.record(Step{Kind: "click", Selector: e.Selector})
	case "human":
		if s.pending == nil || s.pending.Kind != "human" || s.pending.Selector != e.Selector {
			s.flushLocked()
		}
		s.pending = &Step{Kind: "human", Selector: e.Selector}
	case "input":
		if s.pending != nil && s.pending.Selector != e.Selector {
			s.flushLocked()
		}
		s.pending = &Step{Kind: "fill", Selector: e.Selector, Secret: s.activeName}
	}
}

// Marking a visible element establishes the actual positive condition to
// replay. Neither a cookie nor the disappearance of a password field is
// sufficient: public pages routinely satisfy both.
func (s *Session) page(ctx context.Context, t *StatusTracker, c *screencast) {
	s.eventMu.Lock()
	marker := s.marker
	s.eventMu.Unlock()
	if !s.sawCheck {
		f := facts(ctx, t.get(), s.origin)
		if f.MFA && !s.mfaShown {
			s.emit(Event{T: "needs", Why: "mfa", Detail: "the application requires a one-time code"})
			s.mfaShown = true
		}
		if !f.MFA {
			s.mfaShown = false
		}
		if marker != "" {
			check := Step{Kind: "check", Expect: "authenticated", Selector: marker, URL: safeURL(f.FinalURL)}
			f.Positive = visible(ctx, marker) && OriginKey(f.FinalURL) == s.origin
			var jar []map[string]any
			if f.Status >= 200 && f.Status < 400 && !f.PasswordField && !f.MFA && f.SessionCookie && f.Positive && AnonymousDenied(ctx, s.opt, s.origin, check) {
				jar = CookieProof(ctx, s.opt, s.origin, check, cookiesFor(ctx, s.origin))
			}
			if len(jar) > 0 {
				s.sawCheck = true
				f.FinalURL = OriginKey(f.FinalURL)
				s.emit(Event{T: "session", Facts: &f, Cookies: jar})
				s.record(check)
			} else {
				s.eventMu.Lock()
				s.marker = ""
				s.eventMu.Unlock()
				s.emit(Event{T: "needs", Why: "failed", Detail: "the signed-in element was not private to this session"})
			}
		}
	}
	u, title := finalURL(ctx), Title(ctx)
	s.stateMu.Lock()
	s.location, s.title = u, title
	s.stateMu.Unlock()
	s.emit(Event{T: "page", URL: safeURL(u), Title: title,
		Status: t.get(), Screenshot: c.latest()})
}

// streamCast pushes frames at a rate a person can follow. EveryNthFrame
// bounds the source; this bounds the wire.
func (s *Session) streamCast(ctx context.Context, c *screencast) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.closed:
			return
		case <-tick.C:
			frame := c.latest()
			if frame == "" || frame == last {
				continue
			}
			last = frame
			s.emit(Event{T: "page", URL: safeURL(finalURL(ctx)), Title: Title(ctx),
				Screenshot: frame})
		}
	}
}
