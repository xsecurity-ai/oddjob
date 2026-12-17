//go:build linux

package desktop

// The trace's source: one chromedp browser attached to the sandboxed Chromium.
//
// # The rule this file follows
//
// A listener runs on the goroutine that reads the browser's protocol messages.
// A `chromedp.Run` from inside one waits for a reply that the SAME goroutine has
// to deliver, so a single call there deadlocks everything after it -- the first
// real click was enough to show it. Therefore NO listener here calls the
// browser. Everything that needs a reply is either already in the event (the
// document URL, the element's backend node id) or is fetched by a goroutine
// that the listener merely starts, after the event has been handled.

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
	"github.com/xsecurity-ai/oddjob/ghost/internal/livedriver"
)

// attachTrace connects to the browser the jail started and starts reading it.
func (s *Session) attachTrace(ctx context.Context, port string) error {
	id, err := firstPageTarget(ctx, port)
	if err != nil {
		return err
	}
	allocCtx, cancelAlloc := chromedp.NewRemoteAllocator(ctx, "ws://127.0.0.1:"+port)
	tabCtx, cancelTab := chromedp.NewContext(allocCtx, chromedp.WithTargetID(id))
	s.stateMu.Lock()
	s.tab = tabCtx
	s.stateMu.Unlock()

	t := newTracer(s.origin, s.emitTrace)
	s.tracer = t

	chromedp.ListenTarget(tabCtx, func(ev any) { s.dispatch(tabCtx, t, ev) })

	if err := chromedp.Run(tabCtx,
		network.Enable().WithMaxTotalBufferSize(8<<20).WithMaxResourceBufferSize(2<<20),
		page.Enable(), runtime.Enable(),
	); err != nil {
		cancelTab()
		cancelAlloc()
		return fmt.Errorf("the browser's DevTools endpoint did not answer: %w", err)
	}
	// The observer and the binding it calls, BEFORE navigation: the
	// application's first document is then observed like every later one.
	if err := chromedp.Run(tabCtx, chromedp.ActionFunc(func(ctx context.Context) error {
		if err := runtime.AddBinding("__oddjobLive").
			WithExecutionContextName("oddjob-recorder").Do(ctx); err != nil {
			return err
		}
		_, err := page.AddScriptToEvaluateOnNewDocument(jsOddjobEvents).
			WithWorldName("oddjob-recorder").Do(ctx)
		return err
	})); err != nil {
		cancelTab()
		cancelAlloc()
		return fmt.Errorf("the browser would not install the event observer: %w", err)
	}
	// The same-origin gate the replay uses, so a page that redirects off the
	// application is stopped before the cross-origin document commits.
	if err := livedriver.GateRequests(tabCtx, s.origin); err != nil {
		cancelTab()
		cancelAlloc()
		return fmt.Errorf("the browser origin could not be enforced: %w", err)
	}
	s.cancelTrace = func() { cancelTab(); cancelAlloc() }
	return nil
}

// firstPageTarget asks the browser which page it opened.
func firstPageTarget(ctx context.Context, port string) (target.ID, error) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var last error
	for {
		list, err := listTargets(cctx, port)
		if err == nil && len(list) > 0 {
			for _, t := range list {
				if t.Type == "page" && t.ID != "" && t.URL == "about:blank" {
					return t.ID, nil
				}
			}
		}
		last = err
		select {
		case <-cctx.Done():
			if last != nil {
				return "", fmt.Errorf("could not list Chromium tabs: %w", last)
			}
			return "", fmt.Errorf("no visible startup tab opened in Chromium")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// emitTrace puts one event on the session's single ordered feed.
func (s *Session) emitTrace(e *event) {
	s.deliver(map[string]any{"t": "trace", "event": e})
}

// snapshotLoop re-reads the page every second and a half, in its own goroutine.
func (s *Session) snapshotLoop(ctx context.Context, t *tracer) {
	// One snapshot straight away: the page from `Start` is already loaded, and
	// a loop that only looks every 1.5s would hand an agent a blank page.
	s.snapshotNow(t)
	tick := time.NewTicker(1500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.done:
			return
		case <-tick.C:
			s.snapshotNow(t)
		}
	}
}

// dispatch is the event switch. NOTHING here calls the browser.
func (s *Session) dispatch(tab context.Context, t *tracer, ev any) {
	switch e := ev.(type) {

	case *page.EventFrameNavigated:
		if e.Frame == nil || e.Frame.ParentID != "" {
			return
		}
		url := safeEventURL(e.Frame.URL)
		if url == "" {
			return
		}
		t.mu.Lock()
		t.finalURL = url
		t.mu.Unlock()
		t.fire(&event{Kind: "navigation", URL: url})
		t.originOf(e.Frame.URL)
		if !t.sameOrigin(e.Frame.URL) {
			s.noteNavigationError(t, e.Frame.URL)
		}

	case *page.EventJavascriptDialogOpening:
		// The operator answers the native dialog over RFB. CDP snapshots have
		// their own deadline and cannot force a choice or stall the relay.
		if t.sameOrigin(e.URL) {
			t.fire(&event{Kind: "page", URL: safeEventURL(e.URL), Dialog: e.Type.String()})
		}

	case *page.EventFileChooserOpened:
		t.fire(&event{Kind: "page",
			Title: "file chooser opened; the sandbox offers only its own empty directories"})

	case *runtime.EventBindingCalled:
		if e.Name == "__oddjobLive" {
			s.observe(t, e.Payload)
		}

	case *runtime.EventExceptionThrown:
		if e.ExceptionDetails != nil {
			t.fire(&event{Kind: "error", Scope: "page",
				Error: truncate(e.ExceptionDetails.Text, 300)})
		}

	case *network.EventRequestWillBeSent:
		if e.Request == nil {
			return
		}
		t.originOf(e.Request.URL)
		// A redirect is a NEW request that reuses the old id, and the
		// response it follows belongs to the OLD one. Finalise the old
		// request here, with its own redirect response and body, before
		// `rememberRequest` replaces it: the POST a login redirect follows
		// is the one request whose body matters most.
		if e.RedirectResponse != nil {
			if old := t.takeRequest(e.RequestID); old != nil {
				r := old.response
				if r == nil {
					r = &parkedResponse{}
				}
				r.status = int(e.RedirectResponse.Status)
				r.mime = e.RedirectResponse.MimeType
				r.headers = nil
				if t.sameOrigin(old.url) {
					r.headers = boundHeaders(e.RedirectResponse.Headers)
				}
				r.resource = e.Type.String()
				t.fire(redirectEvent(old, r, r.headers["location"]))
			}
		}
		var body []byte
		var headers map[string]string
		if t.sameOrigin(e.Request.URL) {
			headers = boundHeaders(e.Request.Headers)
			for _, entry := range e.Request.PostDataEntries {
				if entry == nil {
					continue
				}
				// `Bytes` is BASE64 of the binary body on the wire, not the
				// body: appending it would record base64 text in place of
				// `email=a%40b`. Decoded here; undecodable is recorded as
				// undecodable rather than as something else.
				if dec, err := base64.StdEncoding.DecodeString(entry.Bytes); err == nil {
					body = append(body, dec...)
				}
			}
		}
		b, cut := boundBody(body, true, maxRequestB)
		t.rememberRequest(&pending{id: e.RequestID, url: e.Request.URL,
			method: e.Request.Method, req: headers,
			body: b, cut: cut})
		if e.Type == network.ResourceTypeDocument && !t.sameOrigin(e.Request.URL) {
			t.fire(&event{Kind: "error", Scope: "navigation",
				Error: "a document was requested from " +
					livedriver.OriginKey(e.Request.URL) + ", outside " + t.origin})
		}

	case *network.EventRequestWillBeSentExtraInfo:
		t.addRequestHeaders(e.RequestID, e.Headers)

	case *network.EventResponseReceived:
		// The event is fired on LoadingFinished, when the body is there
		// too. Here the response is parked.
		if e.Response == nil {
			return
		}
		t.mu.Lock()
		if p := t.inflight[e.RequestID]; p != nil {
			p.response = &parkedResponse{status: int(e.Response.Status), mime: e.Response.MimeType, resource: e.Type.String()}
			if t.sameOrigin(e.Response.URL) {
				p.response.headers = boundHeaders(e.Response.Headers)
			}
		}
		if e.Type == network.ResourceTypeDocument && string(e.FrameID) == string(chromedp.FromContext(tab).Target.TargetID) {
			t.status = int(e.Response.Status)
		}
		t.mu.Unlock()

	case *network.EventLoadingFinished:
		p := t.takeRequest(e.RequestID)
		if p == nil {
			return
		}
		r := p.response
		// The body is fetched by a goroutine, which then fires the event:
		// the event carries the body it was about.
		s.mu.Lock()
		if s.busyBodies >= 16 {
			s.mu.Unlock()
			s.fireHTTP(t, p, r, nil, "response body capture limit reached")
			return
		}
		s.busyBodies++
		s.mu.Unlock()
		go s.finishHTTP(tab, t, p, r, e.RequestID)

	case *network.EventLoadingFailed:
		p := t.takeRequest(e.RequestID)
		if p == nil {
			return
		}
		r := p.response
		s.fireHTTP(t, p, r, nil, truncate(e.ErrorText, 200))
		if e.Type == network.ResourceTypeDocument && !e.Canceled {
			t.noteError(truncate(e.ErrorText, 200))
			t.fire(&event{Kind: "error", Scope: "navigation", URL: safeEventURL(p.url), Error: truncate(e.ErrorText, 200)})
		}
	}
}

// finishHTTP fetches a response body and fires the `http` event.
//
// In a goroutine, because `getResponseBody` needs a reply from the browser and
// only works after loading finished. Its failure is not the event's: a body
// that cannot be read still leaves a request, a status and headers worth
// recording.
func (s *Session) finishHTTP(tab context.Context, t *tracer, p *pending,
	r *parkedResponse, id network.RequestID) {

	defer func() { s.mu.Lock(); s.busyBodies--; s.mu.Unlock() }()
	var body []byte
	var bodyErr error
	if r != nil && t.sameOrigin(p.url) && r.status != 204 && r.status != 304 {
		bctx, cancel := context.WithTimeout(tab, 5*time.Second)
		body, bodyErr = getResponseBody(bctx, id)
		cancel()
	}
	s.fireHTTP(t, p, r, body, errText(bodyErr))
}

// fireHTTP assembles and fires one `http` event.
func (s *Session) fireHTTP(t *tracer, p *pending, r *parkedResponse,
	body []byte, failure string) {

	ev := &event{Kind: "http", URL: safeEventURL(p.url), Method: p.method}
	if r != nil {
		ev.Status, ev.Mime, ev.Resource = r.status, r.mime, r.resource
	}
	same := t.sameOrigin(p.url)
	if same {
		ev.RequestHeaders = p.req
		ev.RequestBody = p.body
		ev.Truncated = p.cut || p.reqTruncated
	} else {
		// A request outside the application: the fact that it happened,
		// and nothing about what it carried. A CDN's headers name
		// infrastructure the engagement did not ask about.
		ev.RequestHeaders = nil
		ev.RequestBody = ""
		ev.ResponseHeaders = nil
		ev.ResponseBody = ""
		ev.Error = "outside origin: request and response values not recorded"
	}
	if r != nil && same {
		ev.ResponseHeaders = r.headers
		if isTextMime(ev.Mime) || len(body) > 0 {
			var cut bool
			ev.ResponseBody, cut = boundBody(body, isTextMime(ev.Mime), maxBody)
			ev.Truncated = ev.Truncated || cut
		}
	}
	if failure != "" {
		ev.Error = failure
	}
	t.fire(ev)
}

// parkedResponse is a response waiting for its body.
type parkedResponse struct {
	status   int
	mime     string
	headers  map[string]string
	resource string
}

// redirectEvent is the request a redirect REPLACED, fired before its successor
// takes the id.
//
// No body: Chromium does not give a redirect's response body, and a redirect
// with a body is a page that is not following it. The request's own body is
// here, which is what a login POST has.
func redirectEvent(p *pending, r *parkedResponse, location string) *event {
	ev := &event{Kind: "http", URL: safeEventURL(p.url), Status: r.status,
		Mime: r.mime, Resource: r.resource, RedirectTo: location}
	same := p.req != nil
	if same {
		// `rememberRequest` only keeps a request whose headers it could
		// bound, and those are the same-origin ones.
		ev.Method = p.method
		ev.RequestHeaders = p.req
		ev.RequestBody = p.body
		ev.Truncated = p.cut || p.reqTruncated
		ev.ResponseHeaders = r.headers
	} else {
		ev.Method = p.method
		ev.Error = "outside origin: request and response values not recorded"
	}
	return ev
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return truncate(err.Error(), 200)
}

// noteNavigationError records that the tab went somewhere it may not.
func (s *Session) noteNavigationError(t *tracer, raw string) {
	detail := "the browser left " + t.origin + " for " + livedriver.OriginKey(raw)
	t.noteError(detail)
	t.fire(&event{Kind: "error", Scope: "navigation", URL: safeEventURL(raw),
		Error: detail})
}
