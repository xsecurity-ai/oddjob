//go:build linux

package desktop

// The trace: what the browser DID, read from DevTools.
//
// # Where an interaction comes from
//
// The page's DOM can name an element, and the browser's own input is what
// proves a person touched it. Both are used, and neither alone:
//
//   - A recording script runs in a NAMED ISOLATED WORLD on every document. It
//     listens in the capture phase for `click`, `input` and `submit`, refuses
//     anything whose `isTrusted` is false, and reports the element's stable
//     selector, its current value, its `autocomplete` and whether it is a
//     one-time code. Page script cannot see or replace it.
//
//   - The event carries the DOCUMENT URL, from `location.href` INSIDE the
//     listener. That is the whole reason: answering "where was this click?"
//     with a DevTools call would make the protocol reader wait for a reply it
//     is itself delivering, which deadlocks on the first real click. Nothing
//     in this package calls the browser from a listener.
//
// # One-time codes
//
// A filled one-time code is marked `mfa: true` and carries its `autocomplete`,
// so the server can save a HUMAN CHECKPOINT instead of a recorded fill. An OTP
// has expired before any replay starts.
//
// # HTTP, and when it is emitted
//
// A request event is kept under its request id until it finishes, and the
// `http` event is fired from `LoadingFinished` with the request body, the
// response body and the caps all known. A redirect reuses the request id, so
// the pending entry is replaced rather than merged -- the POST that a login
// redirect follows is the one place a signup's password shows up.
//
// Outside the session's origin the fact is recorded and the values are not:
// no request body, no response body, no headers, except the ones this process
// put there itself (a loopback URL of our own is never in that category).
//
// # `ts`
//
// Numeric seconds, because the server storing it assumes seconds.

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/xsecurity-ai/oddjob/ghost/internal/livedriver"
)

const (
	maxTraceEvents = 2000
	maxHTTPItems   = 400
	maxBody        = 4096
	maxRequestB    = 2048
	maxHeaders     = 40
	maxHeaderValue = 512
	maxSelPage     = 40
	maxVisible     = 30
	maxSettle      = 900 * time.Millisecond
)

// event is one trace line, in the server's vocabulary.
type event struct {
	Kind string  `json:"kind"`
	TS   float64 `json:"ts"`
	URL  string  `json:"url,omitempty"`

	// click
	Selector string `json:"selector,omitempty"`
	Tag      string `json:"tag,omitempty"`
	Name     string `json:"name,omitempty"`

	// input
	Value        *string `json:"value,omitempty"`
	InputType    string  `json:"input_type,omitempty"`
	Autocomplete string  `json:"autocomplete,omitempty"`
	MFA          bool    `json:"mfa,omitempty"`

	// page
	Title         string   `json:"title,omitempty"`
	Dialog        string   `json:"dialog,omitempty"`
	PasswordField bool     `json:"password_field,omitempty"`
	Forms         int      `json:"forms,omitempty"`
	Selectors     []string `json:"selectors,omitempty"`
	Visible       []string `json:"visible,omitempty"`
	Markers       []string `json:"markers,omitempty"`

	// http
	Method          string            `json:"method,omitempty"`
	Status          int               `json:"status,omitempty"`
	Mime            string            `json:"mime,omitempty"`
	RequestHeaders  map[string]string `json:"request_headers,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	RequestBody     string            `json:"request_body,omitempty"`
	ResponseBody    string            `json:"response_body,omitempty"`
	Truncated       bool              `json:"truncated,omitempty"`
	Resource        string            `json:"resource,omitempty"`
	// RedirectTo is where a 3xx sent the browser, for the request it
	// replaced: the login POST in a sign-in flow is exactly this event.
	RedirectTo string `json:"redirect_to,omitempty"`

	// error
	Scope string `json:"scope,omitempty"`
	Error string `json:"error,omitempty"`
}

// pending is one request in flight. Chromium can reuse its ID on redirect.
type pending struct {
	id                network.RequestID
	url, method, body string
	req               map[string]string
	cut, reqTruncated bool
	order             int
	response          *parkedResponse
}

type tracer struct {
	origin           string
	emit             func(*event)
	mu               sync.Mutex
	inflight         map[network.RequestID]*pending
	seq              int
	origins          map[string]bool
	emitted, dropped int
	truncated        bool
	lastEventTS      float64
	firstError       string
	errors           int
	lastPage         *pageState
	status           int
	finalURL         string
}

func newTracer(origin string, emit func(*event)) *tracer {
	return &tracer{origin: origin, emit: emit, inflight: make(map[network.RequestID]*pending), origins: make(map[string]bool)}
}

func (t *tracer) fire(e *event) {
	if e.TS == 0 {
		e.TS = float64(time.Now().UnixNano()) / 1e9
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.emitted >= maxTraceEvents {
		t.dropped++
		return
	}
	t.emitted++
	t.truncated = t.truncated || e.Truncated
	t.lastEventTS = e.TS
	t.emit(e)
}

// sameOrigin reports whether a URL belongs to the session's application.
func (t *tracer) sameOrigin(raw string) bool { return seenOrigin(raw, t.origin) }

func seenOrigin(raw, origin string) bool {
	return raw != "" && livedriver.OriginKey(raw) == origin
}

// rememberRequest puts a request in the table, REPLACING any entry with the
// same id.
//
// Replacing is the redirect case: Chromium reuses the request id for the
// followed request, and the next `RequestWillBeSent` for that id is a new
// request whose body is the one a login POST carries.
func (t *tracer) rememberRequest(p *pending) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq++
	p.order = t.seq
	if _, exists := t.inflight[p.id]; !exists && len(t.inflight) >= maxHTTPItems {
		oldest := p
		for _, candidate := range t.inflight {
			if candidate.order < oldest.order {
				oldest = candidate
			}
		}
		delete(t.inflight, oldest.id)
		t.dropped++
	}
	t.inflight[p.id] = p
}

// takeRequest removes and returns a request.
func (t *tracer) takeRequest(id network.RequestID) *pending {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.inflight[id]
	delete(t.inflight, id)
	return p
}

// addRequestHeaders merges `RequestWillBeSentExtraInfo`, which arrives
// separately and often AFTER the response for a fast request.
func (t *tracer) addRequestHeaders(id network.RequestID, h network.Headers) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.inflight[id]
	if p == nil || p.req == nil {
		return
	}
	for k, v := range boundHeaders(h) {
		if len(p.req) >= maxHeaders {
			p.reqTruncated = true
			break
		}
		p.req[k] = v
	}
}

// originOf records every origin the browser addressed.
func (t *tracer) originOf(raw string) {
	o := livedriver.OriginKey(raw)
	if o == "" {
		return
	}
	t.mu.Lock()
	if len(t.origins) < 32 {
		t.origins[o] = true
	}
	t.mu.Unlock()
}

// noteError keeps the first navigation/launch error, and counts the rest.
func (t *tracer) noteError(text string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.errors++
	if t.firstError == "" {
		t.firstError = text
	}
}

// TraceFacts is the `trace_end` payload.
type TraceFacts struct {
	// Schema says which revision of this document a reader is looking at.
	Schema        int    `json:"schema"`
	Origin        string `json:"origin"`
	SessionCookie bool   `json:"session_cookie"`
	// Events is how many were emitted, Truncated whether the bound was hit,
	// Dropped how many the sink refused.
	Events    int  `json:"events"`
	Truncated bool `json:"truncated"`
	Dropped   int  `json:"dropped"`
	// FinalURL and FinalStatus are what the tab was on at `finish`.
	FinalURL    string `json:"final_url,omitempty"`
	FinalStatus int    `json:"status"`
	Title       string `json:"title,omitempty"`
	// PasswordField and MFA describe the last page.
	PasswordField bool `json:"password_field"`
	MFA           bool `json:"mfa"`
	// Origins is every origin the browser addressed.
	Origins []string `json:"origins,omitempty"`
	// Error is the first navigation/launch error, and Errors how many.
	Error  string `json:"error,omitempty"`
	Errors int    `json:"errors,omitempty"`
	// LastEventTS is the last event's time, for a server that wants to
	// know the trace is complete rather than merely present.
	LastEventTS float64 `json:"last_event_ts,omitempty"`
	// Cookies is how many cookies the session's browser held for its
	// origin: -1 when they could not be counted. NOT the jar itself -- see
	// `Session.cookieList`.
	Cookies int `json:"cookie_count,omitempty"`
}

func (t *tracer) facts(page *pageState) TraceFacts {
	t.mu.Lock()
	defer t.mu.Unlock()
	f := TraceFacts{Schema: 1, Origin: t.origin, FinalURL: t.finalURL, FinalStatus: t.status,
		Events: t.emitted, Dropped: t.dropped, Truncated: t.truncated || t.dropped > 0,
		Error: t.firstError, Errors: t.errors, LastEventTS: t.lastEventTS}
	for o := range t.origins {
		f.Origins = append(f.Origins, o)
	}
	if page != nil {
		f.FinalURL = safeEventURL(page.URL)
		f.Title = truncate(page.Title, 120)
		f.PasswordField = page.PasswordField
		f.MFA = page.MFA
	} else if f.Error == "" {
		f.Error = "could not read the final application page"
	}
	return f
}

// boundHeaders keeps at most maxHeaders names, values truncated.
func boundHeaders(h network.Headers) map[string]string {
	out := make(map[string]string)
	for k, v := range h {
		if len(out) >= maxHeaders {
			out["x-oddjob-truncated"] = "more headers not shown"
			break
		}
		s, ok := v.(string)
		if !ok {
			s = jsonOf(v)
		}
		if len(s) > maxHeaderValue {
			s = s[:maxHeaderValue] + "…"
		}
		out[strings.ToLower(truncate(k, 120))] = s
	}
	return out
}

// boundBody truncates and sanitises a body.
func boundBody(b []byte, text bool, limit int) (string, bool) {
	if len(b) == 0 {
		return "", false
	}
	cut := len(b) > limit
	if cut {
		b = b[:limit]
	}
	if text {
		return sanitizeText(b), cut
	}
	s := base64.StdEncoding.EncodeToString(b)
	if cut {
		s += "…(base64, truncated)"
	}
	return s, cut
}

// sanitizeText removes what cannot travel as JSON text: NUL and the other
// control characters a binary body can hold.
func sanitizeText(b []byte) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == '\n' || c == '\t' || c == '\r' || (c >= 0x20 && c != 0x7f) {
			out = append(out, c)
			continue
		}
		out = append(out, ' ')
	}
	return string(out)
}

// isTextMime decides whether a body is quoted or base64'd.
func isTextMime(mime string) bool {
	mime = strings.ToLower(mime)
	if mime == "" || strings.HasPrefix(mime, "text/") {
		return true
	}
	for _, s := range []string{"json", "javascript", "xml", "x-www-form-urlencoded",
		"graphql", "yaml", "csv"} {
		if strings.Contains(mime, s) {
			return true
		}
	}
	return false
}

// safeEventURL keeps the shape of a URL and drops what must not travel:
// userinfo (a password in a URL), the query and the fragment. Paths are kept --
// `/admin/users` is the evidence.
func safeEventURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return ""
	}
	u.RawQuery, u.Fragment, u.ForceQuery = "", "", false
	return u.String()
}

// truncate keeps a string within a bound, visibly.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// jsonOf renders a header value that is not a string.
func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}
