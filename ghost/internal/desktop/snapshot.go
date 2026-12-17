//go:build linux

package desktop

// Snapshot and the observer bridge.
//
// # One evaluation, one round trip
//
// The whole page in a single expression that yields a JSON string. A dozen
// round trips would be a dozen moments, and the page changes between them.
//
// # The bridge carries its own URL
//
// The script reports `location.href` with every event, so nothing downstream has
// to ask the browser where it is while answering the browser -- see the header
// of trace_cdp.go for the deadlock that follows from asking.

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
)

// jsPageState reads the page as an agent needs it: candidate selectors, what is
// visible, the forms, and whether a credential or one-time-code field is
// present.
const jsPageState = `() => {
  const vis = (e) => {
    if (!e) return false;
    const r = e.getBoundingClientRect();
    const s = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' &&
           s.display !== 'none' && s.opacity !== '0';
  };
  const q = (v) => String(v).replace(/["\\]/g, '\\$&');
  const ok = (s) => { try { return document.querySelectorAll(s).length === 1; } catch (e) { return false; } };
  const stable = (el) => {
    const tag = el.tagName ? el.tagName.toLowerCase() : '';
    if (!tag) return '';
    const id = el.getAttribute && el.getAttribute('id');
    if (id && id.length <= 64 && !/[0-9]{3,}/.test(id) && /^[A-Za-z][\w:.-]*$/.test(id)) {
      const s = '#' + CSS.escape(id);
      if (ok(s)) return s;
    }
    for (const a of ['name', 'data-testid', 'data-test', 'data-qa', 'aria-label']) {
      const v = el.getAttribute && el.getAttribute(a);
      if (!v || v.length > 120) continue;
      const s = tag + '[' + a + '="' + q(v) + '"]';
      if (ok(s)) return s;
    }
    if (tag === 'input') {
      const t = el.getAttribute('type');
      if (t) { const s = 'input[type="' + q(t) + '"]'; if (ok(s)) return s; }
    }
    return '';
  };
  const text = (el) => (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 80);
  const out = {url: location.href, title: document.title, forms: 0, selectors: [], visible: [], requesterror: false};
  const seenSel = new Set(), seenVis = new Set();
  const els = Array.from(document.querySelectorAll('a,button,input,select,textarea,[role=button],h1,h2,h3,p[id],[id][role],[data-testid]')).filter(vis);
  for (const el of els) {
    const s = stable(el);
    if (s && !seenSel.has(s) && out.selectors.length < 40) { seenSel.add(s); out.selectors.push(s); }
    const t = text(el);
    if (t && !seenVis.has(t) && out.visible.length < 30) { seenVis.add(t); out.visible.push(t); }
  }
  out.forms = document.querySelectorAll('form').length;
  out.password_field = Array.from(document.querySelectorAll('input[type=password]')).some(vis);
  out.mfa = Array.from(document.querySelectorAll('input[autocomplete="one-time-code"],input[name="otp" i],input[name="mfa" i],input[id="otp" i],input[id="mfa" i]')).some(vis);
  return JSON.stringify(out);
}`

// pageState is what jsPageState yields.
type pageState struct {
	URL           string   `json:"url"`
	Title         string   `json:"title"`
	PasswordField bool     `json:"password_field"`
	MFA           bool     `json:"mfa"`
	Forms         int      `json:"forms"`
	Selectors     []string `json:"selectors"`
	Visible       []string `json:"visible"`
}

// snapshot records a changed application page and returns its current facts.
func (t *tracer) snapshot(ctx context.Context) *pageState {
	var raw string
	if err := chromedp.Run(ctx, chromedp.Evaluate("("+jsPageState+")()", &raw)); err != nil {
		return nil
	}
	var st pageState
	if json.Unmarshal([]byte(raw), &st) != nil || !t.sameOrigin(st.URL) {
		return nil
	}
	st.Selectors = bound(st.Selectors, maxSelPage)
	st.Visible = bound(st.Visible, maxVisible)
	t.mu.Lock()
	changed := !reflect.DeepEqual(t.lastPage, &st)
	t.lastPage = &st
	t.mu.Unlock()
	if changed {
		t.fire(&event{Kind: "page", URL: safeEventURL(st.URL), Title: truncate(st.Title, 120), PasswordField: st.PasswordField,
			MFA: st.MFA, Forms: st.Forms, Selectors: st.Selectors, Visible: st.Visible, Markers: st.Selectors})
	}
	return &st
}

func bound(xs []string, n int) []string {
	out := make([]string, 0, n)
	seen := map[string]bool{}
	for _, x := range xs {
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, truncate(x, 160))
		if len(out) >= n {
			break
		}
	}
	return out
}

// jsOddjobEvents is the observer, installed into the isolated world
// `oddjob-recorder` on every document.
//
// Every message carries the document URL from `location.href`: the listener
// runs in the page and already knows it, and asking the browser instead would
// block the goroutine that delivers the binding call.
const jsOddjobEvents = `(() => {
  if (window.__oddjobLiveInstalled) return;
  window.__oddjobLiveInstalled = true;
  const selectorFor = ` + jsSelectorFor + `;
  const mfaNames = ['otp','mfa','totp','onetime','authenticator'];
  const isMfa = (el) => {
    const ac = (el.getAttribute && el.getAttribute('autocomplete')) || '';
    const n = ((el.getAttribute && (el.getAttribute('name') || el.getAttribute('id'))) || '').toLowerCase();
    return /one-time-code/i.test(ac) || mfaNames.includes(n);
  };
  const send = (o) => { o.url = location.href; o.ts = Date.now() / 1000;
    try { __oddjobLive(JSON.stringify(o)); } catch (e) { /* session ended */ } };
  const onInput = (e) => {
    if (!e.isTrusted || window !== window.top) return;
    const el = e.target;
    if (!el || !el.matches) return;
    if (!el.matches('input:not([type=checkbox]):not([type=radio]):not([type=button]):not([type=submit]),textarea,select')) return;
    const [selector, why] = selectorFor(el);
    send({kind: 'input', selector, why,
          value: String(el.value == null ? '' : el.value),
          input_type: (el.getAttribute('type') || el.tagName.toLowerCase()),
          autocomplete: el.getAttribute('autocomplete') || '',
          mfa: isMfa(el), name: el.getAttribute('name') || ''});
  };
  const onClick = (e) => {
    if (!e.isTrusted || window !== window.top) return;
    let el = e.target;
    if (el && el.closest) el = el.closest('button,a,input,select,textarea,[role=button]') || el;
    const [selector, why] = selectorFor(el);
    send({kind: 'click', selector, why, tag: el && el.tagName ? el.tagName.toLowerCase() : ''});
  };
  const onSubmit = (e) => {
    if (!e.isTrusted || window !== window.top) return;
    const [selector, why] = selectorFor(e.target);
    send({kind: 'submit', selector, why});
  };
  for (const [type, fn] of [['input', onInput], ['change', onInput],
                            ['click', onClick], ['submit', onSubmit]]) {
    document.addEventListener(type, fn, true);
  }
})()`

// jsSelectorFor is the stable-selector rule, the same one the replay uses.
const jsSelectorFor = `(el) => {
  if (!el || el.nodeType !== 1) return ["", "no element"];
  const ok = (s) => { try { return document.querySelectorAll(s).length === 1; } catch (e) { return false; } };
  const q = (v) => String(v).replace(/["\\]/g, '\\$&');
  const id = el.getAttribute && el.getAttribute('id');
  if (id && id.length <= 64 && !/[0-9]{3,}/.test(id) && /^[A-Za-z][\w:.-]*$/.test(id)) {
    const s = '#' + CSS.escape(id);
    if (ok(s)) return [s, ""];
  }
  const tag = el.tagName ? el.tagName.toLowerCase() : '';
  for (const a of ['name', 'data-testid', 'data-test', 'data-qa', 'aria-label']) {
    const v = el.getAttribute && el.getAttribute(a);
    if (!v || v.length > 120) continue;
    const s = tag + '[' + a + '="' + q(v) + '"]';
    if (ok(s)) return [s, ""];
  }
  const type = el.getAttribute && el.getAttribute('type');
  if (tag && type) {
    const s = tag + '[type="' + q(type) + '"]';
    if (ok(s)) return [s, ""];
  }
  return ["", "no stable selector (element has no id, name, test hook or unique type)"];
}`

// liveEvent is the bridge's message.
type liveEvent struct {
	Kind         string  `json:"kind"`
	URL          string  `json:"url"`
	TS           float64 `json:"ts"`
	Selector     string  `json:"selector"`
	Why          string  `json:"why"`
	Tag          string  `json:"tag"`
	Value        string  `json:"value"`
	InputType    string  `json:"input_type"`
	Autocomplete string  `json:"autocomplete"`
	MFA          bool    `json:"mfa"`
	Name         string  `json:"name"`
}

// observe turns one bridge message into trace events.
//
// No browser call: the URL came with the message, and the element is named by
// the selector the page computed in the isolated world.
func (s *Session) observe(t *tracer, payload string) {
	var e liveEvent
	if json.Unmarshal([]byte(payload), &e) != nil {
		return
	}
	if !t.sameOrigin(e.URL) {
		// A binding call from another origin is not a page in this
		// session's application, and the trace does not record what
		// another site's page typed into itself.
		return
	}
	url := safeEventURL(e.URL)
	switch e.Kind {
	case "click", "submit":
		if e.Selector == "" {
			t.fire(&event{Kind: "error", Scope: "record", URL: url,
				Error: "not recorded: " + e.Why, Tag: e.Tag})
			return
		}
		t.fire(&event{Kind: "click", TS: e.TS, URL: url, Selector: e.Selector, Tag: e.Tag})
	case "input":
		if e.Selector == "" {
			t.fire(&event{Kind: "error", Scope: "record", URL: url,
				Error: "not recorded: " + e.Why, Name: e.Name})
			return
		}
		ev := &event{Kind: "input", TS: e.TS, URL: url, Selector: e.Selector,
			Tag: e.Tag, InputType: e.InputType, Autocomplete: e.Autocomplete,
			MFA: e.MFA, Name: e.Name}
		if e.MFA {
			// Kept so an operator's "yes, that was me" is evidenced, cut
			// hard: an OTP is six to eight characters.
			ev.Value = ptr(truncate(e.Value, 16))
		} else {
			ev.Value = ptr(truncate(e.Value, 512))
		}
		t.fire(ev)
	}
}

// isInputSelector guards a value that arrives for something that is not a
// field. Kept as a function so the rule is in one place if it is needed again.
func isInputSelector(sel string) bool {
	return strings.HasPrefix(sel, "input[") || strings.HasPrefix(sel, "textarea[") ||
		strings.Contains(sel, "#") || strings.Contains(sel, "[name=")
}

// snapshotNow is `tracer.snapshot` from outside the dispatch goroutine.
//
// It exists because the loop's context is the DETACHED one (the tab outlives the
// start), while `chromedp.Run` wants the executor-bearing context. Passing the
// wrong one answers "invalid context" and the page is never reported -- which
// shipped once, as a session whose trace had HTTP events and no page at all.
func (s *Session) snapshotNow(t *tracer) {
	s.stateMu.Lock()
	tab := s.tab
	s.stateMu.Unlock()
	if tab == nil {
		return
	}
	ctx, cancel := context.WithTimeout(tab, 2*time.Second)
	defer cancel()
	t.snapshot(ctx)
}
