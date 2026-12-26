package tasks

// params: which query parameters does this page react to that nothing links to?
//
// Written here rather than taken from Arjun (AGPL-3.0) or x8 (GPL-3.0); no
// code or word list of theirs is used. The method is the general one: learn
// how the page answers a parameter it cannot know, then send many candidate
// names per request and halve each group that answers differently.
//
// Values are short random tokens. Nothing here is an attack string, and
// only GET is used, so forms and JSON bodies are not covered.

import (
	"context"
	"fmt"
	"net/http"
	neturl "net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	paramsBudget  = 150
	paramsTimeout = 15 * time.Minute
	maxFoundParam = 25
	maxPageNames  = 60
)

// paramNames are the names tried on every page: words web applications
// commonly read from a query string.
var paramNames = strings.Fields(`
id uid user userid user_id username name email account account_id customer
client member profile role group org tenant owner author
q query search s term keyword keywords filter filters sort sortby order
orderby order_by dir direction asc desc page p per_page pagesize page_size
limit offset start end from to count size max min cursor
url uri link href src source dest destination target redirect redirect_uri
redirect_url return return_url returnurl returnto return_to next continue
goto back callback cb jsonp ref referer referrer forward out
file filename path folder directory doc document download attachment
template tpl theme skin layout view include load read
action act do cmd command func function method mode op operation task step
type kind category cat tag tags status state format output export import
lang language locale country region currency timezone tz
debug test testing dev trace verbose log level env config settings preview
draft admin internal beta feature flag enable disable show hide
token key api_key apikey auth session sid code nonce hash sig signature
data json xml payload body content text message msg title subject comment
description value val var param params args field fields column columns table
select where date time year month day week since until timestamp
host hostname domain ip port server site service endpoint proxy
item items product product_id order_id invoice post post_id article news
event report report_id case ticket project version v build module plugin
width height w h color image img icon width_px x y z lat lng lon
print pdf raw html embed iframe popup window modal tab section menu
error err success info warning alert notice
`)

var nameAttr = regexp.MustCompile(`(?i)<(?:input|select|textarea|button)\b[^>]{0,500}?\bname\s*=\s*["']?([A-Za-z_][\w.\[\]-]{0,48})`)

func runParams(ctx context.Context, args map[string]any, _ string) Result {
	return runWebCheck(ctx, args, "params", paramsBudget, paramsTimeout, findParams)
}

// pageShape is what a page's answer looks like once the parts that echo our
// own request are removed.
type pageShape struct {
	status   int
	ctype    string
	location string
	words    int
	lines    int
	title    string
	cookies  string
}

var titleTag = regexp.MustCompile(`(?is)<title[^>]*>(.{0,300}?)</title`)

func shapeOf(a *checkAnswer, sent map[string]string) pageShape {
	body, loc := a.Body, a.Location
	// Names and values we sent, in the forms a page echoes them in.
	for k, v := range sent {
		body = strings.ReplaceAll(body, k+"="+v, "")
		body = strings.ReplaceAll(body, v, "")
		loc = strings.ReplaceAll(loc, k+"="+v, "")
		loc = strings.ReplaceAll(loc, v, "")
	}
	loc = strings.TrimRight(loc, "?&")
	for strings.Contains(loc, "&&") {
		loc = strings.ReplaceAll(loc, "&&", "&")
	}
	loc = strings.ReplaceAll(loc, "?&", "?")
	s := pageShape{status: a.Status, ctype: a.contentType(), location: loc,
		words: len(strings.Fields(body)), lines: strings.Count(body, "\n")}
	if m := titleTag.FindStringSubmatch(body); m != nil {
		s.title = strings.TrimSpace(m[1])
	}
	var names []string
	for _, c := range (&http.Response{Header: a.Header}).Cookies() {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	s.cookies = strings.Join(slices.Compact(names), ",")
	return s
}

// baseline is what the page looks like for a parameter it cannot know, and
// which of its features are steady enough to compare.
type baseline struct {
	shape                                            pageShape
	location, words, lines, title, cookies, reflects bool
}

func learnPage(shapes []pageShape) (baseline, bool) {
	b := baseline{shape: shapes[0], location: true, words: true, lines: true, title: true, cookies: true}
	for _, s := range shapes[1:] {
		if s.status != b.shape.status || s.ctype != b.shape.ctype {
			return b, false
		}
		b.location = b.location && s.location == b.shape.location
		b.words = b.words && s.words == b.shape.words
		b.lines = b.lines && s.lines == b.shape.lines
		b.title = b.title && s.title == b.shape.title
		b.cookies = b.cookies && s.cookies == b.shape.cookies
	}
	return b, true
}

// differs says what changed, or "" when nothing comparable did.
func (b baseline) differs(s pageShape) string {
	switch {
	case s.status != b.shape.status:
		return fmt.Sprintf("status %d instead of %d", s.status, b.shape.status)
	case s.ctype != b.shape.ctype:
		return fmt.Sprintf("content type %q instead of %q", s.ctype, b.shape.ctype)
	case b.location && s.location != b.shape.location:
		return "a different redirect"
	case b.title && s.title != b.shape.title:
		return "a different page title"
	case b.cookies && s.cookies != b.shape.cookies:
		return "different cookies are set"
	case b.lines && s.lines != b.shape.lines:
		return fmt.Sprintf("%d lines instead of %d", s.lines, b.shape.lines)
	case b.words && s.words != b.shape.words:
		return fmt.Sprintf("%d words instead of %d", s.words, b.shape.words)
	}
	return ""
}

// ask sends these names with a fresh value each.
func askParams(ctx context.Context, p *prober, u *neturl.URL, names []string) (*checkAnswer, map[string]string, error) {
	sent := make(map[string]string, len(names))
	for _, n := range names {
		sent[n] = marker()
	}
	a, err := p.get(ctx, withParams(u, sent))
	return a, sent, err
}

func randomNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = marker()
	}
	return out
}

func findParams(ctx context.Context, p *prober, u *neturl.URL) checkResult {
	// One page twice and a page with a full group of unknown names, so a
	// server that dislikes long query strings is noticed before it is
	// mistaken for one that knows the parameter.
	var (
		base    baseline
		first   *checkAnswer
		size    int
		lastErr string
	)
	for _, try := range []int{40, 12, 4} {
		var shapes []pageShape
		reflects := false
		for _, n := range []int{1, try, 1} {
			a, sent, err := askParams(ctx, p, u, randomNames(n))
			if err != nil {
				return untested("", "%v", trimErr(err))
			}
			if first == nil {
				first = a
			}
			for _, v := range sent {
				reflects = reflects || strings.Contains(a.Body, v)
			}
			shapes = append(shapes, shapeOf(a, sent))
		}
		b, ok := learnPage(shapes)
		if ok && (b.words || b.lines) {
			base, size = b, try
			base.reflects = reflects
			break
		}
		lastErr = "the page answers differently every time, so a parameter that changes it cannot be told apart"
	}
	if size == 0 {
		return untested("", "%s", lastErr)
	}
	if first.Status >= 500 || first.Status == http.StatusNotFound || first.Status == http.StatusUnauthorized {
		return untested("", "the page answers HTTP %d", first.Status)
	}

	known := u.Query()
	var names []string
	add := func(n string) {
		if _, have := known[n]; !have && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	for i, m := range nameAttr.FindAllStringSubmatch(first.Body, -1) {
		if i >= maxPageNames {
			break
		}
		add(m[1])
	}
	for _, n := range paramNames {
		add(n)
	}

	res := checkResult{State: stateNotFound}
	tried, stopped := 0, ""
	var walk func(group []string) bool
	walk = func(group []string) bool {
		a, sent, err := askParams(ctx, p, u, group)
		if err != nil {
			stopped = trimErr(err)
			return false
		}
		// A name whose own value comes back is known by itself, unless
		// this page echoes any query string at all.
		var rest []string
		for _, n := range group {
			if !base.reflects && strings.Contains(a.Body, sent[n]) {
				if ok, err := confirmReflected(ctx, p, u, n); err != nil {
					stopped = trimErr(err)
					return false
				} else if ok {
					res.Params = append(res.Params, foundParam{Name: n, How: "reflected",
						Detail: "its value appears in the page; an unknown parameter's does not"})
					continue
				}
			}
			rest = append(rest, n)
		}
		why := base.differs(shapeOf(a, sent))
		if why == "" || len(rest) == 0 {
			return true
		}
		if len(rest) == 1 && len(group) == 1 {
			ok, err := confirmChange(ctx, p, u, rest[0], base)
			if err != nil {
				stopped = trimErr(err)
				return false
			}
			if ok {
				res.Params = append(res.Params, foundParam{Name: rest[0], How: "changes the response", Detail: why})
			}
			return true
		}
		if len(rest) == 1 {
			return walk(rest)
		}
		return walk(rest[:len(rest)/2]) && walk(rest[len(rest)/2:])
	}
	for i := 0; i < len(names) && len(res.Params) < maxFoundParam; i += size {
		group := names[i:min(i+size, len(names))]
		if !walk(group) {
			break
		}
		tried += len(group)
	}

	res.Info = map[string]any{"names_tried": tried, "names_total": len(names)}
	if len(res.Params) > 0 {
		res.State = stateFound
	}
	if stopped != "" {
		res.Info["stopped"] = stopped
		if res.State != stateFound {
			// Part of the list was tried. "Not found" would claim all of it.
			res.State = stateUntested
			res.Reason = fmt.Sprintf("stopped after %d of %d names: %s", tried, len(names), stopped)
		}
	}
	return res
}

func confirmReflected(ctx context.Context, p *prober, u *neturl.URL, name string) (bool, error) {
	a, sent, err := askParams(ctx, p, u, []string{name})
	if err != nil {
		return false, err
	}
	return strings.Contains(a.Body, sent[name]), nil
}

// confirmChange repeats the request, and repeats the control after it: a
// site that was deployed mid-scan changes for every parameter at once.
func confirmChange(ctx context.Context, p *prober, u *neturl.URL, name string, b baseline) (bool, error) {
	a, sent, err := askParams(ctx, p, u, []string{name})
	if err != nil {
		return false, err
	}
	if b.differs(shapeOf(a, sent)) == "" {
		return false, nil
	}
	c, sent, err := askParams(ctx, p, u, randomNames(1))
	if err != nil {
		return false, err
	}
	return b.differs(shapeOf(c, sent)) == "", nil
}
