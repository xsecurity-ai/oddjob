package tasks

import (
	"context"
	"fmt"
	"net/netip"
	neturl "net/url"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/projectdiscovery/httpx/runner"

	"github.com/xsecurity-ai/oddjob/ghost/internal/portscan"
)

// Accounting for httpx: every target ends as a result or as a reason (#44).
//
// The library loses targets without a word in three places: its own match
// and filter options, a target it cannot parse, and a temp folder it
// cannot write its target list to. Each is handled here instead.

// httpxFilter is -mc, -fc and friends, applied here so that an answer
// they remove is counted.
type httpxFilter struct {
	matchCode, dropCode, matchLen, dropLen [][2]int
	matchText, dropText                    []string
	matchRe, dropRe                        []*regexp.Regexp
}

// intRanges reads httpx's "200,300-399".
func intRanges(s string) ([][2]int, error) {
	var out [][2]int
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		lo, hi, ranged := strings.Cut(p, "-")
		a, err := strconv.Atoi(strings.TrimSpace(lo))
		b := a
		if err == nil && ranged {
			b, err = strconv.Atoi(strings.TrimSpace(hi))
		}
		if err != nil || b < a {
			return nil, fmt.Errorf("%q is not a list of numbers", s)
		}
		out = append(out, [2]int{a, b})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%q is not a list of numbers", s)
	}
	return out, nil
}

func inRanges(n int, r [][2]int) bool {
	for _, p := range r {
		if n >= p[0] && n <= p[1] {
			return true
		}
	}
	return false
}

// drops reports whether the task's own filters remove this answer.
func (f *httpxFilter) drops(r runner.Result) bool {
	if len(f.matchCode) > 0 && !inRanges(r.StatusCode, f.matchCode) ||
		len(f.dropCode) > 0 && inRanges(r.StatusCode, f.dropCode) ||
		len(f.matchLen) > 0 && !inRanges(r.ContentLength, f.matchLen) ||
		len(f.dropLen) > 0 && inRanges(r.ContentLength, f.dropLen) {
		return true
	}
	if len(f.matchText)+len(f.dropText)+len(f.matchRe)+len(f.dropRe) == 0 {
		return false
	}
	text := joinResponse(r.RawHeaders, r.ResponseBody)
	low := strings.ToLower(text)
	has := func(words []string) bool {
		for _, w := range words {
			if strings.Contains(low, strings.ToLower(w)) {
				return true
			}
		}
		return false
	}
	if len(f.matchText) > 0 && !has(f.matchText) || has(f.dropText) {
		return true
	}
	for _, re := range f.matchRe {
		if !re.MatchString(text) {
			return true
		}
	}
	for _, re := range f.dropRe {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}

// httpxTargets writes the task's targets the way httpx reads them, and
// explains each one it could not read.
func httpxTargets(ctx context.Context, tg []string) (out []string, bad map[string]int) {
	bad = map[string]int{}
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, raw := range tg {
		// httpx splits "a,b" itself but reports nothing for "a,".
		for _, t := range strings.Split(raw, ",") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if p, err := netip.ParsePrefix(strings.Trim(t, "[]")); err == nil && p.Addr().Is6() {
				addrs, err := portscan.ExpandTargets(ctx, []string{p.String()})
				if err != nil {
					bad["IPv6 range too large, "+err.Error()]++
					continue
				}
				for _, a := range addrs {
					add(bracket6(a.String()))
				}
				continue
			}
			if a, ok := addr6(subjectHost(t)); ok && a.Zone() != "" {
				bad["httpx cannot use an IPv6 zone id (the %... part)"]++
				continue
			}
			if u, err := neturl.Parse(t); strings.Contains(t, "://") && (err != nil || u.Hostname() == "") {
				bad["not a usable URL"]++
				continue
			}
			add(bracket6(t))
		}
	}
	return out, bad
}

// tempWritable checks the folder httpx keeps its target list in. When it
// cannot be created httpx ends the whole process, and when it is full
// httpx drops the targets and finishes clean.
func tempWritable() error {
	f, err := os.CreateTemp("", "httpx-check-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(make([]byte, 64*1024))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
