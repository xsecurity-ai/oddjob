package tasks

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	neturl "net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/portscan"
	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// IPv6 targets, for every runner that sends to one.
//
// A host with no working IPv6 gets "no route" or silence from every
// IPv6 address, which reads as "nothing there". So those targets are
// taken out before the tool starts and named as NOT TESTED, and a task
// with nothing else left fails instead of finishing clean.

// noIPv6Mark is what the server and a reader look for.
const noIPv6Mark = "NOT TESTED"

var ipv6State atomic.Pointer[recon.IPv6]

// SetIPv6 records the agent's last check of its own IPv6.
func SetIPv6(v recon.IPv6) { ipv6State.Store(&v) }

// Swapped by tests.
var (
	hasRoute6 = portscan.Routable6
	lookupIPs = func(ctx context.Context, name string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	}
)

// maxFamilyLookups bounds the names one task looks up to learn which
// address family they are on, and familyLookupTime the time it takes.
const (
	maxFamilyLookups = 200
	familyLookupTime = 30 * time.Second
)

// ipv6Kinds are the kinds that send traffic to their subjects.
var ipv6Kinds = map[string]bool{
	"nmap": true, "masscan": true, "portscan": true, "httpx": true,
	"nuclei": true, "nuclei_tech": true, "nuclei_confirm": true,
	"nuclei_dast": true, "katana": true, "gobuster": true, "vhost": true,
	"screenshot": true, "browse": true, "browser_replay": true, "replay": true, "testssl": true, "poc": true,
	"params": true, "xss": true, "jwt_active": true, "graphql": true, "smb_shares": true,
}

// urlKinds put their subject in a URL, where an IPv6 literal needs
// brackets.
var urlKinds = map[string]bool{
	"httpx": true, "nuclei": true, "nuclei_tech": true, "nuclei_confirm": true,
	"nuclei_dast": true, "katana": true, "gobuster": true, "vhost": true,
	"screenshot": true, "params": true, "xss": true, "jwt_active": true, "graphql": true,
}

// subjectKeys is every argument a runner reads its subjects from.
var subjectKeys = []string{"targets", "target", "url", "urls", "host", "hosts"}

// reach6 reports whether this host can test an IPv6 address: a route to
// it, and for a public one a check that found IPv6 working. An internal
// address only needs the route, because that check is about the internet.
func reach6(ctx context.Context, a netip.Addr) bool {
	if !hasRoute6(ctx, a) {
		return false
	}
	v := ipv6State.Load()
	return v == nil || v.OK || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
}

// subjectHost is the host of a subject in any form a task uses: a URL,
// host, host:port, address, [address]:port or range (its first address).
func subjectHost(s string) string {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(strings.Trim(s, "[]")); err == nil {
		return p.Addr().String()
	}
	if i := strings.Index(s, "://"); i >= 0 {
		if u, err := neturl.Parse(s); err == nil {
			return u.Hostname()
		}
		s = s[i+3:]
	}
	s, _, _ = strings.Cut(s, "/")
	if _, err := netip.ParseAddr(s); err == nil {
		return s
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.Trim(s, "[]")
}

// addr6 parses an IPv6 literal, bracketed or not. An IPv4-mapped one is
// IPv4 on the wire and is not reported.
func addr6(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s), "[]"))
	return a, err == nil && a.Is6() && !a.Is4In6()
}

// bracket6 writes a bare IPv6 literal the way a URL needs it, and leaves
// everything else alone. A tool given 2001:db8::1 otherwise reads the
// last group as a port.
func bracket6(s string) string {
	if a, ok := addr6(s); ok {
		return "[" + a.String() + "]"
	}
	return s
}

// guardIPv6 takes the subjects this host cannot reach over IPv6 out of
// args. -> what to add to the summary, and a result when nothing is left.
func guardIPv6(ctx context.Context, kind string, args map[string]any) (string, *Result) {
	if !ipv6Kinds[kind] {
		return "", nil
	}
	lctx, cancel := context.WithTimeout(ctx, familyLookupTime)
	defer cancel()
	// Any public address does: is a name's IPv6 side worth looking up?
	works := reach6(lctx, netip.MustParseAddr("2001:4860:4860::8888"))

	type verdict struct{ drop, partial bool }
	seen := map[string]verdict{}
	looked, skipped := 0, 0
	judge := func(host string) verdict {
		if v, ok := seen[host]; ok {
			return v
		}
		var v verdict
		if a, ok := addr6(host); ok {
			v.drop = !reach6(lctx, a)
		} else if _, err := netip.ParseAddr(host); err != nil && host != "" && !works {
			if looked >= maxFamilyLookups || lctx.Err() != nil {
				skipped++
			} else {
				looked++
				ips, _ := lookupIPs(lctx, host)
				four, six := false, false
				for _, ip := range ips {
					if ip.Unmap().Is4() {
						four = true
					} else if !reach6(lctx, ip) {
						six = true
					} else {
						four = true // reachable over IPv6, e.g. an internal network
					}
				}
				v = verdict{drop: six && !four, partial: six && four}
			}
		}
		seen[host] = v
		return v
	}

	var dropped, partial []string
	kept := 0
	noted := map[string]bool{}
	for _, key := range subjectKeys {
		all := list(args, key)
		if len(all) == 0 {
			continue
		}
		keep := make([]any, 0, len(all))
		changed := false
		for _, s := range all {
			v := judge(subjectHost(s))
			if v.drop {
				if !noted[s] {
					dropped = append(dropped, s)
				}
			} else {
				k := s
				if urlKinds[kind] {
					k = bracket6(s)
				}
				keep = append(keep, k)
				changed = changed || k != s
				if v.partial && !noted[s] {
					partial = append(partial, s)
				}
			}
			noted[s] = true
		}
		kept += len(keep)
		if changed || len(keep) < len(all) {
			args[key] = keep
		}
	}
	if len(dropped) == 0 && len(partial) == 0 {
		return "", nil
	}
	why := "this Ghost has no working IPv6"
	if v := ipv6State.Load(); v != nil && !v.OK && v.Note != "" {
		why += " (" + v.Note + ")"
	}
	if kept == 0 {
		r := failed("%s: %s over IPv6: %s. Nothing is known about: %s",
			kind, noIPv6Mark, why, someOf(dropped))
		return "", &r
	}
	var bits []string
	if len(dropped) > 0 {
		bits = append(bits, fmt.Sprintf("%d IPv6 target(s): %s", len(dropped), someOf(dropped)))
	}
	if len(partial) > 0 {
		bits = append(bits, fmt.Sprintf("the IPv6 side of %d name(s), tested over IPv4 only: %s",
			len(partial), someOf(partial)))
	}
	note := noIPv6Mark + ": " + strings.Join(bits, "; ") + " — " + why
	if skipped > 0 {
		note += fmt.Sprintf("; %d more name(s) were not checked for IPv6", skipped)
	}
	return note, nil
}

// someOf names the first of a list, and says how many are left out.
func someOf(l []string) string {
	const most = 20
	if len(l) <= most {
		return strings.Join(l, " ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(l[:most], " "), len(l)-most)
}

// nameFamilies looks up the names among an nmap task's subjects and
// returns those with only IPv6 addresses, and those with both. nmap scans
// a name over IPv4 unless it is run with -6.
func nameFamilies(ctx context.Context, tg []string) (only6, both []string) {
	lctx, cancel := context.WithTimeout(ctx, familyLookupTime)
	defer cancel()
	looked := 0
	for _, t := range tg {
		if _, err := netip.ParseAddr(t); err == nil || strings.ContainsAny(t, "/*,") {
			continue
		}
		if looked >= maxFamilyLookups || lctx.Err() != nil {
			break
		}
		looked++
		ips, err := lookupIPs(lctx, t)
		if err != nil {
			continue
		}
		four, six := false, false
		for _, ip := range ips {
			if ip.Unmap().Is4() {
				four = true
			} else {
				six = true
			}
		}
		switch {
		case six && !four:
			only6 = append(only6, t)
		case six:
			both = append(both, t)
		}
	}
	return only6, both
}
