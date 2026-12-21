package tasks

// dnsx — bulk DNS resolution through ProjectDiscovery's dnsx LIBRARY.
//
// Why a library and not the dnsx binary: the same rule amass, gobuster
// and katana follow. dnsx is a Go package under a permissive licence
// (github.com/projectdiscovery/dnsx/libs/dnsx), so linking it means an
// agent needs no extra binary on the host and nothing to install — it is
// absent from `tools.Known` and `INSTALLABLE` on purpose, exactly like
// amass. The note in internal/tools/tools.go ("dnsx is the one of the
// five worth having … returns when it has a runner") is this runner.
//
// What it adds over the built-in `nslookup` runner (recon.NSLookup, the
// Go resolver): CNAME-chain following (retryabledns returns the whole
// chain, not just the first hop), parallel bulk resolution against a
// trusted resolver set, and wildcard filtering — a zone that answers
// every name with the same address would otherwise turn a word list into
// hundreds of bogus "resolved" hosts.
//
// Output contract: the SAME `[]*recon.Lookup` JSON that nslookup emits.
// That is deliberate and is what makes dnsx a drop-in richer resolver —
// the server already reviews that shape (lookups.LOOKUP_KINDS: addresses
// are gated onto existing in-scope targets through the forward-lookup
// review, NEVER created out of scope) and already stores its records
// (app/dnsrecords.store). One contract, one set of parsers, no second
// importer to drift.

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"strings"
	"time"

	miekg "github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/retryabledns"

	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// dnsxResolvers is the resolver set dnsx queries, in dnsx's "proto:host:port"
// form. A package var so a test can point it at its own server, the same
// pattern recon.Resolvers follows. Empty means: the host's own resolvers
// from /etc/resolv.conf, then dnsx's trusted public fallbacks.
var dnsxResolvers []string

// dnsxQuestionTypes is every record type dnsx asks for each name. The
// same breadth recon.AllRecords covers, limited to what retryabledns
// parses into typed fields so the records reach the importer intact.
var dnsxQuestionTypes = []uint16{
	miekg.TypeA, miekg.TypeAAAA, miekg.TypeCNAME, miekg.TypeMX,
	miekg.TypeNS, miekg.TypeTXT, miekg.TypeSOA, miekg.TypeSRV,
	miekg.TypeCAA, miekg.TypePTR,
}

// resolversForDnsx formats the resolver list dnsx wants.
//
// dnsx takes "udp:1.1.1.1:53"; the host's resolv.conf gives "1.1.1.1".
// A bare "host:port" is accepted by retryabledns too, but formatting it
// as udp is what the library's own defaults do, so we match them.
func resolversForDnsx() []string {
	if len(dnsxResolvers) > 0 {
		return dnsxResolvers
	}
	var out []string
	if cfg, err := miekg.ClientConfigFromFile("/etc/resolv.conf"); err == nil {
		for _, s := range cfg.Servers {
			out = append(out, "udp:"+net.JoinHostPort(s, cfg.Port))
		}
	}
	// Trusted public fallbacks, appended rather than relied on: a host's
	// own resolver may see split-horizon names a public one cannot.
	return append(out, dnsx.DefaultResolvers...)
}

// toLookup turns one retryabledns answer into the recon.Lookup the server
// already knows how to read. Both the legacy per-type fields (which the
// forward review and the records importer read) and the flat Records list
// (richer, same as nslookup's) are populated, so an older or newer server
// finds what it looks for.
func toLookup(query string, d *retryabledns.DNSData) *recon.Lookup {
	l := &recon.Lookup{Query: strings.TrimSuffix(strings.ToLower(query), ".")}
	l.A = d.A
	l.AAAA = d.AAAA
	// retryabledns returns the whole CNAME chain. recon.Lookup.CNAME is a
	// single string by contract (the server reads the first hop), so the
	// head goes there and the full chain into Records below.
	if len(d.CNAME) > 0 {
		l.CNAME = strings.TrimSuffix(strings.ToLower(d.CNAME[0]), ".")
	}
	l.MX = d.MX
	l.NS = d.NS
	l.TXT = d.TXT
	l.PTR = d.PTR

	add := func(rtype string, vals ...string) {
		for _, v := range vals {
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			l.Records = append(l.Records, recon.Record{
				Type: rtype, Name: l.Query,
				Value: strings.TrimSuffix(v, "."), TTL: d.TTL,
			})
		}
	}
	add("A", d.A...)
	add("AAAA", d.AAAA...)
	add("CNAME", d.CNAME...)
	add("MX", d.MX...)
	add("NS", d.NS...)
	add("TXT", d.TXT...)
	add("SRV", d.SRV...)
	add("CAA", d.CAA...)
	add("PTR", d.PTR...)
	for _, s := range d.SOA {
		add("SOA", strings.TrimSpace(s.NS+" "+s.Mbox))
	}
	sort.Slice(l.Records, func(i, j int) bool {
		if l.Records[i].Type != l.Records[j].Type {
			return l.Records[i].Type < l.Records[j].Type
		}
		return l.Records[i].Value < l.Records[j].Value
	})
	return l
}

// randomLabel is a name that should not exist, for wildcard probing.
func randomLabel() string {
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 16)
	for i := range b {
		b[i] = alpha[rand.Intn(len(alpha))] //nolint:gosec // G404: not security, just an unlikely label
	}
	return string(b)
}

// wildcardAddrs probes a zone for wildcard DNS: a zone that answers a
// made-up name with addresses answers EVERY name with them, so those
// addresses are evidence of nothing. Returns the set of addresses the
// zone hands back for names that do not exist.
//
// Two probes, and only addresses seen in BOTH count — one fluke answer
// (a captive portal, a stub resolver) is not a wildcard. Nil on any error
// means "could not determine", which filters nothing: the safe direction,
// because dropping a real host is worse than keeping a wildcard one.
func wildcardAddrs(d *dnsx.DNSX, zone string) map[string]bool {
	zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	if zone == "" {
		return nil
	}
	sets := make([]map[string]bool, 0, 2)
	for i := 0; i < 2; i++ {
		data, err := d.QueryMultiple(randomLabel() + "." + zone)
		if err != nil || data == nil {
			return nil
		}
		s := map[string]bool{}
		for _, a := range append(append([]string{}, data.A...), data.AAAA...) {
			s[a] = true
		}
		if len(s) == 0 {
			// This probe said the made-up name does not resolve, which
			// is a zone WITHOUT a wildcard. Nothing to filter.
			return nil
		}
		sets = append(sets, s)
	}
	out := map[string]bool{}
	for a := range sets[0] {
		if sets[1][a] {
			out[a] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// parentZone is the registrable-ish parent used for wildcard probing:
// the last two labels. Not a PSL lookup — a wildcard is configured per
// zone and the last two labels are where one usually sits; probing one
// label deeper would miss a wildcard set at the apex.
func parentZone(name string) string {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	parts := strings.Split(name, ".")
	if len(parts) < 2 {
		return ""
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// isWildcard reports whether every address this name resolved to is a
// wildcard address — i.e. the name has addresses and not one of them is
// distinct from what the zone hands any made-up name. A name that also
// has a CNAME, or an address outside the wildcard set, is kept.
func isWildcard(l *recon.Lookup, wild map[string]bool) bool {
	if len(wild) == 0 || l.CNAME != "" {
		return false
	}
	addrs := append(append([]string{}, l.A...), l.AAAA...)
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if !wild[a] {
			return false
		}
	}
	return true
}

func runDnsx(ctx context.Context, args map[string]any, _ string) Result {
	qs := subjects(args, "queries", "query", "names", "name")
	if len(qs) == 0 {
		return failed("dnsx needs `targets` (or `query`/`queries`)")
	}

	opts := dnsx.DefaultOptions
	opts.BaseResolvers = resolversForDnsx()
	opts.QuestionTypes = dnsxQuestionTypes
	opts.QueryAll = true
	opts.MaxRetries = 2
	opts.Timeout = 5 * time.Second
	client, err := dnsx.New(opts)
	if err != nil {
		return failed("dnsx init: %v", err)
	}

	// Wildcard filtering is on by default and probed once per parent zone
	// in the batch, not once per name. Off when the caller says so: an
	// operator resolving a single known host does not need it, and a
	// probe is two extra queries per zone.
	filter := boolOr(args, "wildcard_filter", true)
	wildByZone := map[string]map[string]bool{}
	if filter {
		for _, q := range qs {
			if z := parentZone(q); z != "" {
				if _, done := wildByZone[z]; !done {
					wildByZone[z] = wildcardAddrs(client, z)
				}
			}
		}
	}

	out := make([]*recon.Lookup, 0, len(qs))
	resolved, filtered := 0, 0
	for _, q := range qs {
		data, err := client.QueryMultiple(q)
		if err != nil || data == nil {
			// A failed lookup is a fact about the resolver, not the name.
			// Reported as an error, never as an empty "resolved nothing".
			l := &recon.Lookup{Query: strings.TrimSuffix(strings.ToLower(q), ".")}
			if err != nil {
				l.Error = err.Error()
			} else {
				l.Error = "no answer"
			}
			out = append(out, l)
			continue
		}
		l := toLookup(q, data)
		if filter && isWildcard(l, wildByZone[parentZone(q)]) {
			// A wildcard answer is not a resolution. Dropped from the
			// output entirely so it never reaches the forward review and
			// cannot add a bogus address to a target — the whole reason
			// dnsx is worth having over the plain resolver.
			filtered++
			continue
		}
		if len(l.A)+len(l.AAAA)+len(l.PTR)+len(l.Records) > 0 {
			resolved++
		}
		out = append(out, l)
	}

	sum := fmt.Sprintf("dnsx resolved %d of %d", resolved, len(qs))
	if filtered > 0 {
		sum += fmt.Sprintf(" (%d wildcard answer(s) filtered)", filtered)
	}
	return Result{Status: "done", Output: recon.JSON(out), Summary: sum}
}
