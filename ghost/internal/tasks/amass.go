// Amass, in process, as a library rather than a subprocess.
//
// # Why
//
// The agent used to shell out to whatever `amass` was on the host. On
// our own droplet that was v3.19.2 from a snap, with no configuration,
// and it did not finish a PASSIVE enumeration of `example.com` inside
// five minutes — two and a half of which were system time, so it was
// not waiting on the network, it was thrashing. A real engagement zone
// took sixteen minutes and counting.
//
// None of the knobs that matter are reachable from the v3 command
// line. Recursion, how many DNS queries may be in flight, the query
// rate per resolver and which resolvers to use are all library-level
// settings, and the CLI exposes either nothing or a flag that applies
// only to active mode. So the way to make it faster is to stop talking
// to it through argv.
//
// # What this buys, besides speed
//
//   - No dependency on a binary being installed, at a version nobody
//     chose, behaving differently per host. The enumeration a ghost
//     runs is the one this repository pins.
//   - Results come out of the graph rather than being scraped from
//     stdout. v3 writes prose to the same stream as the names — "No
//     assets were discovered" is a sentence, and it used to be counted
//     as a hostname.
//   - Partial results survive a timeout. A run that is cut off has
//     still found most of what it was going to find, and throwing that
//     away was the old behaviour.
//
// # CGO
//
// amass v4 reaches sqlite through `modernc.org/sqlite` and
// `glebarez/go-sqlite`, both of which are pure Go. The ghost builds
// `CGO_ENABLED=0` for six targets and still does; that is asserted by
// the release build rather than assumed here.

package tasks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/owasp-amass/amass/v4/datasrcs"
	"github.com/owasp-amass/amass/v4/enum"
	"github.com/owasp-amass/amass/v4/systems"
	"github.com/owasp-amass/config/config"
	oam "github.com/owasp-amass/open-asset-model"
	"github.com/owasp-amass/open-asset-model/domain"

	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// Defaults for the knobs the v3 command line did not expose.
//
// These are the whole point of the change, so they are named and
// overridable per task rather than buried.
const (
	// In flight at once. amass defaults this far lower; the work is
	// almost entirely waiting on somebody else's resolver or API, so
	// the ceiling that matters is politeness rather than local CPU.
	defaultMaxDNSQueries = 20000
	// Per resolver, per second. Spread across many resolvers this is
	// well short of what any one of them would consider abuse.
	defaultResolversQPS = 100
)

// Public resolvers appended after the ghost's own, when the task names
// none. Google then Cloudflare, in that order.
//
// score_resolvers and monitor_resolver_rate were asked for alongside
// these. They were amass v3 INI options; the v4 rewrite moved resolver
// scoring and per-resolver rate tracking INTO the owasp-amass/resolve
// library, where they run automatically. config.Config in amass v4.2.0 /
// owasp-amass/config v0.1.5 therefore has NO field for either — not
// because the behaviour is gone, but because it is no longer a toggle.
// The output reports both as "automatic" rather than a misleading false.
var publicResolvers = []string{
	"8.8.8.8", "8.8.4.4", // Google
	"1.1.1.1", "1.0.0.1", // Cloudflare
}

// resolvConf is the file the ghost's own nameservers are read from.
// A var so a test can point it at a fixture.
var resolvConf = "/etc/resolv.conf"

// systemResolvers reads the ghost's own nameservers from resolv.conf.
//
// These go FIRST, ahead of the public ones. This REVERSES the older
// stance (which refused host resolvers outright, to avoid a corporate
// resolver answering for the internal view of a zone): the operator now
// wants the ghost's own view of the zone — a ghost deployed inside a
// client's network must ask that network's resolvers before the public
// fallbacks, or an internal-only name does not resolve at all. The
// split-horizon result is the intended one here, not an accident.
//
// Parse failures are not fatal: a missing or unreadable resolv.conf
// just means the public fallbacks carry the enumeration, which is the
// old behaviour.
func systemResolvers() []string {
	data, err := os.ReadFile(resolvConf)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if ip := net.ParseIP(fields[1]); ip != nil {
				out = append(out, fields[1])
			}
		}
	}
	return out
}

// buildResolvers is the resolver list, de-duplicated, order preserved.
//
// An explicit list from the task wins outright. Otherwise it is the
// ghost's own nameservers (`system`) followed by the public fallbacks.
// Pure so a test does not depend on the host's /etc/resolv.conf.
func buildResolvers(system, explicit []string) []string {
	var src []string
	if len(explicit) > 0 {
		src = explicit
	} else {
		src = append(append([]string{}, system...), publicResolvers...)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(src))
	for _, r := range src {
		r = strings.TrimSpace(r)
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	return out
}

// runAmassLib enumerates one zone with the amass v4 library.
func runAmassLib(ctx context.Context, args map[string]any, _ string) Result {
	// amass enumerates one zone at a time, so more than one is an
	// error rather than a silent drop.
	ds := subjects(args, "domain", "domains")
	if len(ds) == 0 {
		return failed("amass needs `targets` (or `domain`)")
	}
	if len(ds) > 1 {
		return failed(
			"amass takes one domain per task; got %d (%s) — queue one task each",
			len(ds), strings.Join(ds, ", "))
	}
	dom := ds[0]

	// DNS pre-check: if the domain does not resolve at all (NXDOMAIN or
	// no A/AAAA records), skip the full enumeration. This saves minutes
	// of passive-source polling and significant memory on bogus domains
	// that crept into the queue from vhost-sweep artefacts stored in
	// Target.hostnames (e.g. `robots.txt.example.com`).
	if !domainResolves(ctx, dom) {
		return Result{
			ExitCode: 0,
			Output:   fmt.Sprintf("domain %s does not resolve (no A/AAAA records); skipping enumeration", dom),
			Summary:  fmt.Sprintf("amass: %s — no DNS records, skipped", dom),
		}
	}

	cfg := config.NewConfig()
	cfg.AddDomain(dom)
	plan := applyAmassConfig(cfg, args)

	sys, err := systems.NewLocalSystem(cfg)
	if err != nil {
		return failed("amass: %v", err)
	}
	defer func() { _ = sys.Shutdown() }()

	if err := sys.SetDataSources(datasrcs.GetAllSources(sys)); err != nil {
		return failed("amass data sources: %v", err)
	}
	graphs := sys.GraphDatabases()
	if len(graphs) == 0 {
		return failed("amass: no graph database")
	}
	graph := graphs[0]

	// The deadline is ours, not amass's. `Start` returns when the
	// enumeration is done OR when the context is cancelled, and the
	// graph is read either way — a run that was cut off has still
	// found most of what it was going to find, and discarding that was
	// the old behaviour.
	runTimeout := timeout(args, 45*time.Minute)
	runCtx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	started := time.Now()
	e := enum.NewEnumeration(cfg, sys, graph)
	runErr := e.Start(runCtx)

	assets, err := graph.DB.FindByType(oam.FQDN, cfg.CollectionStartTime)
	if err != nil {
		// Only now is the error fatal. Failing on `runErr` before
		// reading the graph would throw away a timed-out run's results.
		if runErr != nil {
			return failed("amass: %v", runErr)
		}
		return failed("amass graph: %v", err)
	}

	seen := map[string]struct{}{}
	recordTypes := map[string][]string{} // name -> sorted list of record type labels
	for _, a := range assets {
		f, ok := a.Asset.(domain.FQDN)
		if !ok {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(f.Name, "."))
		seen[name] = struct{}{}
		// Query the graph for this FQDN's outgoing relations to learn
		// which DNS record types it has. The relation labels are the
		// lowercase rtype strings netmap uses on its edges.
		if rels, err := graph.DB.OutgoingRelations(a, cfg.CollectionStartTime,
			"a_record", "aaaa_record", "cname_record", "mx_record",
			"ns_record", "srv_record", "ptr_record"); err == nil {
			set := map[string]struct{}{}
			for _, r := range rels {
				if r.Type != "" {
					set[r.Type] = struct{}{}
				}
			}
			for rt := range set {
				// Strip the "_record" suffix for a clean label.
				label := strings.TrimSuffix(rt, "_record")
				recordTypes[name] = append(recordTypes[name], label)
			}
		}
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	// Under the zone asked about, and nothing else. The graph holds
	// whatever the sources mentioned, which on a shared certificate is
	// somebody else's estate.
	names = hostnamesUnder(names, dom)

	note := ""
	if runErr != nil {
		// Said, not swallowed. A partial answer presented as a complete
		// one is the coverage gap that gets written up as "no further
		// names exist".
		note = fmt.Sprintf(" (incomplete: %v)", runErr)
	}
	// Sort each name's record types for deterministic output.
	for n := range recordTypes {
		sort.Strings(recordTypes[n])
	}
	return Result{
		Status: "done",
		Output: recon.JSON(map[string]any{
			"domain": dom, "names": names, "mode": plan.mode,
			"complete":     runErr == nil,
			"seconds":      int(time.Since(started).Seconds()),
			"record_types": recordTypes,
			// The configuration this run actually used, so the task output
			// says not just WHAT was found but HOW it was looked for — a
			// zero-result run reads very differently once you can see it
			// was passive with no API keys versus active with brute off.
			"args": map[string]any{
				"mode":              plan.mode,
				"recursive":         cfg.Recursive,
				"min_for_recursive": cfg.MinForRecursive,
				"bruteforce":        cfg.BruteForcing,
				"alterations":       cfg.Alterations,
				// Not config toggles in amass v4 — resolver scoring and
				// per-resolver rate tracking are automatic inside the
				// owasp-amass/resolve library. Reported as "automatic"
				// (not a misleading false) so the block stays a complete
				// record of the knobs asked for. See publicResolvers.
				"score_resolvers":       "automatic",
				"monitor_resolver_rate": "automatic",
				"max_dns_queries":       cfg.MaxDNSQueries,
				"resolvers_qps":         cfg.ResolversQPS,
				"resolvers":             plan.resolvers,
				"wordlist_count":        len(plan.wordlist),
				// Which sources a key was set for — NAMES ONLY, never the
				// key values.
				"keyed_sources":   plan.keyed,
				"timeout_seconds": int(runTimeout.Seconds()),
			},
		}),
		Stderr: strings.TrimSpace(note),
		Summary: fmt.Sprintf("amass found %d name(s) under %s in %ds%s",
			len(names), dom, int(time.Since(started).Seconds()), note),
	}
}

// intArg is a whole number from the task, or `def`.
//
// JSON numbers arrive as float64, which is the only form the server
// ever sends; an int is accepted too so a caller constructing args in
// Go is not surprised. Zero and negative mean "use the default"
// rather than "no queries at all", because the second is a ghost that
// looks alive and finds nothing.
func intArg(args map[string]any, key string, def int) int {
	switch v := args[key].(type) {
	case float64:
		if v > 0 {
			return int(v)
		}
	case int:
		if v > 0 {
			return v
		}
	}
	return def
}

// boolArg is a flag from the task, or `def` when it is absent.
//
// Absent and false are different answers and must stay that way: the
// default here is true, so reading a missing key as false would turn
// recursion off for every task that did not mention it.
func boolArg(args map[string]any, key string, def bool) bool {
	if v, ok := args[key].(bool); ok {
		return v
	}
	return def
}

// amassPlan records the configuration choices a run made, for the task
// output. Kept apart from running the enumeration so it can be tested
// without touching the network.
type amassPlan struct {
	mode      string   // "active" or "passive"
	resolvers []string // the resolver list actually configured
	wordlist  []string // brute-force labels, after de-dup
	keyed     []string // data-source names a key was set for (names only)
}

// applyAmassConfig sets every knob on cfg from the task args and returns
// a record of the choices. Factored out of runAmassLib so the defaults
// (active, brute forcing, alterations, min-for-recursive, resolver
// ordering, the wordlist and the per-source keys) are unit-testable
// without a live enumeration.
func applyAmassConfig(cfg *config.Config, args map[string]any) amassPlan {
	// ACTIVE by default now (operator's call: "running active should be
	// default"). Active enumeration does send traffic to the target's
	// own infrastructure — still a scope decision — but it is the scope
	// gate in Oddjob that decides what a ghost may touch, so the ghost's
	// own default is active and `mode=="passive"` is the opt-out. Both
	// stay selectable. amass reads Passive and Active as a pair, so set
	// both rather than leaving Active at its zero value.
	cfg.Passive = str(args, "mode") == "passive"
	cfg.Active = !cfg.Passive
	// Recursive: follow what the sources turn up rather than stopping
	// at the first level. It is the difference between the zone and a
	// list of the names that happened to be indexed.
	cfg.Recursive = boolArg(args, "recursive", true)
	// Subdomain labels that must be seen before recursive brute forcing
	// descends into a name. 2 rather than amass's default of 1: one
	// stray label off a wildcard should not trigger a full recursive
	// sweep under it.
	cfg.MinForRecursive = intArg(args, "min_for_recursive", 2)
	// Brute forcing and name alterations, both ON by default and both
	// selectable. These are what turn a passive-source list into an
	// enumeration; the wordlist below is what brute forcing walks.
	cfg.BruteForcing = boolArg(args, "bruteforce", true)
	cfg.Alterations = boolArg(args, "alterations", true)
	// Brute-force wordlist: the project's known FQDNs split into unique
	// labels, delivered by Oddjob in `wordlist`. Omitted when none were
	// sent — an empty wordlist is left unset rather than set empty, so
	// brute forcing falls back to amass's own embedded list rather than
	// walking nothing.
	wordlist := dedupLabels(list(args, "wordlist"))
	if len(wordlist) > 0 {
		cfg.Wordlist = wordlist
	}
	cfg.Verbose = false
	cfg.MaxDNSQueries = intArg(args, "max_dns_queries", defaultMaxDNSQueries)
	cfg.ResolversQPS = intArg(args, "resolvers_qps", defaultResolversQPS)
	resolvers := resolversFor(args)
	cfg.AddResolvers(resolvers...)
	// Per-source API keys, so keyed data sources (Shodan, VirusTotal, …)
	// activate. Keyless sources run regardless; `keyed` is names only —
	// the key values are never put in the output.
	keyed := applyDataSourceKeys(cfg, args)

	mode := "active"
	if cfg.Passive {
		mode = "passive"
	}
	return amassPlan{mode: mode, resolvers: resolvers, wordlist: wordlist, keyed: keyed}
}

// resolversFor is the task's resolvers, or the ghost's own nameservers
// ahead of the public fallbacks. See buildResolvers.
func resolversFor(args map[string]any) []string {
	explicit := append(list(args, "resolver"), list(args, "resolvers")...)
	return buildResolvers(systemResolvers(), explicit)
}

// dedupLabels lower-cases, trims and de-duplicates brute-force wordlist
// labels, preserving order. Oddjob already splits the project's FQDNs
// into labels; this is the belt-and-braces clean so a hand-queued task
// cannot feed amass an empty or repeated label.
func dedupLabels(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, w := range in {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// applyDataSourceKeys injects per-source API keys into the amass config
// so keyed data sources activate, and returns the sorted names a key was
// set for (names only — never the values).
//
// Keys arrive from Oddjob as `source_keys`: {"Shodan": "…"} where the
// map KEY is amass's exact data-source name — the `name = "…"` in the
// source's script — which is what config.GetDataSourceConfig and
// GetCredentials match on. A single apikey per source is set; a source
// that needs a username/secret pair instead cannot be driven by this and
// is not in the keyed set Oddjob sends.
func applyDataSourceKeys(cfg *config.Config, args map[string]any) []string {
	raw, ok := args["source_keys"].(map[string]any)
	if !ok || len(raw) == 0 {
		return nil
	}
	dsc := &config.DataSourceConfig{}
	var keyed []string
	for name, v := range raw {
		key, _ := v.(string)
		key = strings.TrimSpace(key)
		name = strings.TrimSpace(name)
		if key == "" || name == "" {
			continue
		}
		ds := &config.DataSource{Name: name}
		// AddCredentials cannot fail for a non-empty account name and a
		// non-nil DataSource; the error is ignored deliberately.
		_ = ds.AddCredentials("oddjob", &config.Credentials{Name: name, Apikey: key})
		dsc.Datasources = append(dsc.Datasources, ds)
		keyed = append(keyed, name)
	}
	if len(keyed) == 0 {
		return nil
	}
	cfg.DataSrcConfigs = dsc
	sort.Strings(keyed)
	return keyed
}

// domainResolves confirms the domain EXISTS in DNS before spending
// minutes on passive-source enumeration. It must answer "is this a real
// zone", not "does its apex have an address" — those are different
// questions, and conflating them skipped exactly the zones amass exists
// to enumerate. A large domain commonly has NO A/AAAA on the apex yet
// has NS, MX, SOA and thousands of subdomains (acme.example is precisely this:
// no apex address, AWS name servers, Proofpoint MX). The old check
// looked only at A/AAAA, so it reported "no DNS records, skipped" and
// found nothing, while a manual amass of the same zone returned a full
// list.
//
// So accept any sign the zone exists — NS, MX, or an apex address — and
// skip only a name that does not exist at all (NXDOMAIN), which is what
// the vhost-sweep artefacts this guard was added for (e.g.
// `robots.txt.example.com`) actually are. Network errors (timeout,
// SERVFAIL) still enumerate: we cannot tell "does not exist" from
// "resolver is slow", and a real zone is better enumerated than skipped.
func domainResolves(ctx context.Context, dom string) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r := net.DefaultResolver
	// NS is the definitive "this is a delegated zone" signal and is what
	// every real zone has whether or not its apex resolves to an address.
	if ns, err := r.LookupNS(ctx, dom); err == nil && len(ns) > 0 {
		return true
	}
	// MX catches a mail domain whose apex has neither an address nor NS
	// visible to this resolver.
	if mx, err := r.LookupMX(ctx, dom); err == nil && len(mx) > 0 {
		return true
	}
	ips, err := r.LookupIPAddr(ctx, dom)
	if err != nil {
		// NXDOMAIN is definitive; other errors are not.
		// errors.As, not a type assertion: the resolver may wrap it.
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return false
		}
		return true
	}
	return len(ips) > 0
}
