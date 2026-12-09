package tasks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// Lead re-runs for amass: try the name labels the project has learned
// under a zone that has already been enumerated.
//
// The server's app/leads.py explains why these exist. What matters
// here is that a guessed name is only reported if it RESOLVES, through
// the same stated public resolvers the enumeration uses (see
// `defaultResolvers` -- an agent inside a network must not report the
// internal view of a zone), and that a zone answering for every name
// does not turn a list of guesses into a list of "found" hosts.

// bruteLookup resolves one name and returns its addresses. A package
// variable so a test can answer without the network; nil error with no
// addresses and an IsNotFound error both mean "does not exist".
var bruteLookup = func(ctx context.Context, resolvers []string, host string) ([]string, error) {
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// One resolver per query, spread across the list.
			pick := resolvers[int(time.Now().UnixNano())%len(resolvers)]
			d := net.Dialer{Timeout: 4 * time.Second}
			return d.DialContext(ctx, network, net.JoinHostPort(pick, "53"))
		},
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	return r.LookupHost(ctx, host)
}

// bruteParallel is how many lookups are in flight at once.
const bruteParallel = 20

// runAmassBrute resolves `label.dom` for each label and reports the
// names that exist, in the amass result shape so the server files them
// exactly as it files an enumeration's (gated on scope, then created).
func runAmassBrute(ctx context.Context, dom string, labels []string, resolvers []string) Result {
	started := time.Now()
	if len(resolvers) == 0 {
		resolvers = defaultResolvers
	}

	// Clean and dedupe. Labels only: anything that could make the name
	// leave the zone is dropped, not resolved.
	seen := map[string]struct{}{}
	var names []string
	for _, l := range labels {
		l = strings.Trim(strings.ToLower(strings.TrimSpace(l)), ".")
		if l == "" || strings.ContainsAny(l, " /:@*") || len(l) > 200 {
			continue
		}
		n := l + "." + dom
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		names = append(names, n)
	}
	if len(names) == 0 {
		return failed("amass brute: no usable labels for %s", dom)
	}

	// Wildcard check: two random labels. If the zone answers for names
	// nobody could have registered, it answers for every guess too, and
	// only a name answering somewhere ELSE says anything.
	wild := map[string]struct{}{}
	for i := 0; i < 2; i++ {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		addrs, _ := bruteLookup(ctx, resolvers, "oj-"+hex.EncodeToString(b)+"."+dom)
		for _, a := range addrs {
			wild[a] = struct{}{}
		}
	}

	type hit struct {
		name string
		err  error
		ok   bool
	}
	results := make([]hit, len(names))
	sem := make(chan struct{}, bruteParallel)
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, n string) {
			defer wg.Done()
			defer func() { <-sem }()
			addrs, err := bruteLookup(ctx, resolvers, n)
			if err != nil {
				var dnsErr *net.DNSError
				if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
					err = nil
				}
				results[i] = hit{name: n, err: err}
				return
			}
			real := false
			for _, a := range addrs {
				if _, w := wild[a]; !w {
					real = true
				}
			}
			results[i] = hit{name: n, ok: real}
		}(i, n)
	}
	wg.Wait()

	found := []string{}
	failedN := 0
	for _, h := range results {
		if h.err != nil {
			failedN++
		}
		if h.ok {
			found = append(found, h.name)
		}
	}
	sort.Strings(found)
	note := ""
	if len(wild) > 0 {
		note += fmt.Sprintf(" (wildcard zone: names answering only with %d wildcard address(es) ignored)", len(wild))
	}
	if failedN > 0 {
		// Said: a lookup that errored is "could not tell", not "absent".
		note += fmt.Sprintf(" (%d lookup(s) errored, so this is a floor)", failedN)
	}
	secs := int(time.Since(started).Seconds())
	return Result{
		Status: "done",
		Output: recon.JSON(map[string]any{
			"domain": dom, "names": found, "mode": "brute",
			"tried": len(names), "complete": failedN == 0,
			"wildcard": len(wild) > 0, "seconds": secs,
		}),
		Stderr: strings.TrimSpace(note),
		Summary: fmt.Sprintf("amass brute: %d of %d lead name(s) under %s resolve in %ds%s",
			len(found), len(names), dom, secs, note),
	}
}
