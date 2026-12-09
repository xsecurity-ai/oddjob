package recon

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Every record type, not only the ones Go's resolver can ask for.
//
// net.Resolver answers A/AAAA/CNAME/MX/NS/TXT/PTR and nothing else, so
// SOA, CAA, SRV, HTTPS/SVCB, DNSSEC and the rest were simply never
// asked. Those are where a lot of the useful facts are: CAA names the
// CAs a client permits, HTTPS/SVCB reveal alternative endpoints, SOA
// names the primary and the responsible mailbox, DNSKEY/DS say whether
// the zone is signed, SPF and DMARC live in TXT at the name and at
// _dmarc.<name>.
//
// One query per type, in parallel, against the host's configured
// resolvers (falling back to public ones), retried over TCP when the
// answer is truncated. ANY is not used: most servers answer it with a
// stub (RFC 8482).

// Record is one resource record, as answered.
type Record struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

// RecordTypes asked for every name.
var RecordTypes = []uint16{
	dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypeNS,
	dns.TypeTXT, dns.TypeSOA, dns.TypeCAA, dns.TypeSRV, dns.TypeHTTPS,
	dns.TypeSVCB, dns.TypeDS, dns.TypeDNSKEY, dns.TypeNAPTR, dns.TypeSSHFP,
	dns.TypeTLSA, dns.TypeLOC, dns.TypeHINFO, dns.TypeURI,
}

// Resolvers is the list queried; nil means /etc/resolv.conf, then the
// public fallbacks. A variable so a test can point it at its own server.
var Resolvers []string

var fallbackResolvers = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}

func resolvers() []string {
	if len(Resolvers) > 0 {
		return Resolvers
	}
	var out []string
	if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil {
		for _, s := range cfg.Servers {
			out = append(out, net.JoinHostPort(s, cfg.Port))
		}
	}
	return append(out, fallbackResolvers...)
}

// exchange asks the resolvers in turn until one answers.
func exchange(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = true
	m.SetEdns0(4096, true)
	var lastErr error
	for _, srv := range resolvers() {
		c := &dns.Client{Timeout: 5 * time.Second}
		r, _, err := c.ExchangeContext(ctx, m, srv)
		if err == nil && r != nil && r.Truncated {
			c.Net = "tcp"
			r, _, err = c.ExchangeContext(ctx, m, srv)
		}
		if err != nil {
			lastErr = err
			continue
		}
		if r.Rcode == dns.RcodeServerFailure || r.Rcode == dns.RcodeRefused {
			lastErr = &net.DNSError{Err: dns.RcodeToString[r.Rcode], Name: name, Server: srv}
			continue
		}
		return r, nil
	}
	return nil, lastErr
}

// value is the record's data, without the owner, class and TTL that
// String() puts in front of it.
func value(rr dns.RR) string {
	s := rr.String()
	h := rr.Header().String()
	return strings.TrimSpace(strings.TrimPrefix(s, h))
}

// AllRecords asks for every type in RecordTypes at `name`, and TXT at
// _dmarc.<name>. -> records (de-duplicated, sorted) and how many types
// could not be asked, so "no records" and "could not ask" stay apart.
func AllRecords(ctx context.Context, name string) ([]Record, int) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	type q struct {
		name  string
		qtype uint16
	}
	qs := make([]q, 0, len(RecordTypes)+1)
	for _, t := range RecordTypes {
		qs = append(qs, q{name, t})
	}
	qs = append(qs, q{"_dmarc." + name, dns.TypeTXT})

	var (
		mu     sync.Mutex
		seen   = map[Record]bool{}
		out    []Record
		failed int
		wg     sync.WaitGroup
		sem    = make(chan struct{}, 8)
	)
	for _, x := range qs {
		wg.Add(1)
		go func(x q) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r, err := exchange(ctx, x.name, x.qtype)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed++
				return
			}
			for _, rr := range r.Answer {
				h := rr.Header()
				// Signatures are noise next to the records they sign.
				if h.Rrtype == dns.TypeRRSIG || h.Rrtype == dns.TypeOPT {
					continue
				}
				rec := Record{
					Type:  dns.TypeToString[h.Rrtype],
					Name:  strings.TrimSuffix(strings.ToLower(h.Name), "."),
					Value: value(rr),
				}
				if seen[rec] {
					continue
				}
				seen[rec] = true
				rec.TTL = h.Ttl
				out = append(out, rec)
			}
		}(x)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Value < out[j].Value
	})
	return out, failed
}
