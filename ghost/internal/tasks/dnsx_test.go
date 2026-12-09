package tasks

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/retryabledns"

	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// fakeDNSx stands up a UDP DNS server with a fixed zone and returns it in
// the "udp:host:port" form dnsx wants. A `wildcard` flag makes it answer
// every name with a fixed address, which is what the wildcard filter has
// to catch.
func fakeDNSx(t *testing.T, wildcard bool) string {
	t.Helper()
	zone := map[string]map[uint16][]string{
		"www.acme.example.": {
			dns.TypeA:     {"www.acme.example. 300 IN A 192.0.2.10"},
			dns.TypeAAAA:  {"www.acme.example. 300 IN AAAA 2001:db8::10"},
			dns.TypeCNAME: {"www.acme.example. 300 IN CNAME edge.acme.example."},
			dns.TypeMX:    {"www.acme.example. 300 IN MX 10 mail.acme.example."},
		},
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(
		func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			q := r.Question[0]
			if recs, ok := zone[q.Name]; ok {
				for _, s := range recs[q.Qtype] {
					if rr, err := dns.NewRR(s); err == nil {
						m.Answer = append(m.Answer, rr)
					}
				}
			} else if wildcard && q.Qtype == dns.TypeA {
				// Any other name under the zone answers with one address.
				rr, _ := dns.NewRR(q.Name + " 300 IN A 192.0.2.254")
				m.Answer = append(m.Answer, rr)
			}
			_ = w.WriteMsg(m)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return "udp:" + pc.LocalAddr().String()
}

func TestDnsxResolves(t *testing.T) {
	dnsxResolvers = []string{fakeDNSx(t, false)}
	t.Cleanup(func() { dnsxResolvers = nil })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res := runDnsx(ctx, map[string]any{
		"targets":         []any{"www.acme.example"},
		"wildcard_filter": false,
	}, t.TempDir())
	if res.Status != "done" {
		t.Fatalf("status = %q, err=%q", res.Status, res.Error)
	}
	var out []recon.Lookup
	if err := json.Unmarshal([]byte(res.Output), &out); err != nil {
		t.Fatalf("output not JSON: %v\n%s", err, res.Output)
	}
	if len(out) != 1 {
		t.Fatalf("want 1 lookup, got %d", len(out))
	}
	l := out[0]
	if l.Query != "www.acme.example" {
		t.Errorf("query = %q", l.Query)
	}
	if len(l.A) != 1 || l.A[0] != "192.0.2.10" {
		t.Errorf("A = %v, want [192.0.2.10]", l.A)
	}
	if len(l.AAAA) != 1 || l.AAAA[0] != "2001:db8::10" {
		t.Errorf("AAAA = %v", l.AAAA)
	}
	if l.CNAME != "edge.acme.example" {
		t.Errorf("CNAME = %q, want edge.acme.example", l.CNAME)
	}
	// The flat Records list must carry the A record so app/dnsrecords can
	// store it.
	var sawA bool
	for _, r := range l.Records {
		if r.Type == "A" && r.Value == "192.0.2.10" {
			sawA = true
		}
	}
	if !sawA {
		t.Errorf("Records missing the A record: %+v", l.Records)
	}
}

// A zone that answers every made-up name with an address is a wildcard;
// a name resolving ONLY to that address must be filtered out so it never
// becomes a target.
func TestDnsxFiltersWildcard(t *testing.T) {
	dnsxResolvers = []string{fakeDNSx(t, true)}
	t.Cleanup(func() { dnsxResolvers = nil })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// A name not in the zone resolves only to the wildcard address.
	res := runDnsx(ctx, map[string]any{
		"targets": []any{"ghost-does-not-exist.acme.example"},
	}, t.TempDir())
	if res.Status != "done" {
		t.Fatalf("status = %q", res.Status)
	}
	var out []recon.Lookup
	if err := json.Unmarshal([]byte(res.Output), &out); err != nil {
		t.Fatal(err)
	}
	for _, l := range out {
		if len(l.A) > 0 {
			t.Errorf("wildcard answer was not filtered: %+v", l)
		}
	}
}

func TestDnsxNeedsTargets(t *testing.T) {
	res := runDnsx(context.Background(), map[string]any{}, t.TempDir())
	if res.Status != "failed" {
		t.Fatalf("empty targets should fail, got %q", res.Status)
	}
}

func TestToLookupMapsChain(t *testing.T) {
	d := &retryabledns.DNSData{
		Host:  "a.acme.example",
		TTL:   300,
		A:     []string{"192.0.2.1"},
		CNAME: []string{"b.acme.example.", "c.acme.example."},
		NS:    []string{"ns1.acme.example."},
	}
	l := toLookup("A.ACME.EXAMPLE.", d)
	if l.Query != "a.acme.example" {
		t.Errorf("query not normalised: %q", l.Query)
	}
	// The CNAME head goes to the single-string field; the whole chain to
	// Records.
	if l.CNAME != "b.acme.example" {
		t.Errorf("CNAME head = %q", l.CNAME)
	}
	var chain int
	for _, r := range l.Records {
		if r.Type == "CNAME" {
			chain++
		}
	}
	if chain != 2 {
		t.Errorf("want 2 CNAME records (the chain), got %d", chain)
	}
}

func TestIsWildcard(t *testing.T) {
	wild := map[string]bool{"192.0.2.254": true}
	cases := []struct {
		name string
		l    recon.Lookup
		want bool
	}{
		{"pure wildcard", recon.Lookup{A: []string{"192.0.2.254"}}, true},
		{"real address", recon.Lookup{A: []string{"192.0.2.10"}}, false},
		{"mixed keeps it", recon.Lookup{A: []string{"192.0.2.254", "192.0.2.10"}}, false},
		{"cname is kept", recon.Lookup{A: []string{"192.0.2.254"}, CNAME: "x"}, false},
		{"no addrs", recon.Lookup{}, false},
	}
	for _, c := range cases {
		if got := isWildcard(&c.l, wild); got != c.want {
			t.Errorf("%s: isWildcard = %v, want %v", c.name, got, c.want)
		}
	}
	// No wildcard set means nothing is ever filtered.
	if isWildcard(&recon.Lookup{A: []string{"192.0.2.254"}}, nil) {
		t.Error("nil wildcard set should filter nothing")
	}
}

func TestParentZone(t *testing.T) {
	for in, want := range map[string]string{
		"www.acme.example":   "acme.example",
		"a.b.c.acme.example": "acme.example",
		"acme.example":       "acme.example",
		"single":             "",
	} {
		if got := parentZone(in); got != want {
			t.Errorf("parentZone(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolversForDnsxFormat(t *testing.T) {
	dnsxResolvers = []string{"udp:198.51.100.1:53"}
	t.Cleanup(func() { dnsxResolvers = nil })
	got := resolversForDnsx()
	if len(got) != 1 || got[0] != "udp:198.51.100.1:53" {
		t.Errorf("explicit resolvers not honoured: %v", got)
	}
}
