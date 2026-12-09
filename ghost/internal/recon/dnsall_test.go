package recon

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func fakeDNS(t *testing.T) string {
	t.Helper()
	zone := map[uint16][]string{
		dns.TypeA:     {"www.acme.example. 300 IN A 192.0.2.10"},
		dns.TypeMX:    {"www.acme.example. 300 IN MX 10 mail.acme.example."},
		dns.TypeCAA:   {`www.acme.example. 300 IN CAA 0 issue "letsencrypt.org"`},
		dns.TypeSOA:   {"www.acme.example. 300 IN SOA ns1.acme.example. hostmaster.acme.example. 1 2 3 4 5"},
		dns.TypeHTTPS: {"www.acme.example. 300 IN HTTPS 1 . alpn=h2,h3"},
		dns.TypeTXT:   {`www.acme.example. 300 IN TXT "v=spf1 -all"`},
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if q.Name == "www.acme.example." {
			for _, s := range zone[q.Qtype] {
				rr, _ := dns.NewRR(s)
				m.Answer = append(m.Answer, rr)
			}
		}
		if q.Name == "_dmarc.www.acme.example." && q.Qtype == dns.TypeTXT {
			rr, _ := dns.NewRR(`_dmarc.www.acme.example. 300 IN TXT "v=DMARC1; p=reject"`)
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestAllRecords(t *testing.T) {
	Resolvers = []string{fakeDNS(t)}
	defer func() { Resolvers = nil }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	recs, failed := AllRecords(ctx, "WWW.acme.example.")
	if failed != 0 {
		t.Fatalf("%d types failed", failed)
	}
	got := map[string]string{}
	for _, r := range recs {
		got[r.Type+" "+r.Name] = r.Value
	}
	want := map[string]string{
		"A www.acme.example":          "192.0.2.10",
		"MX www.acme.example":         "10 mail.acme.example.",
		"CAA www.acme.example":        `0 issue "letsencrypt.org"`,
		"HTTPS www.acme.example":      "1 . alpn=\"h2,h3\"",
		"TXT www.acme.example":        `"v=spf1 -all"`,
		"TXT _dmarc.www.acme.example": `"v=DMARC1; p=reject"`,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q want %q", k, got[k], v)
		}
	}
	if _, ok := got["SOA www.acme.example"]; !ok {
		t.Errorf("no SOA: %v", got)
	}
}

func TestAllRecordsUnreachableIsCounted(t *testing.T) {
	Resolvers = []string{"127.0.0.1:1"}
	defer func() { Resolvers = nil }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	recs, failed := AllRecords(ctx, "www.acme.example")
	if len(recs) != 0 || failed == 0 {
		t.Fatalf("an unreachable resolver must read as failed, not empty: %d %d", len(recs), failed)
	}
}
