package recon

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestCheckIPv6NeedsAConnection(t *testing.T) {
	no := func(context.Context) (string, error) { return "", errors.New("timeout") }
	says := func(ip string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { return ip, nil }
	}
	src := func() string { return "2001:db8::10" }
	for name, c := range map[string]struct {
		mode string
		p    v6Probe
		ok   bool
		ip   string
		note string
	}{
		"address and route, nothing answers": {"auto", v6Probe{src, no, no}, false, "", "2001:db8::10 and a route, but"},
		"no route":                           {"auto", v6Probe{func() string { return "" }, says("2001:db8::1"), says("2001:db8::1")}, false, "", "no IPv6 address with a route"},
		"public service":                     {"auto", v6Probe{src, says("2001:db8::99"), no}, true, "2001:db8::99", "public service"},
		"service answers with IPv4":          {"auto", v6Probe{src, says("192.0.2.1"), no}, false, "", "192.0.2.1"},
		"lookup off, server reached":         {"auto", v6Probe{src, nil, says("2001:db8::10")}, true, "2001:db8::10", "Oddjob answered"},
		"lookup off, server not reached":     {"auto", v6Probe{src, nil, no}, false, "", "lookup disabled"},
		"operator says off":                  {"off", v6Probe{src, says("2001:db8::99"), no}, false, "", "GHOST_IPV6=off"},
		"operator says on, nothing proved":   {"on", v6Probe{src, no, no}, true, "2001:db8::10", "not checked"},
	} {
		got := checkIPv6(context.Background(), c.mode, c.p)
		if got.OK != c.ok || got.Outbound != c.ip || !strings.Contains(got.Note, c.note) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
