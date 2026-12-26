package tasks

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/portscan"
)

// v6Sweep is a masscan task's IPv6 addresses, connect-scanned by the
// built-in scanner after masscan's own run would have skipped them.
type v6Sweep struct {
	note     string
	untested bool // not one address was tested
	doc      string
}

// xml adds the sweep's hosts to masscan's own document.
func (s v6Sweep) xml(masscan string) string {
	if s.doc == "" {
		return masscan
	}
	return mergeNmapXML(masscan, s.doc)
}

func sweep6(ctx context.Context, args map[string]any, addrs []string, ports, rate string) v6Sweep {
	none := func(why string) v6Sweep {
		return v6Sweep{untested: true, note: fmt.Sprintf(
			"; %s: %d IPv6 target(s), their ports are unknown: %s: %s",
			notTestedMark, len(addrs), why, someOf(addrs))}
	}
	for _, a := range extraArgs(args) {
		// An exclusion only masscan would read. Scanning past it is not
		// a risk to take.
		if strings.HasPrefix(strings.TrimLeft(a, "-"), "exclude") {
			return none("the task excludes addresses with a masscan flag the IPv6 scan cannot read")
		}
	}
	n, err := strconv.Atoi(rate)
	if err != nil || n <= 0 {
		return none("the rate " + strconv.Quote(rate) + " is not a whole number")
	}
	sctx, cancel := context.WithTimeout(ctx, timeout(args, 4*time.Hour))
	defer cancel()
	res, err := portscan.Run(sctx, portscan.Config{
		Targets: addrs, Ports: ports, Rate: n, Timeout: 2 * time.Second,
	})
	if err != nil {
		return none(err.Error())
	}
	if res.Addrs == 0 {
		return none("no IPv6 route, or the probes could not be sent")
	}
	out := v6Sweep{note: fmt.Sprintf("; %d IPv6 address(es) connect-scanned, masscan is IPv4 only here", res.Addrs)}
	if len(res.Untested) > 0 {
		names := make([]string, len(res.Untested))
		for i, a := range res.Untested {
			names[i] = a.String()
		}
		out.note += fmt.Sprintf("; %s: %d IPv6 address(es), their ports are unknown: %s",
			notTestedMark, len(names), someOf(names))
	}
	if res.Unsent > 0 {
		out.note += fmt.Sprintf("; %d IPv6 probe(s) could not be sent, those ports are unknown", res.Unsent)
	}
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\"?>\n<nmaprun scanner=\"masscan\" version=\"1.0\" xmloutputversion=\"1.03\">\n")
	at := time.Now().Unix()
	for _, o := range res.Open {
		fmt.Fprintf(&b, `<host endtime="%d"><address addr="%s" addrtype="ipv6"/><ports>`+
			`<port protocol="tcp" portid="%d"><state state="open" reason="conn-established" reason_ttl="0"/>`+
			"</port></ports></host>\n", at, o.Addr, o.Port)
	}
	b.WriteString("<runstats></runstats>\n</nmaprun>\n")
	out.doc = b.String()
	return out
}
