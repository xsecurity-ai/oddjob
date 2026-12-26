package tasks

import (
	"context"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
)

func joined(rules [][]string) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = strings.Join(r, " ")
	}
	return out
}

func TestCageAllowsOnlyTargetAndResolver(t *testing.T) {
	install, remove := cageRules("iptables", 61000, []string{"192.0.2.10"},
		[]string{"192.0.2.53", dockerResolver})
	want := []string{
		"iptables -N GHOSTPOC61000",
		"iptables -A GHOSTPOC61000 -d 192.0.2.10 -j ACCEPT",
		"iptables -A GHOSTPOC61000 -d 192.0.2.53 -p udp --dport 53 -j ACCEPT",
		"iptables -A GHOSTPOC61000 -d 192.0.2.53 -p tcp --dport 53 -j ACCEPT",
		"iptables -A GHOSTPOC61000 -d 127.0.0.11 -j ACCEPT",
		"iptables -A GHOSTPOC61000 -j REJECT",
		"iptables -I OUTPUT -m owner --uid-owner 61000 -j GHOSTPOC61000",
	}
	if got := joined(install); !slices.Equal(got, want) {
		t.Fatalf("install:\n%s", strings.Join(got, "\n"))
	}
	if got := joined(remove); got[0] != "iptables -D OUTPUT -m owner --uid-owner 61000 -j GHOSTPOC61000" ||
		len(got) != 3 {
		t.Fatalf("remove: %v", got)
	}
}

func TestCageWithNoAddressBlocksEverything(t *testing.T) {
	install, _ := cageRules("ip6tables", 61001, nil, nil)
	for _, r := range joined(install) {
		if strings.Contains(r, "ACCEPT") {
			t.Fatalf("an empty allow-list accepts: %s", r)
		}
	}
}

func TestAddressesAScriptMayNeverBePointedAt(t *testing.T) {
	ips := []net.IP{net.ParseIP("169.254.169.254"), net.ParseIP("127.0.0.1"),
		net.ParseIP("0.0.0.0"), net.ParseIP("::1"), net.ParseIP("fe80::1"),
		net.ParseIP("192.0.2.7"), net.ParseIP("2001:db8::7")}
	v4, v6 := allowedAddresses(ips, false)
	if !slices.Equal(v4, []string{"192.0.2.7"}) || !slices.Equal(v6, []string{"2001:db8::7"}) {
		t.Fatalf("%v %v", v4, v6)
	}
}

func TestNameservers(t *testing.T) {
	v4, v6 := nameservers("search x\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nnameserver junk\n")
	if !slices.Equal(v4, []string{"192.0.2.53"}) || !slices.Equal(v6, []string{"2001:db8::53"}) {
		t.Fatalf("%v %v", v4, v6)
	}
}

func TestUnattendedScriptNeverRunsWithoutItsCage(t *testing.T) {
	if sandboxUnavailable(context.Background()) == "" {
		t.Skip("this machine can cage; the cage is tested below")
	}
	marker := t.TempDir() + "/ran"
	r := runPoc(context.Background(), map[string]any{
		"language": "bash", "template": "touch " + marker + "; exit 1",
		"url": liveServer(t), "unattended": true}, t.TempDir())
	if r.ExitCode != PocUnknown {
		t.Fatalf("exit %d: %s", r.ExitCode, r.Output)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("it ran")
	}
}

// The script sees none of the agent's environment, and the target in its own.
func TestScriptPocEnvironmentIsClean(t *testing.T) {
	needBash(t)
	t.Setenv("GHOST_TOKEN", "do-not-inherit")
	r := runPoc(context.Background(), map[string]any{
		"language": "bash", "url": liveServer(t),
		"template": `[ -z "$GHOST_TOKEN" ] && [ -n "$POC_HOST" ] && [ -n "$POC_PORT" ] && exit 0; exit 1`,
	}, t.TempDir())
	if r.ExitCode != PocReproduced {
		t.Fatalf("exit %d: %s", r.ExitCode, r.Output)
	}
}
