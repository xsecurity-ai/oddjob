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

func TestCageAllowsOnlyTheFindingsHostAndPort(t *testing.T) {
	install, remove := cageRules("iptables", 61000, []string{"192.0.2.10"}, "8443")
	got := strings.Join(joined(install), "\n")
	for _, r := range joined(install) {
		if strings.Contains(r, "-j ACCEPT") && !strings.Contains(r, "GHOSTPOC61000T") &&
			!(strings.Contains(r, "-d 192.0.2.10") && strings.Contains(r, "--dport 8443") &&
				strings.Contains(r, "quota")) {
			t.Errorf("accepts more than the host and port: %s", r)
		}
	}
	for _, want := range []string{
		"--syn -j GHOSTPOC61000N", "--limit 5/second", "--limit-burst 40",
		"--quota 131072", "-A GHOSTPOC61000 -j REJECT",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "--dport 53") {
		t.Errorf("DNS is open:\n%s", got)
	}
	if len(remove) != 7 {
		t.Errorf("remove: %v", joined(remove))
	}
}

func TestCageWithNoAddressBlocksEverything(t *testing.T) {
	install, _ := cageRules("ip6tables", 61001, nil, "443")
	for _, r := range joined(install) {
		if strings.Contains(r, "-A GHOSTPOC61001 ") && !strings.HasSuffix(r, "-j REJECT") {
			t.Fatalf("an empty allow-list lets something through: %s", r)
		}
	}
}

func TestHostsPinIsAddedAndRemoved(t *testing.T) {
	before := "127.0.0.1 localhost\n"
	pinned := hostsWith(before, 61000, "app.acme.example", []string{"192.0.2.10", "2001:db8::10"})
	if !strings.Contains(pinned, "192.0.2.10 app.acme.example # ghost-poc-61000\n") ||
		!strings.Contains(pinned, "2001:db8::10 app.acme.example") {
		t.Fatal(pinned)
	}
	two := hostsWith(pinned, 61001, "b.acme.example", []string{"192.0.2.11"})
	if got := hostsWithout(hostsWithout(two, 61000), 61001); got != before {
		t.Fatalf("%q", got)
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

func TestIPv6AddressesAScriptMayNeverBePointedAt(t *testing.T) {
	var ips []net.IP
	for _, a := range []string{
		"fe80::1", "::1", "::", "ff02::1",
		"fd00:ec2::254", "fd20:ce::254", // cloud metadata
		"::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1",
		"2001:db8::7", "fd12:3456::7", "64:ff9b::c000:207",
	} {
		ips = append(ips, net.ParseIP(a))
	}
	v4, v6 := allowedAddresses(ips, false)
	want := []string{"2001:db8::7", "64:ff9b::c000:207", "fd12:3456::7"}
	if len(v4) != 0 || !slices.Equal(v6, want) {
		t.Fatalf("%v %v", v4, v6)
	}
}

func TestIPv6CageOpensOnlyTheTarget(t *testing.T) {
	install, _ := cageRules("ip6tables", 61002, []string{"2001:db8::10"}, "443")
	open := 0
	for _, r := range joined(install) {
		if !strings.HasPrefix(r, "ip6tables ") {
			t.Errorf("wrong family: %s", r)
		}
		if strings.Contains(r, "-A GHOSTPOC61002 -d") {
			open++
			if !strings.Contains(r, "-d 2001:db8::10 ") || !strings.Contains(r, "--dport 443") {
				t.Errorf("opens more than the target: %s", r)
			}
		}
	}
	if open != 3 {
		t.Errorf("%d rules for the target", open)
	}
	if h, p := hostPort("https://[2001:db8::10]:8443/a", nil); h != "2001:db8::10" || p != "8443" {
		t.Errorf("%q %q", h, p)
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
