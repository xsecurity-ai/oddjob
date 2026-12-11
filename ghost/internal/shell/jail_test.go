//go:build !windows

package shell

import (
	"strings"
	"testing"
)

// The cage is built by pure functions so its exact shape is checked here,
// without root or a real iptables: get the rule set wrong and a jailed shell
// is either broken or -- far worse -- not actually confined.

func TestSplitFamiliesSortsAndDropsJunk(t *testing.T) {
	v4, v6 := splitFamilies([]string{
		"198.51.100.7", " 2001:db8::1 ", "not-an-ip", "", "203.0.113.9"})
	if strings.Join(v4, ",") != "198.51.100.7,203.0.113.9" {
		t.Fatalf("v4 = %v", v4)
	}
	if len(v6) != 1 || strings.TrimSpace(v6[0]) != "2001:db8::1" {
		t.Fatalf("v6 = %v", v6)
	}
}

func TestJailRulesConfineToTheAllowList(t *testing.T) {
	install, remove := jailRules("iptables", 60000, []string{"198.51.100.7"})
	chain := "GHOSTJAIL60000"

	// The chain is created, loopback and the one allowed address accepted,
	// and everything else rejected -- in that order, because iptables
	// evaluates a chain top to bottom and a REJECT before the ACCEPTs would
	// confine the shell to nothing.
	want := [][]string{
		{"iptables", "-N", chain},
		{"iptables", "-A", chain, "-o", "lo", "-j", "ACCEPT"},
		{"iptables", "-A", chain, "-d", "198.51.100.7", "-j", "ACCEPT"},
		{"iptables", "-A", chain, "-j", "REJECT"},
		{"iptables", "-I", "OUTPUT", "-m", "owner", "--uid-owner", "60000", "-j", chain},
	}
	if len(install) != len(want) {
		t.Fatalf("install has %d rules, want %d: %v", len(install), len(want), install)
	}
	for i := range want {
		if strings.Join(install[i], " ") != strings.Join(want[i], " ") {
			t.Errorf("install[%d] = %v, want %v", i, install[i], want[i])
		}
	}

	// The REJECT catch-all is last, after every ACCEPT.
	if strings.Join(install[len(install)-2], " ") != "iptables -A "+chain+" -j REJECT" {
		t.Errorf("REJECT is not the last chain rule: %v", install)
	}

	// Teardown drops the OUTPUT jump first, then flushes and deletes the
	// chain -- iptables refuses to delete a chain still referenced.
	wantRem := [][]string{
		{"iptables", "-D", "OUTPUT", "-m", "owner", "--uid-owner", "60000", "-j", chain},
		{"iptables", "-F", chain},
		{"iptables", "-X", chain},
	}
	for i := range wantRem {
		if strings.Join(remove[i], " ") != strings.Join(wantRem[i], " ") {
			t.Errorf("remove[%d] = %v, want %v", i, remove[i], wantRem[i])
		}
	}
}

func TestJailRulesEmptyAllowListIsATotalBlock(t *testing.T) {
	// A family with no allowed address must still get loopback + REJECT, so a
	// shell confined to v4 addresses cannot slip out over v6. The only ACCEPT
	// is loopback; there is no -d rule.
	install, _ := jailRules("ip6tables", 60001, nil)
	var accepts, rejects int
	for _, r := range install {
		line := strings.Join(r, " ")
		if strings.Contains(line, "-j ACCEPT") {
			accepts++
			if !strings.Contains(line, "-o lo") {
				t.Errorf("unexpected non-loopback ACCEPT in a blocked family: %v", r)
			}
		}
		if strings.Contains(line, "-j REJECT") {
			rejects++
		}
	}
	if accepts != 1 || rejects != 1 {
		t.Fatalf("empty allow-list: accepts=%d rejects=%d, want 1/1 (lo + reject)",
			accepts, rejects)
	}
}

func TestJailUIDPoolAllocatesDistinctAndReleases(t *testing.T) {
	a, err := allocJailUID()
	if err != nil {
		t.Fatal(err)
	}
	b, err := allocJailUID()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatalf("two live jails got the same uid %d -- their rules would collide", a)
	}
	if a < jailUIDBase || a > jailUIDMax {
		t.Fatalf("uid %d outside the pool [%d,%d]", a, jailUIDBase, jailUIDMax)
	}
	freeJailUID(a)
	freeJailUID(b)
	// A freed uid is handed out again rather than leaked.
	c, err := allocJailUID()
	if err != nil {
		t.Fatal(err)
	}
	freeJailUID(c)
	if c != a && c != b {
		t.Fatalf("a freed uid was not reused: got %d, freed %d and %d", c, a, b)
	}
}

// jailAddrs is what actually decides the cage, so its union logic is pinned
// here with a fake resolver -- no DNS, no root.
func TestJailAddrsUnionsKnownAddressesAndResolvedNames(t *testing.T) {
	resolve := func(h string) []string {
		switch h {
		case "web01.acme.example":
			return []string{"198.51.100.7", "2001:db8::7"}
		case "alias.acme.example":
			// One address already in the known set (deduped), one new.
			return []string{"198.51.100.7", "203.0.113.9"}
		default:
			return nil
		}
	}
	got := jailAddrs(
		[]string{"198.51.100.7", " 192.0.2.5 ", "198.51.100.7"}, // dup + spaces
		[]string{"web01.acme.example", "alias.acme.example", "nxdomain.example"},
		resolve)
	// Known first (deduped, trimmed), then each name's new addresses in order.
	want := "198.51.100.7,192.0.2.5,2001:db8::7,203.0.113.9"
	if strings.Join(got, ",") != want {
		t.Fatalf("jailAddrs = %v, want %s", got, want)
	}
}

func TestJailAddrsDropsNonAddressesFromEverySource(t *testing.T) {
	// An IP-literal "host", a junk cidr and a resolver returning a name must
	// all be dropped: the cage is addresses only, or it is not a cage.
	got := jailAddrs(
		[]string{"not-an-ip", "198.51.100.7"},
		[]string{"203.0.113.9", "bad.example"}, // first is an IP-literal name
		func(h string) []string { return []string{"also-not-an-ip"} })
	if strings.Join(got, ",") != "198.51.100.7" {
		t.Fatalf("jailAddrs = %v, want just the one real address", got)
	}
}

func TestJailAddrsEmptyWhenNothingResolves(t *testing.T) {
	// A host with no known address and names that do not resolve yields an
	// empty allow-list, which the spawn path refuses rather than opening an
	// unconfined shell.
	got := jailAddrs(nil, []string{"nxdomain.example"},
		func(string) []string { return nil })
	if len(got) != 0 {
		t.Fatalf("jailAddrs = %v, want empty", got)
	}
}
