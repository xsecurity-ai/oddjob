package tasks

import (
	"net"
	"sort"
	"strconv"
	"strings"
)

// The parts of the script sandbox that are only arithmetic, so they can
// be tested without root or a real iptables.

// SandboxCapability is the key the Ghost reports among its tools when it
// can cage an unattended script. The server only hands such a script to a
// Ghost that reports it.
const SandboxCapability = "script_sandbox"

// dockerResolver is Docker's embedded DNS. It is reached through a NAT
// rule that changes the destination port, so a `--dport 53` match never
// sees it; the address answers nothing but DNS.
const dockerResolver = "127.0.0.11"

// cageChain is the per-uid chain name.
func cageChain(uid int) string { return "GHOSTPOC" + strconv.Itoa(uid) }

// cageRules builds the iptables argument lists that confine one uid in one
// address family: accept the target's addresses and the resolvers on 53,
// reject everything else -- loopback included, so a script cannot reach
// what else listens on the Ghost. A family with no allowed address still
// gets the REJECT: an empty allow-list is a total block.
func cageRules(cmd string, uid int, targets, resolvers []string) (install, remove [][]string) {
	chain := cageChain(uid)
	owner := []string{"-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", chain}
	install = append(install, []string{cmd, "-N", chain})
	for _, a := range targets {
		install = append(install, []string{cmd, "-A", chain, "-d", a, "-j", "ACCEPT"})
	}
	for _, r := range resolvers {
		if r == dockerResolver {
			install = append(install, []string{cmd, "-A", chain, "-d", r, "-j", "ACCEPT"})
			continue
		}
		for _, proto := range []string{"udp", "tcp"} {
			install = append(install, []string{cmd, "-A", chain, "-d", r, "-p", proto, "--dport", "53", "-j", "ACCEPT"})
		}
	}
	install = append(install, []string{cmd, "-A", chain, "-j", "REJECT"})
	install = append(install, append([]string{cmd, "-I", "OUTPUT"}, owner...))
	remove = append(remove, append([]string{cmd, "-D", "OUTPUT"}, owner...))
	remove = append(remove, []string{cmd, "-F", chain}, []string{cmd, "-X", chain})
	return install, remove
}

// allowedAddresses splits a target's addresses by family, refusing the
// ones an unattended script must never be pointed at: link-local (cloud
// metadata lives there), unspecified, multicast and -- unless a test says
// otherwise -- loopback, which is the Ghost itself.
func allowedAddresses(ips []net.IP, loopbackOK bool) (v4, v6 []string) {
	for _, ip := range ips {
		if ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() ||
			(ip.IsLoopback() && !loopbackOK) {
			continue
		}
		if ip.To4() != nil {
			v4 = append(v4, ip.String())
		} else {
			v6 = append(v6, ip.String())
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

// nameservers reads resolv.conf's addresses, by family.
func nameservers(resolvConf string) (v4, v6 []string) {
	for _, line := range strings.Split(resolvConf, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		ip := net.ParseIP(f[1])
		switch {
		case ip == nil:
		case ip.To4() != nil:
			v4 = append(v4, ip.String())
		default:
			v6 = append(v6, ip.String())
		}
	}
	return v4, v6
}
