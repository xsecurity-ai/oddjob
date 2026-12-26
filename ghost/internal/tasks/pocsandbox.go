package tasks

import (
	"net"
	"net/netip"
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

// What a read-only run may spend on the network. Caps, not targets: a proof
// makes a handful of requests.
const (
	cageNewPerSecond = 5
	cageNewBurst     = 10
	cageNewTotal     = 40
	cageBytesOut     = 128 * 1024
)

// cageChain is the per-uid chain name.
func cageChain(uid int) string { return "GHOSTPOC" + strconv.Itoa(uid) }

// cageRules builds the iptables argument lists that confine one uid in one
// address family to the finding's own host and port: new connections are
// capped per second and in total, outbound bytes are capped, and everything
// else is rejected -- DNS and loopback included, so a script can neither
// smuggle data out in names nor reach what else listens on the Ghost. A
// family with no allowed address still gets the REJECT.
func cageRules(cmd string, uid int, targets []string, port string) (install, remove [][]string) {
	chain := cageChain(uid)
	rate, total := chain+"N", chain+"T"
	owner := []string{"-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", chain}
	add := func(c string, rule ...string) {
		install = append(install, append([]string{cmd, "-A", c}, rule...))
	}
	for _, c := range []string{chain, rate, total} {
		install = append(install, []string{cmd, "-N", c})
	}
	add(total, "-m", "limit", "--limit", "1/hour", "--limit-burst", strconv.Itoa(cageNewTotal), "-j", "ACCEPT")
	add(total, "-j", "REJECT")
	add(rate, "-m", "limit", "--limit", strconv.Itoa(cageNewPerSecond)+"/second",
		"--limit-burst", strconv.Itoa(cageNewBurst), "-g", total)
	add(rate, "-j", "REJECT")
	for _, a := range targets {
		add(chain, "-d", a, "-p", "tcp", "--dport", port, "--syn", "-j", rate)
		add(chain, "-d", a, "-p", "tcp", "--dport", port, "-m", "quota",
			"--quota", strconv.Itoa(cageBytesOut), "-j", "ACCEPT")
		add(chain, "-d", a, "-p", "udp", "--dport", port, "-j", rate)
	}
	add(chain, "-j", "REJECT")
	install = append(install, append([]string{cmd, "-I", "OUTPUT"}, owner...))
	remove = append(remove, append([]string{cmd, "-D", "OUTPUT"}, owner...))
	for _, op := range []string{"-F", "-X"} {
		for _, c := range []string{chain, rate, total} {
			remove = append(remove, []string{cmd, op, c})
		}
	}
	return install, remove
}

// hostsMarker tags the lines one run added to the hosts file.
func hostsMarker(uid int) string { return "# ghost-poc-" + strconv.Itoa(uid) }

// hostsWith returns the hosts file with this run's name resolution pinned,
// replacing whatever an earlier run under the same uid left.
func hostsWith(content string, uid int, host string, ips []string) string {
	out := hostsWithout(content, uid)
	if out != "" && !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	for _, ip := range ips {
		out += ip + " " + host + " " + hostsMarker(uid) + "\n"
	}
	return out
}

func hostsWithout(content string, uid int) string {
	var keep []string
	for _, line := range strings.SplitAfter(content, "\n") {
		if !strings.HasSuffix(strings.TrimRight(line, "\n"), hostsMarker(uid)) {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "")
}

var (
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
	// AWS serves metadata, DNS and time in the first, Google Cloud metadata
	// in the second.
	awsServices6 = netip.MustParsePrefix("fd00:ec2::/32")
	gcpServices6 = netip.MustParsePrefix("fd20:ce::/32")
)

func cloudServices6(a netip.Addr) bool {
	return awsServices6.Contains(a) || gcpServices6.Contains(a)
}

func forbidden(ip net.IP, loopbackOK bool) bool {
	return ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() ||
		(ip.IsLoopback() && !loopbackOK)
}

// allowedAddresses splits a target's addresses by family, refusing the
// ones an unattended script must never be pointed at: link-local (cloud
// metadata lives there), the clouds' own IPv6 services (metadata again, on
// addresses that are not link-local), unspecified, multicast and -- unless a
// test says otherwise -- loopback, which is the Ghost itself. An IPv4
// address inside a NAT64 one is judged as itself: a gateway delivers it.
func allowedAddresses(ips []net.IP, loopbackOK bool) (v4, v6 []string) {
	for _, ip := range ips {
		inner := ip
		if a, ok := netip.AddrFromSlice(ip); ok {
			a = a.Unmap()
			if cloudServices6(a) {
				continue
			}
			if nat64.Contains(a) {
				inner = ip[12:16]
			}
		}
		if forbidden(ip, loopbackOK) || forbidden(inner, loopbackOK) {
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
