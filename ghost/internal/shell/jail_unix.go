//go:build !windows

package shell

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// A jailed terminal is a login shell on the Ghost's OWN box whose network
// egress is confined to one target's addresses and nothing else. It is a
// containment control, not an offensive one: the point is that a hands-on
// session opened "to work this host" can reach that host and no other, so an
// operator cannot stray onto an out-of-scope address from a terminal, and the
// blast radius of a fat-fingered command is one host the engagement already
// scopes.
//
// Enforcement is an iptables OUTPUT rule matched on a dedicated uid: the shell
// runs as that uid, and its packets to anything but the allowed addresses (and
// loopback, which is the Ghost's own box) are rejected. The rule is torn down
// when the shell ends, and a sweep at start-up clears any a crashed Ghost left
// behind. The Ghost already holds NET_ADMIN for its scanners; this uses it to
// take capability AWAY from a shell -- the shell is dropped to an unprivileged
// uid with an empty capability set. The one exception is a single ambient
// CAP_NET_RAW raised on the shell so raw-socket recon (nmap -sS, ping, masscan)
// works inside the cage; see jailCredential for why NET_RAW only and never
// NET_ADMIN (which would let the caged uid delete its own cage).

const (
	// jailUIDBase is where the pool of dedicated jail uids starts. High and
	// unlikely to collide with a real account on the box; each live jail
	// gets its own so one session's rule never catches another's traffic.
	jailUIDBase = 60000
	jailUIDMax  = jailUIDBase + 63 // 64 concurrent jails, far past MAX_HOST_SHELLS
	// iptablesTimeout bounds each iptables call: the lock wait plus the
	// command, so a contended xtables lock cannot wedge a shell open.
	iptablesTimeout = 10 * time.Second
	hostsFile       = "/etc/hosts"
)

var (
	jailMu    sync.Mutex
	jailInUse = map[int]bool{}
	// hostsMu serialises edits to the shared /etc/hosts, which is a global
	// file; the entries are tagged per uid so teardown removes only its own.
	hostsMu sync.Mutex
)

// allocJailUID hands out an unused jail uid, or errors when the pool is full
// (which means MAX_HOST_SHELLS is set wrong, not that a caller should wait).
func allocJailUID() (int, error) {
	jailMu.Lock()
	defer jailMu.Unlock()
	for u := jailUIDBase; u <= jailUIDMax; u++ {
		if !jailInUse[u] {
			jailInUse[u] = true
			return u, nil
		}
	}
	return 0, fmt.Errorf("no free jail uid (all %d in use)", jailUIDMax-jailUIDBase+1)
}

func freeJailUID(u int) {
	jailMu.Lock()
	delete(jailInUse, u)
	jailMu.Unlock()
}

// jailChain is the per-uid chain name. One chain per uid keeps each session's
// rules together, so teardown is "flush and delete this chain" rather than
// hunting individual rules out of OUTPUT.
func jailChain(uid int) string { return "GHOSTJAIL" + strconv.Itoa(uid) }

// jailRules builds the iptables argument lists that install the cage for one
// uid and address family: a chain that accepts loopback, each allowed address
// of that family, and the host's own DNS resolver(s) on port 53, then rejects
// the rest -- plus the OUTPUT jump that sends the uid's packets into it. Pure,
// so the exact rule set is unit-tested without root or a real iptables. `cmd`
// is "iptables" (v4) or "ip6tables" (v6); `addrs` are the allowed target
// addresses and `resolvers` the host resolver addresses, both already filtered
// to that family by the caller.
//
// A family with no allowed address still gets a chain of loopback + REJECT, so
// a shell confined to v4-only addresses cannot slip out over v6 (or vice
// versa) -- an empty allow-list is a total block, never an open door.
func jailRules(cmd string, uid int, addrs, resolvers []string) (install [][]string, remove [][]string) {
	chain := jailChain(uid)
	install = append(install, []string{cmd, "-N", chain})
	install = append(install, []string{cmd, "-A", chain, "-o", "lo", "-j", "ACCEPT"})
	for _, a := range addrs {
		install = append(install, []string{cmd, "-A", chain, "-d", a, "-j", "ACCEPT"})
	}
	// Permit name resolution during recon. The cage blocks ALL outbound bar the
	// target and loopback, so the design pre-resolves the target's names as root
	// and injects them into the jail's /etc/hosts -- but that only covers the
	// target's own names. An operator running `nslookup some-other-host` inside
	// the jail hits the host's configured resolver, whose traffic the cage
	// REJECTs, and the lookup fails with "connection refused" to the resolver.
	// To give the operator working DNS we allow the jailed uid to reach ONLY the
	// host's own resolver(s), and ONLY on port 53 (udp AND tcp -- TCP carries
	// truncated/large answers and zone-ish queries). This is deliberately
	// narrow: no other address and no other port is opened, and there is no
	// blanket ACCEPT for the resolver on all ports.
	//
	// Crucially this lets the shell RESOLVE arbitrary names, not CONNECT to
	// them: a name that resolves to a non-target address still cannot be
	// reached, because the catch-all REJECT below drops every packet to anything
	// but the target's addresses and these resolvers on 53. The containment --
	// "this session reaches that host and no other" -- is intact; the operator
	// just gets names back.
	for _, r := range resolvers {
		install = append(install, []string{cmd, "-A", chain, "-d", r, "-p", "udp", "--dport", "53", "-j", "ACCEPT"})
		install = append(install, []string{cmd, "-A", chain, "-d", r, "-p", "tcp", "--dport", "53", "-j", "ACCEPT"})
	}
	install = append(install, []string{cmd, "-A", chain, "-j", "REJECT"})
	install = append(install, []string{cmd, "-I", "OUTPUT",
		"-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", chain})
	// Teardown is the reverse: drop the jump out of OUTPUT, then flush and
	// delete the now-unreferenced chain.
	remove = append(remove, []string{cmd, "-D", "OUTPUT",
		"-m", "owner", "--uid-owner", strconv.Itoa(uid), "-j", chain})
	remove = append(remove, []string{cmd, "-F", chain})
	remove = append(remove, []string{cmd, "-X", chain})
	return install, remove
}

// splitFamilies sorts parsed allow-list addresses into v4 and v6 strings.
// Anything unparseable is dropped here; the caller has already refused a jail
// with no usable address at all.
func splitFamilies(cidrs []string) (v4, v6 []string) {
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		ip := net.ParseIP(c)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			v4 = append(v4, c)
		} else {
			v6 = append(v6, c)
		}
	}
	return v4, v6
}

// lookupIP resolves a name to its addresses. A seam so jailAddrs is testable
// without DNS; in production it is the real resolver. It runs as root, before
// the cage is built and the shell is dropped to the caged uid, so the lookup
// itself is not confined -- the confinement is on what the SHELL may reach,
// not on the Ghost resolving the names it will allow.
var lookupIP = func(host string) []string {
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// resolverAddrs returns the host's OWN configured DNS resolver addresses, read
// from /etc/resolv.conf (`nameserver <ip>` lines). A seam, like lookupIP, so
// the cage builder is testable without the real file. It runs as root at
// cage-install time -- the same place lookupIP already resolves the target's
// names, before the cage is applied and the shell dropped -- so reading the
// file is not itself confined.
//
// These addresses are the ONLY non-target egress the cage permits, and only on
// port 53; see jailRules for why and how narrowly. Anything unparseable is
// skipped, duplicates are collapsed, and a host with no nameserver line simply
// yields no DNS allowance (the cage is then exactly as before this change).
var resolverAddrs = func() []string {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "nameserver") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[1]
		if net.ParseIP(ip) == nil || seen[ip] {
			continue // not an address, or already listed
		}
		seen[ip] = true
		out = append(out, ip)
	}
	return out
}

// jailAddrs is the full allow-list for the cage: the server's known addresses
// plus the current A/AAAA of every DNS name of the target. Resolving the names
// here catches an address the inventory does not yet have, so "work this host"
// reaches the host as it resolves NOW, not only as it was last scanned. Pure
// over its resolver, deduped, order-stable (known first, then each name's
// addresses in order). Anything that is not a valid IP is dropped; the caller
// refuses a jail that ends up with no address at all.
func jailAddrs(cidrs, hosts []string, resolve func(string) []string) []string {
	out := make([]string, 0, len(cidrs)+len(hosts))
	seen := map[string]bool{}
	add := func(a string) {
		a = strings.TrimSpace(a)
		if a == "" || seen[a] || net.ParseIP(a) == nil {
			return
		}
		seen[a] = true
		out = append(out, a)
	}
	for _, c := range cidrs {
		add(c)
	}
	for _, h := range hosts {
		for _, a := range resolve(h) {
			add(a)
		}
	}
	return out
}

// runRules executes a list of iptables argument lists in order, stopping on
// the first error. Each call is bounded; "--wait" lets iptables take the
// xtables lock rather than failing when a scanner holds it.
func runRules(rules [][]string) error {
	for _, r := range rules {
		ctx, cancel := context.WithTimeout(context.Background(), iptablesTimeout)
		args := append([]string{"--wait", "5"}, r[1:]...)
		//nolint:gosec // G204: the binary is a literal "iptables"/"ip6tables" and every arg is built by jailRules from a uid (an int) and addresses we parsed with net.ParseIP -- there is no caller string in the command.
		out, err := exec.CommandContext(ctx, r[0], args...).CombinedOutput()
		cancel()
		if err != nil {
			return fmt.Errorf("%s %s: %w (%s)", r[0],
				strings.Join(r[1:], " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// bestEffort runs rules ignoring errors, for teardown: a rule that is already
// gone (the chain never installed because its family had no addresses, say)
// must not stop the rest from being cleaned up.
func bestEffort(rules [][]string) {
	for _, r := range rules {
		ctx, cancel := context.WithTimeout(context.Background(), iptablesTimeout)
		args := append([]string{"--wait", "5"}, r[1:]...)
		//nolint:gosec // G204: see runRules -- literal binary, no caller string.
		_ = exec.CommandContext(ctx, r[0], args...).Run()
		cancel()
	}
}

// installCage builds the egress cage for one uid and returns its teardown. On
// any failure it tears down whatever it managed first and returns the error,
// so a half-built cage never becomes an open shell: the caller treats an error
// as "do not spawn".
func installCage(uid int, cidrs []string) (func(), error) {
	v4, v6 := splitFamilies(cidrs)
	// The host's own resolver(s), split by family: a v4 resolver belongs in the
	// iptables chain and a v6 one in the ip6tables chain, so each family's
	// REJECT is preceded only by resolver allowances it can actually reach.
	rv4, rv6 := splitFamilies(resolverAddrs())
	ins4, rem4 := jailRules("iptables", uid, v4, rv4)
	ins6, rem6 := jailRules("ip6tables", uid, v6, rv6)
	teardown := func() {
		bestEffort(rem4)
		bestEffort(rem6)
	}
	if err := runRules(ins4); err != nil {
		teardown()
		return nil, err
	}
	if err := runRules(ins6); err != nil {
		teardown()
		return nil, err
	}
	return teardown, nil
}

// addHostsEntries maps each of the target's names to the first allowed address
// of its family in the shared /etc/hosts, tagged with the uid, so an operator
// can use any of the host's names inside the jail (where outbound DNS is
// blocked by the cage) and each resolves to an address they are allowed to
// reach. Returns a remover that strips exactly this uid's tagged lines. A
// no-op for a name that is itself an address or that has no allowed address of
// a matching family. One shared lock and one file rewrite for the whole set.
func addHostsEntries(uid int, hosts []string, cidrs []string) func() {
	v4, v6 := splitFamilies(cidrs)
	first := func(fam []string) string {
		if len(fam) > 0 {
			return fam[0]
		}
		return ""
	}
	tag := "# ghostjail:" + strconv.Itoa(uid)
	var lines []string
	seen := map[string]bool{}
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" || seen[host] || net.ParseIP(host) != nil {
			continue // no name, a dup, or the "name" is itself an address
		}
		// Prefer a v4 address for the name, fall back to v6, so a name with
		// only an AAAA still resolves rather than being dropped.
		ip := first(v4)
		if ip == "" {
			ip = first(v6)
		}
		if ip == "" {
			continue
		}
		seen[host] = true
		lines = append(lines, fmt.Sprintf("%s %s %s", ip, host, tag))
	}
	if len(lines) == 0 {
		return func() {}
	}
	hostsMu.Lock()
	defer hostsMu.Unlock()
	//nolint:gosec // G304: a fixed path, not caller input.
	f, err := os.OpenFile(hostsFile, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return func() {}
	}
	for _, l := range lines {
		_, _ = fmt.Fprintln(f, l)
	}
	_ = f.Close()
	return func() { removeHostsTag(tag) }
}

// removeHostsTag rewrites /etc/hosts without any line carrying the tag.
func removeHostsTag(tag string) {
	hostsMu.Lock()
	defer hostsMu.Unlock()
	b, err := os.ReadFile(hostsFile)
	if err != nil {
		return
	}
	var kept []string
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.Contains(line, tag) {
			kept = append(kept, line)
		}
	}
	//nolint:gosec // G306: /etc/hosts is world-readable by design.
	_ = os.WriteFile(hostsFile, []byte(strings.Join(kept, "\n")), 0o644)
}

// jailProc is a jailed login-shell PTY: a hostProc plus the teardown that
// removes the cage. Its close ends the shell AND releases the uid, the
// iptables rules and the hosts entry, so nothing a jail created outlives it.
type jailProc struct {
	*hostProc
	once     sync.Once
	teardown func()
}

func (p *jailProc) close() error {
	err := p.hostProc.close()
	p.once.Do(p.teardown)
	return err
}

// spawnJailedShell builds the cage, then starts a login shell inside it as the
// jail uid. A var, like spawnHostShell, so the manager's open/pump path is
// testable with a fake; the real one is only exercised in the agent image,
// where iptables and root exist.
var spawnJailedShell = func(spec JailSpec) (hostShellProc, error) {
	uid, err := allocJailUID()
	if err != nil {
		return nil, err
	}
	// The full allow-list: the server's known addresses plus the current
	// A/AAAA of every DNS name of the target. Hosts defaults to the single
	// primary name for an older server that sends none.
	hosts := spec.Hosts
	if len(hosts) == 0 && spec.Host != "" {
		hosts = []string{spec.Host}
	}
	allowed := jailAddrs(spec.Cidrs, hosts, lookupIP)
	if len(allowed) == 0 {
		freeJailUID(uid)
		return nil, fmt.Errorf("no address to confine the shell to")
	}
	// The cage comes up BEFORE the shell. If it will not, the uid is freed
	// and the error returned: the server is told the shell was refused, and
	// no unconfined terminal to a target is ever spawned.
	removeCage, err := installCage(uid, allowed)
	if err != nil {
		freeJailUID(uid)
		return nil, fmt.Errorf("could not confine the shell: %w", err)
	}
	removeHosts := addHostsEntries(uid, hosts, allowed)
	teardown := func() {
		removeCage()
		removeHosts()
		freeJailUID(uid)
	}

	//nolint:gosec // G204: the operator's own login shell on a box they own; name is $SHELL or a literal path, the only arg is "-i", no interpolation.
	cmd := exec.Command(loginShell(), "-i")
	cmd.Env = append(jailEnv(), "TERM=xterm-256color",
		"GHOST_JAIL="+strings.Join(allowed, ","))
	cmd.SysProcAttr = jailCredential(uint32(uid))
	f, err := pty.Start(cmd)
	if err != nil {
		teardown()
		return nil, err
	}
	_ = pty.Setsize(f, &pty.Winsize{Rows: 40, Cols: 120})
	return &jailProc{hostProc: &hostProc{master: f, cmd: cmd}, teardown: teardown}, nil
}

// jailEnv is a minimal environment for the jailed shell: the box's PATH and a
// writable HOME under /tmp, without the operator's own variables, since it
// runs as an unprivileged uid that owns nothing under the real HOME.
func jailEnv() []string {
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	return []string{"PATH=" + path, "HOME=/tmp", "USER=ghostjail"}
}

// jailCredential runs the shell as the dedicated jail uid (and a matching gid),
// which is what the iptables owner match keys on: the shell is unprivileged and
// caged, not root. NoSetGroups drops supplementary groups so it inherits none
// of root's.
//
// It also raises ONE ambient capability on the dropped shell: CAP_NET_RAW, and
// nothing else. Without it the caged shell is uid 60000 with an empty
// capability set, so every raw-socket tool the operator reaches for inside the
// cage fails the moment it tries to open the socket -- `nmap -sS` reports "you
// requested a scan type which requires root privileges", `ping` reports
// "permission denied (are you root?)", and masscan refuses outright. The owner
// match confines what the shell may *reach*; it does not grant the shell the
// capability to craft the packets a SYN scan or an ICMP echo needs. An ambient
// capability survives the setuid to the unprivileged uid (ordinary permitted/
// effective caps are wiped across a uid change; ambient ones are raised again
// by the kernel after it), so the shell lands as uid 60000 holding CAP_NET_RAW
// and can raw-socket while staying fully inside the egress cage -- raw packets
// are still generated by uid 60000 and so are still owner-matched and still
// rejected for any address but the target's. Connect scans and nslookup need no
// capability and keep working regardless.
//
// CAP_NET_ADMIN is deliberately NOT granted. NET_ADMIN would let the caged uid
// run iptables itself and simply DELETE its own GHOSTJAIL owner-match chain,
// tearing the cage down from the inside and escaping confinement -- the exact
// containment this whole file exists to enforce. nmap/masscan/ping want only
// NET_RAW; none of the in-cage recon tooling needs NET_ADMIN, so the ambient
// set is {CAP_NET_RAW} and strictly nothing more. (The Ghost process as a whole
// still holds NET_ADMIN, which is how it builds and tears down the cage as root
// before dropping the shell -- but that capability is never passed down to the
// shell.)
//
// The ambient set is Linux-only (syscall.SysProcAttr.AmbientCaps does not exist
// on other unixes), so the actual assignment lives in applyJailAmbientCaps,
// which is a no-op off Linux. The agent only ever runs jailed shells in its
// Linux container; the stub just keeps the package building on a dev macOS box.
func jailCredential(uid uint32) *syscall.SysProcAttr {
	attr := &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid: uid, Gid: uid, NoSetGroups: true,
		},
		Setsid: true,
	}
	applyJailAmbientCaps(attr)
	return attr
}

// SweepStaleJails removes any jail chains and OUTPUT jumps a previous Ghost
// left behind -- a crash or a hard kill skips the per-session teardown, and a
// leftover REJECT chain would silently keep caging a uid the box later reuses.
// Called once at agent start. Best effort: it walks the whole jail uid range
// and deletes each uid's jump and chain in both families, ignoring the misses.
func SweepStaleJails() {
	for uid := jailUIDBase; uid <= jailUIDMax; uid++ {
		// Teardown only flushes and deletes the chain, so the allow-list and
		// resolver allowances are irrelevant here -- pass none.
		_, rem4 := jailRules("iptables", uid, nil, nil)
		_, rem6 := jailRules("ip6tables", uid, nil, nil)
		bestEffort(rem4)
		bestEffort(rem6)
	}
}
