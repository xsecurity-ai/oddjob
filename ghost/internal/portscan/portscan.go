package portscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Config is one scan.
type Config struct {
	// Targets are addresses, CIDRs or names. Expanded once.
	Targets []string
	// Ports is a masscan/nmap-style specification: "80,443,8000-8100".
	Ports string
	// Rate is probes per second across the whole scan. Zero means
	// unlimited, which the caller has to choose explicitly — see the
	// note on the limiter.
	Rate int
	// Timeout is how long one probe waits for an answer.
	Timeout time.Duration
	// Concurrency is how many probes may be in flight. The rate
	// limiter governs how fast they START; this governs how many can
	// be waiting at once, which is a different resource (file
	// descriptors) and needs its own bound.
	Concurrency int
	// SYN asks for a half-open scan. It needs CAP_NET_RAW and Linux;
	// where that is not available the scan falls back to connect and
	// `Result.Mode` says so, because a connect scan reported as a SYN
	// sweep is a wrong claim about how much noise was made.
	SYN bool
}

// Open is one port that answered.
type Open struct {
	Addr netip.Addr
	Port uint16
}

// Result is what the scan found, plus what it could not do.
type Result struct {
	Open []Open
	// Probes actually sent. Reported so a run that was cut short is
	// distinguishable from one that found nothing: "0 open of 64,000
	// probed" and "0 open of 12 probed" are different claims.
	Probes int
	// Addrs and Ports as expanded, for the same reason.
	Addrs int
	Ports int
	// Mode is "syn" or "connect" — what was actually done, not what
	// was asked for.
	Mode string
	// Fallback explains a SYN request that became a connect scan.
	// Empty when nothing was substituted.
	Fallback string
	// Untested are addresses nothing could be learned about. Their ports
	// are unknown, not closed.
	Untested []netip.Addr
	// Unsent counts probes this machine could not send to addresses that
	// were otherwise tested: those ports are unknown too.
	Unsent int
	// Connected6 counts IPv6 addresses that a SYN sweep connect-scanned,
	// the SYN scanner being IPv4 only.
	Connected6 int
}

// Swapped by tests: neither a missing route nor a raw socket can be
// arranged on every machine they run on.
var (
	synRun    = runSYN
	routable6 = func(ctx context.Context, a netip.Addr) bool {
		// A UDP dial sends nothing; it only asks the kernel for a route.
		var d net.Dialer
		c, err := d.DialContext(ctx, "udp6", net.JoinHostPort(a.String(), "1"))
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}
)

// Routable6 reports whether this host has a route to an IPv6 address.
func Routable6(ctx context.Context, a netip.Addr) bool { return routable6(ctx, a) }

func is6(a netip.Addr) bool { return a.Is6() && !a.Is4In6() }

const (
	defaultTimeout     = 2 * time.Second
	defaultConcurrency = 512
	// A deliberately modest default. The task normally sets this, and
	// a scanner whose default is "as fast as possible" is one bad
	// argument away from an incident.
	defaultRate = 1000
)

// Run performs the scan.
//
// `cfg.SYN` asks for a half-open scan; without Linux and CAP_NET_RAW
// it falls back to connect. `Result.Mode` always reports what was
// actually done rather than what was asked for, and `Result.Fallback`
// carries the reason for a substitution. The caller is expected to
// print both: a connect scan completes the handshake and lands in the
// target's application logs, so reporting one as a SYN sweep is a
// wrong claim about how much noise was made.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	addrs, err := ExpandTargets(ctx, cfg.Targets)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no addresses to scan")
	}
	ports, err := ParsePorts(cfg.Ports)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = defaultConcurrency
	}
	rate := cfg.Rate
	if rate == 0 {
		rate = defaultRate
	}

	lim := newLimiter(rate)
	defer lim.close()

	// A host with no IPv6 route gets a failed dial for every port, which
	// is indistinguishable from "closed" once it is counted.
	var v4, v6, untested []netip.Addr
	for _, a := range addrs {
		switch {
		case !is6(a):
			v4 = append(v4, a)
		case routable6(ctx, a):
			v6 = append(v6, a)
		default:
			untested = append(untested, a)
		}
	}
	reach := append(append([]netip.Addr{}, v4...), v6...)
	if len(reach) == 0 {
		return &Result{Mode: "connect", Untested: untested}, nil
	}

	connect := func(to []netip.Addr) (*Result, error) {
		r, err := runConnect(ctx, to, ports, lim, timeout, conc)
		if err != nil {
			return nil, err
		}
		r.Addrs, r.Ports, r.Mode = len(to)-len(r.Untested), len(ports), "connect"
		return r, nil
	}

	fallback := ""
	if cfg.SYN && len(v4) == 0 {
		fallback = "the SYN scanner is IPv4 only"
	} else if cfg.SYN {
		var res *Result
		res, fallback = synRun(ctx, v4, ports, lim, timeout)
		if fallback == "" {
			res.Addrs, res.Ports, res.Mode = len(reach), len(ports), "syn"
			res.Untested = append(untested, res.Untested...)
			res.Addrs -= len(res.Untested) - len(untested)
			if len(v6) > 0 {
				r6, err := connect(v6)
				if err != nil {
					return nil, err
				}
				res.Open = append(res.Open, r6.Open...)
				res.Probes += r6.Probes
				res.Untested = append(res.Untested, r6.Untested...)
				res.Unsent += r6.Unsent
				res.Addrs -= len(r6.Untested)
				res.Connected6 = r6.Addrs
			}
			return res, nil
		}
		// Fall through to connect, carrying the reason. Not silently:
		// the caller prints this.
	}
	r, err := connect(reach)
	if err != nil {
		return nil, err
	}
	r.Fallback, r.Untested = fallback, append(untested, r.Untested...)
	return r, nil
}

func runConnect(ctx context.Context, addrs []netip.Addr, ports []uint16,
	lim *limiter, timeout time.Duration, conc int) (*Result, error) {

	var (
		mu     sync.Mutex
		open   []Open
		probes int
		sent   = map[netip.Addr]int{}
		wg     sync.WaitGroup
	)
	sem := make(chan struct{}, conc)

	// Ports outer, addresses inner. Probing every host on one port
	// before moving to the next spreads the load across the estate
	// rather than hammering one host with every port in turn, which
	// is both politer and far less likely to trip a per-host rate
	// limit on the client's side.
	for _, p := range ports {
		for _, a := range addrs {
			if ctx.Err() != nil {
				break
			}
			if err := lim.wait(ctx); err != nil {
				break
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
			}
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(a netip.Addr, p uint16) {
				defer wg.Done()
				defer func() { <-sem }()
				ok, left := probe(ctx, a, p, timeout)
				mu.Lock()
				defer mu.Unlock()
				if !left {
					return
				}
				sent[a]++
				probes++
				if ok {
					open = append(open, Open{Addr: a, Port: p})
				}
			}(a, p)
		}
	}
	wg.Wait()

	sort.Slice(open, func(i, j int) bool {
		if open[i].Addr != open[j].Addr {
			return open[i].Addr.Less(open[j].Addr)
		}
		return open[i].Port < open[j].Port
	})
	res := &Result{Open: open, Probes: probes}
	// Counted from what did go out, so an address or port never reached
	// (the task was cancelled) is unknown too.
	for _, a := range addrs {
		if sent[a] == 0 {
			res.Untested = append(res.Untested, a)
		} else {
			res.Unsent += len(ports) - sent[a]
		}
	}
	return res, nil
}

// probe is one connect attempt. -> (open, left this machine).
//
// Only a completed connection counts as open. A refusal is a closed
// port and a timeout is no answer, and neither is evidence of a
// service — conflating them is how a scan reports a firewall as an
// estate. A dial that failed HERE is no answer about anything.
func probe(ctx context.Context, a netip.Addr, p uint16, timeout time.Duration) (bool, bool) {
	c, err := dial(ctx, net.JoinHostPort(a.String(), fmt.Sprint(p)), timeout)
	if err != nil {
		return false, ctx.Err() == nil && !localFailure(err)
	}
	_ = c.Close()
	return true, true
}

// Swapped by tests.
var dial = func(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", address)
}

// localFailure: the errors that mean no packet was sent. The numbers are
// per platform, hence `localErrnos`.
func localFailure(err error) bool {
	for _, e := range localErrnos {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
