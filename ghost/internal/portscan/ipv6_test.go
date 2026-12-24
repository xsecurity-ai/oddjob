package portscan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestIPv6WithoutARouteIsUntestedNotClosed(t *testing.T) {
	was := routable6
	defer func() { routable6 = was }()
	routable6 = func(context.Context, netip.Addr) bool { return false }

	res, err := Run(context.Background(), Config{Targets: []string{"2001:db8::1"}, Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Addrs != 0 || res.Probes != 0 || len(res.Untested) != 1 {
		t.Fatalf("addrs %d probes %d untested %v", res.Addrs, res.Probes, res.Untested)
	}
}

func TestSYNSweepConnectScansIPv6(t *testing.T) {
	wasRoute, wasSYN, wasDial := routable6, synRun, dial
	defer func() { routable6, synRun, dial = wasRoute, wasSYN, wasDial }()
	// A refusal: the test host need not have IPv6.
	dial = func(context.Context, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}
	routable6 = func(context.Context, netip.Addr) bool { return true }
	synRun = func(_ context.Context, a []netip.Addr, p []uint16, _ *limiter,
		_ time.Duration) (*Result, string) {
		for _, x := range a {
			if is6(x) {
				t.Errorf("IPv6 handed to the SYN scanner: %v", x)
			}
		}
		return &Result{Probes: len(a) * len(p)}, ""
	}
	res, err := Run(context.Background(), Config{
		Targets: []string{"127.0.0.1", "::1"}, Ports: "1", SYN: true, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != "syn" || res.Connected6 != 1 || res.Addrs != 2 || res.Probes != 2 {
		t.Fatalf("mode %s v6 %d addrs %d probes %d", res.Mode, res.Connected6, res.Addrs, res.Probes)
	}
}

func TestADialThatNeverLeftIsNotATest(t *testing.T) {
	was := dial
	defer func() { dial = was }()
	dial = func(context.Context, string, time.Duration) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Err: os.NewSyscallError("socket", syscall.EMFILE)}
	}
	res, err := Run(context.Background(), Config{Targets: []string{"127.0.0.1"}, Ports: "80,443"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Addrs != 0 || res.Probes != 0 || len(res.Untested) != 1 {
		t.Fatalf("addrs %d probes %d untested %v", res.Addrs, res.Probes, res.Untested)
	}
}

func TestACancelledScanTestsNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := Run(ctx, Config{Targets: []string{"127.0.0.1"}, Ports: "80"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Addrs != 0 || len(res.Untested) != 1 {
		t.Fatalf("addrs %d untested %v", res.Addrs, res.Untested)
	}
}
