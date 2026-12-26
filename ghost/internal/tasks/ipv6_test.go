package tasks

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// fakeIPv6 sets whether IPv6 works on this host, and three names:
// v4, v6 and both.acme.example.
func fakeIPv6(t *testing.T, works bool) {
	t.Helper()
	oldR, oldL, oldS := hasRoute6, lookupIPs, ipv6State.Load()
	t.Cleanup(func() { hasRoute6, lookupIPs = oldR, oldL; ipv6State.Store(oldS) })
	hasRoute6 = func(context.Context, netip.Addr) bool { return works }
	SetIPv6(recon.IPv6{OK: works, Outbound: "2001:db8::99", Note: "test"})
	four, six := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	lookupIPs = func(_ context.Context, n string) ([]netip.Addr, error) {
		switch n {
		case "v4.acme.example":
			return []netip.Addr{four}, nil
		case "v6.acme.example":
			return []netip.Addr{six}, nil
		case "both.acme.example":
			return []netip.Addr{four, six}, nil
		}
		return nil, errors.New("no such host")
	}
}

func TestSubjectHost(t *testing.T) {
	for in, want := range map[string]string{
		"2001:db8::1": "2001:db8::1", "[2001:db8::1]": "2001:db8::1",
		"[2001:db8::1]:8443": "2001:db8::1", "https://[2001:db8::1]:8443/a": "2001:db8::1",
		"2001:db8::/64": "2001:db8::", "fe80::1%eth0": "fe80::1%eth0",
		"app.acme.example:443": "app.acme.example", "app.acme.example/x": "app.acme.example",
		"http://192.0.2.1/": "192.0.2.1", "192.0.2.0/24": "192.0.2.0",
	} {
		if got := subjectHost(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestGuardWithoutIPv6(t *testing.T) {
	fakeIPv6(t, false)
	for _, target := range []string{"2001:db8::1", "[2001:db8::1]:443", "https://[2001:db8::1]/", "2001:db8::/64", "v6.acme.example", "fe80::1%eth0"} {
		called := false
		res := RunKind(t.Context(), "nmap", func(context.Context, map[string]any, string) Result {
			called = true
			return Result{Status: "done"}
		}, map[string]any{"targets": []any{target}}, "")
		if called || res.Status != "failed" || !strings.Contains(res.Error, notTestedMark) || !strings.Contains(res.Error, target) {
			t.Errorf("%s: ran=%v %+v", target, called, res)
		}
	}

	var got []string
	res := RunKind(t.Context(), "httpx", func(_ context.Context, a map[string]any, _ string) Result {
		got = targets(a)
		return Result{Status: "done", Summary: "ok"}
	}, map[string]any{"targets": []any{"192.0.2.1", "2001:db8::1", "both.acme.example", "v4.acme.example", "gone.acme.example"}}, "")
	if !slices.Equal(got, []string{"192.0.2.1", "both.acme.example", "v4.acme.example", "gone.acme.example"}) {
		t.Errorf("ran against %v", got)
	}
	for _, want := range []string{"ok; NOT TESTED: 1 IPv6 target(s): 2001:db8::1", "1 name(s), tested over IPv4 only: both.acme.example"} {
		if !strings.Contains(res.Summary, want) {
			t.Errorf("summary %q lacks %q", res.Summary, want)
		}
	}

	// A lookup goes to a resolver, not to the address.
	if note, r := guardIPv6(t.Context(), "nslookup", map[string]any{"targets": "2001:db8::1"}); note != "" || r != nil {
		t.Error("a DNS task was held back")
	}
}

func TestGuardWithIPv6(t *testing.T) {
	fakeIPv6(t, true)
	args := map[string]any{"targets": []any{"2001:db8::1", "both.acme.example"}}
	if note, r := guardIPv6(t.Context(), "nuclei", args); note != "" || r != nil {
		t.Fatalf("%q %+v", note, r)
	}
	if got := targets(args); !slices.Equal(got, []string{"[2001:db8::1]", "both.acme.example"}) {
		t.Errorf("targets %v", got)
	}
}

// An internal IPv6 network needs a route, not the internet.
func TestInternalIPv6WithoutInternet(t *testing.T) {
	fakeIPv6(t, false)
	hasRoute6 = func(_ context.Context, a netip.Addr) bool { return a.IsPrivate() }
	if note, r := guardIPv6(t.Context(), "nmap", map[string]any{"targets": "fd00::1"}); note != "" || r != nil {
		t.Errorf("%q %+v", note, r)
	}
}

func TestNmapNameFamilies(t *testing.T) {
	fakeIPv6(t, true)
	only6, both := nameFamilies(t.Context(), []string{"192.0.2.0/24", "v4.acme.example", "v6.acme.example", "both.acme.example"})
	if !slices.Equal(only6, []string{"v6.acme.example"}) || !slices.Equal(both, []string{"both.acme.example"}) {
		t.Errorf("only6=%v both=%v", only6, both)
	}
}

func server6(t *testing.T, h http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback here")
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}} //nolint:gosec // G112: a test server
	srv.Start()
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return srv, port
}

func TestMasscanSweepsIPv6ItCannot(t *testing.T) {
	_, port := server6(t, hiPage)
	got := sweep6(t.Context(), map[string]any{}, []string{"::1"}, port, "1000")
	doc := got.xml(`<nmaprun scanner="masscan"><host endtime="1"><address addr="192.0.2.1" addrtype="ipv4"/></host><runstats></runstats></nmaprun>`)
	if got.untested || !strings.Contains(doc, `addr="::1" addrtype="ipv6"`) || !strings.Contains(doc, "192.0.2.1") ||
		!strings.Contains(got.note, "connect-scanned") {
		t.Errorf("%+v\n%s", got, doc)
	}
	for name, a := range map[string][3]string{
		"range too large": {"2001:db8::/32", "80", ""},
		"exclusions":      {"2001:db8::1", "80", "--exclude 2001:db8::1"},
		"udp ports":       {"2001:db8::1", "U:53", ""},
	} {
		got := sweep6(t.Context(), map[string]any{"extra": a[2]}, []string{a[0]}, a[1], "1000")
		if !got.untested || !strings.Contains(got.note, notTestedMark) || got.doc != "" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestRequestsToIPv6(t *testing.T) {
	if got := string(rawRequest("GET", "2001:db8::1", 80, "http", "/a", "", "", "", "")); !strings.Contains(got, "Host: [2001:db8::1]\r\n") {
		t.Errorf("%q", got)
	}
	var seen atomic.Value
	_, port := server6(t, func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.Host)
		if len(r.URL.Path) > 2 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	raw := base64.StdEncoding.EncodeToString([]byte("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	n, _ := strconv.Atoi(port)
	for _, h := range []string{"::1", "[::1]"} {
		res := runReplay(t.Context(), map[string]any{"host": h, "port": n, "raw_b64": raw}, "")
		if res.Status != "done" || !strings.Contains(res.Output, `"status": 200`) || !strings.Contains(res.Summary, "[::1]:"+port) {
			t.Errorf("replay to %s: %+v", h, res)
		}
	}
	res := runGobuster(t.Context(), map[string]any{"url": "http://[::1]:" + port, "words": []any{"a"}}, t.TempDir())
	host, _ := seen.Load().(string)
	if res.Status != "done" || host != "[::1]:"+port {
		t.Errorf("gobuster: host %q, %+v", host, res)
	}
	res = runVhost(t.Context(), map[string]any{"url": "http://[2001:db8::1]:" + port}, t.TempDir())
	if res.Status != "failed" || !strings.Contains(res.Error, "domain") {
		t.Errorf("vhost: %+v", res)
	}
	res = runKatana(t.Context(), map[string]any{"targets": "http://[::1]:" + port, "depth": 1}, t.TempDir())
	if res.Status != "done" || !strings.Contains(res.Output, "[::1]:"+port) {
		t.Errorf("katana: %+v", res)
	}
}

// A target with only IPv6 cannot connect back to an IPv4 address.
func TestCallbackForAnIPv6Target(t *testing.T) {
	fakeIPv6(t, true)
	if got := callbackHost6(map[string]any{"host": "[2001:db8::1]"}); got != "2001:db8::99" {
		t.Errorf("got %q", got)
	}
	for _, a := range []map[string]any{{}, {"host": "192.0.2.1"}, {"targets": []any{"2001:db8::1", "app.acme.example"}}} {
		if got := callbackHost6(a); got != "" {
			t.Errorf("%v: %q", a, got)
		}
	}
	args := map[string]any{"callback": "tcp", "callback_host": "2001:db8::99", "host": "2001:db8::1",
		"a": "{{callback_host}}", "b": "{{callback}}"}
	r := openCallback(t.Context(), args)
	defer r.l.Close()
	if args["a"] != "[2001:db8::99]" || !strings.HasPrefix(str(args, "b"), "[2001:db8::99]:") {
		t.Errorf("%v", args)
	}
}
