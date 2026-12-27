//go:build !windows

package tasks

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A service that does not speak HTTP is there if its port accepts.
func TestNonHTTPPortIsReachable(t *testing.T) {
	needBash(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-x\r\n"))
			_ = c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port //nolint:errcheck // a TCP listener
	r := runPoc(context.Background(), map[string]any{
		"language": "bash", "template": "exit 0", "port": port,
		"url": "http://127.0.0.1:" + strconv.Itoa(port)}, t.TempDir())
	if r.ExitCode != PocReproduced {
		t.Fatalf("exit %d: %s", r.ExitCode, r.Output)
	}
}

// The real cage. Needs root, iptables and NET_ADMIN on Linux: run it in
// the Ghost image (`go test -c`, then run the binary there).
func TestRealSandbox(t *testing.T) {
	ctx := context.Background()
	if why := sandboxUnavailable(ctx); why != "" {
		t.Skip(why)
	}
	cageLoopbackOK = true
	t.Cleanup(func() { cageLoopbackOK = false })
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("target"))
	}))
	defer target.Close()
	other, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip("no second loopback address")
	}
	defer func() { _ = other.Close() }()
	go func() {
		_ = (&http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}).Serve(other)
	}()
	work := t.TempDir()
	if err := os.WriteFile(work+"/identity.json", []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `[ "$(id -u)" -ge 61000 ] || exit 11
cat ` + work + `/identity.json 2>/dev/null && exit 12
[ "$(curl -s -m 5 "$POC_URL")" = target ] || exit 13
curl -s -m 5 -o /dev/null http://` + other.Addr().String() + `/ && exit 14
[ "$(ulimit -u)" = 128 ] || exit 15
(setsid sleep 30 >/dev/null 2>&1 &)
echo x > /tmp/left-behind
exit 0`
	r := runPoc(ctx, map[string]any{"language": "bash", "template": script,
		"url": target.URL, "unattended": true}, work)
	if r.ExitCode != PocReproduced {
		t.Fatalf("exit %d: %s", r.ExitCode, r.Output)
	}
	if _, err := os.Stat("/tmp/left-behind"); err == nil {
		t.Error("the script's file survived it")
	}
	began := time.Now()
	r = runPoc(ctx, map[string]any{"language": "bash", "template": "sleep 120",
		"url": target.URL, "unattended": true, "timeout_seconds": float64(2)}, work)
	if r.ExitCode != PocUnknown || time.Since(began) > 30*time.Second {
		t.Errorf("the deadline did not stop it: %d after %s", r.ExitCode, time.Since(began))
	}
	// What a guard stops is "could not test", whatever the script then says.
	for name, s := range map[string][2]string{
		"curl -X":         {"bash", `M=DEL; curl -s -m 5 -X "${M}ETE" "$POC_URL"; exit 1`},
		"curl -sXPOST":    {"bash", `curl -sXPOST -m 5 "$POC_URL"; exit 0`},
		"curl --data":     {"bash", `O=--data; curl -s -m 5 "$O" x "$POC_URL"; exit 0`},
		"urllib post":     {"python", "import os, urllib.request\nurllib.request.urlopen(os.environ['POC_URL'], b'x', timeout=5)\n"},
		"python too many": {"python", "import os, urllib.request\nfor i in range(40):\n    try:\n        urllib.request.urlopen(os.environ['POC_URL'], timeout=5)\n    except Exception:\n        pass\n"},
	} {
		r = runPoc(ctx, map[string]any{"language": s[0], "template": s[1],
			"url": target.URL, "unattended": true}, work)
		if r.ExitCode != PocUnknown || !strings.Contains(r.Output, "blocked") {
			t.Errorf("%s was not blocked: %d %s", name, r.ExitCode, r.Output)
		}
	}
	// Its caps: a script looping past them is refused connections.
	r = runPoc(ctx, map[string]any{"language": "bash", "unattended": true, "url": target.URL,
		"template": `ok=0; for i in $(seq 1 60); do /usr/bin/curl -s -m 2 -o /dev/null "$POC_URL" && ok=$((ok+1)); done
echo "ok=$ok"; [ "$ok" -le 40 ] && [ "$ok" -ge 5 ] && exit 0; exit 1`}, work)
	if r.ExitCode != PocReproduced {
		t.Errorf("connections were not capped: %d %s", r.ExitCode, r.Output)
	}
	// A name is resolved before the run and DNS is closed to it.
	named := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	r = runPoc(ctx, map[string]any{"language": "python", "unattended": true, "url": named,
		"template": "import os, socket, urllib.request\nprint(urllib.request.urlopen(os.environ['POC_URL'], timeout=5).read())\n" +
			"try:\n    socket.getaddrinfo('example.com', 80)\nexcept OSError:\n    raise SystemExit(0)\nraise SystemExit(1)\n"}, work)
	if r.ExitCode != PocReproduced {
		t.Errorf("DNS: %d %s", r.ExitCode, r.Output)
	}
	if hosts, _ := os.ReadFile("/etc/hosts"); strings.Contains(string(hosts), "ghost-poc-") {
		t.Errorf("the pin was left behind:\n%s", hosts)
	}
	rules, _ := execOutput("iptables", "-S")
	if strings.Contains(rules, "GHOSTPOC") {
		t.Errorf("the cage was left behind:\n%s", rules)
	}
}

// The same cage over IPv6: the target's address and port, and nothing else
// in either family. Runs where TestRealSandbox does.
func TestRealSandboxIPv6(t *testing.T) {
	ctx := context.Background()
	if why := sandboxUnavailable(ctx); why != "" {
		t.Skip(why)
	}
	cageLoopbackOK = true
	t.Cleanup(func() { cageLoopbackOK = false })
	serve := func(addr string) string {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Skip(err)
		}
		srv := &http.Server{ReadHeaderTimeout: time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("target"))
			})}
		go func() { _ = srv.Serve(l) }()
		t.Cleanup(func() { _ = srv.Close() })
		return "http://" + l.Addr().String()
	}
	target, port6, port4 := serve("[::1]:0"), serve("[::1]:0"), serve("127.0.0.1:0")
	r := runPoc(ctx, map[string]any{"language": "bash", "unattended": true, "url": target,
		"template": `[ "$POC_HOST" = ::1 ] || exit 11
[ "$(curl -s -m 5 "$POC_URL")" = target ] || exit 12
curl -s -m 5 -o /dev/null "` + port6 + `/" && exit 13
curl -s -m 5 -o /dev/null "` + port4 + `/" && exit 14
exit 0`}, t.TempDir())
	if r.ExitCode != PocReproduced {
		t.Fatalf("exit %d: %s", r.ExitCode, r.Output)
	}
	if rules, _ := execOutput("ip6tables", "-S"); strings.Contains(rules, "GHOSTPOC") {
		t.Errorf("the cage was left behind:\n%s", rules)
	}
}

func execOutput(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput() // #nosec G204 -- argv built here
	return string(out), err
}
