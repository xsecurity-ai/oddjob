//go:build linux

package shell

// The relay's own contract, with a real browser behind it.
//
// # What this establishes
//
// A session's feed is relayed in ONE order, over the connection the relay
// actually reads: `desktop_ready` first, the trace as it happened, and
// `trace_end` after `finish` -- which answers promptly on a page that is not
// loading anything. Nothing here goes around the relay to inspect the session
// directly: the point is the connection `pumpBrowser` reads.

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/xsecurity-ai/oddjob/ghost/internal/identity"
	"github.com/xsecurity-ai/oddjob/ghost/internal/socksrelay"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/desktop"
)

func relayBrowserOrSkip(t *testing.T) string {
	t.Helper()
	exe := os.Getenv("CHROME")
	if exe == "" {
		for _, n := range []string{"chromium", "google-chrome", "google-chrome-stable", "chrome"} {
			if p, err := exec.LookPath(n); err == nil {
				exe = p
				break
			}
		}
	}
	if exe == "" {
		t.Skip("no Chromium on this host; set CHROME")
	}
	for _, n := range []string{"Xvfb", "x11vnc", "xauth", "bwrap"} {
		if _, err := exec.LookPath(n); err != nil {
			t.Skipf("%s is not installed", n)
		}
	}
	return exe
}

func TestTheRelaySaysReadyFirstAndEndsWithTrace(t *testing.T) {
	exe := relayBrowserOrSkip(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if issues := desktop.SelfCheck(ctx, exe, nil); len(issues) != 0 {
		// The plain probe is the strictest question: where a wrapper is
		// needed this host says so, and the test has nothing to add to it.
		t.Fatalf("live browser preflight: %v", issues)
	}

	srv := newFixtureApp(t)
	m, transport, _ := newManager(t)
	spec := BrowserSpec{Stream: 8801, Origin: srv, Nonce: "fixture", AgentID: 1, Key: make([]byte, 32), Browser: exe}
	m.ReconcileBrowser(ctx, []BrowserSpec{spec})
	defer m.ReconcileBrowser(ctx, nil)
	frames := transport.of(socksrelay.BROWSER)
	if len(frames) != 1 {
		t.Fatal("browser stream was not announced")
	}
	id := frames[0].Stream
	var incoming, outgoing int
	var rest []byte
	var received []map[string]any
	readThrough := func(want func(map[string]any) bool) map[string]any {
		t.Helper()
		var found map[string]any
		waitFor(t, "sealed browser reply", func() bool {
			for _, f := range transport.of(socksrelay.DATA)[incoming:] {
				got, err := identity.Unseal(spec.Key, string(f.Payload), spec.binding("res", incoming))
				if err != nil {
					t.Fatal(err)
				}
				incoming++
				rest = append(rest, got...)
			}
			for {
				line, remaining, ok := bytes.Cut(rest, []byte{'\n'})
				if !ok {
					return false
				}
				rest = remaining
				var event map[string]any
				if err := json.Unmarshal(line, &event); err != nil {
					t.Fatal(err)
				}
				received = append(received, event)
				if want(event) {
					found = event
					return true
				}
			}
		})
		return found
	}
	command := func(chunk string) {
		t.Helper()
		sealed, err := identity.Seal(spec.Key, []byte(chunk), spec.binding("req", outgoing))
		if err != nil {
			t.Fatal(err)
		}
		outgoing++
		frame, err := socksrelay.Encode(socksrelay.DATA, id, []byte(sealed))
		if err != nil {
			t.Fatal(err)
		}
		transport.in <- frame
	}
	first := readThrough(func(m map[string]any) bool { return true })
	if first["t"] != "desktop_ready" {
		t.Fatal("desktop_ready was not the first sealed line")
	}
	readThrough(func(m map[string]any) bool { e, _ := m["event"].(map[string]any); return e["kind"] == "page" })
	for _, event := range received {
		if event["t"] == "rfb" {
			t.Fatal("RFB arrived before viewer readiness")
		}
	}
	command(`{"a":"rfb_`)
	command("open\"}\n")
	greeting := readThrough(func(m map[string]any) bool { return m["t"] == "rfb" })
	if data, _ := greeting["data"].(string); !strings.HasPrefix(data, "UkZC") {
		t.Fatal("RFB greeting was not relayed")
	}
	start := time.Now()
	command(`{"a":"finish"}` + "\n")
	end := readThrough(func(m map[string]any) bool { return m["t"] == "trace_end" })
	if time.Since(start) > 3*time.Second {
		t.Fatal("static page finish stalled")
	}
	facts, _ := end["facts"].(map[string]any)
	if facts["origin"] != srv || facts["status"] != float64(200) || facts["final_url"] != srv+"/" {
		t.Fatalf("unexpected final document facts: %v", facts)
	}
	if _, ok := end["cookies"].([]any); !ok {
		t.Fatal("missing cookie array")
	}
	command(`{"a":"stop"}` + "\n")
	waitFor(t, "recording stream closed", func() bool { return len(transport.of(socksrelay.CLOSE)) == 1 })
}
