package welcome

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// freePort asks the kernel for an unused port, then releases it. A tiny
// race remains before the decoy binds it, but on a test host nothing
// else is contending.
func freePort(t *testing.T) int {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no free port: %v", err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected addr type %T", ln.Addr())
	}
	port := addr.Port
	if cerr := ln.Close(); cerr != nil {
		t.Fatalf("close probe listener: %v", cerr)
	}
	return port
}

// waitUp polls until the decoy answers, or fails the test.
func waitUp(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if code, _ := getPath(t, port, "/"); code == 200 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("decoy never came up on :%d", port)
}

func getPath(t *testing.T, port int, path string) (int, string) {
	t.Helper()
	cl := &http.Client{Timeout: 2 * time.Second}
	resp, err := cl.Get("http://127.0.0.1:" + strconv.Itoa(port) + path)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// The decoy serves the marker page, on any path, and stops when disabled.
func TestApplyServesAndStops(t *testing.T) {
	port := freePort(t)
	var s Server
	s.Apply(true, port)
	defer s.Stop()

	waitUp(t, port)

	for _, path := range []string{"/", "/anything", "/s/login"} {
		code, body := getPath(t, port, path)
		if code != 200 {
			t.Fatalf("%s: status %d", path, code)
		}
		if !strings.Contains(body, Marker) {
			t.Fatalf("%s: body %q lacks marker %q", path, body, Marker)
		}
	}

	// Disabling takes it down.
	s.Apply(false, port)
	if code, _ := getPath(t, port, "/"); code == 200 {
		t.Fatal("decoy still answering after disable")
	}
}

// Apply with the same port twice is a no-op that keeps serving; a new
// port moves it and frees the old one.
func TestApplyIdempotentAndMove(t *testing.T) {
	p1 := freePort(t)
	var s Server
	s.Apply(true, p1)
	defer s.Stop()
	waitUp(t, p1)

	srvBefore := s.srv
	s.Apply(true, p1) // same config: must not rebuild
	if s.srv != srvBefore {
		t.Fatal("same-port Apply rebuilt the server")
	}

	p2 := freePort(t)
	s.Apply(true, p2)
	waitUp(t, p2)
	if code, _ := getPath(t, p1, "/"); code == 200 {
		t.Fatal("old port still answering after move")
	}
	if code, body := getPath(t, p2, "/"); code != 200 || !strings.Contains(body, Marker) {
		t.Fatalf("new port not serving: %d %q", code, body)
	}
}

// Marker must be exactly what the server probes for, so the two sides of
// the proof cannot drift apart silently.
func TestBodyCarriesMarker(t *testing.T) {
	if !strings.Contains(Body, Marker) {
		t.Fatalf("decoy body %q lacks marker %q", Body, Marker)
	}
	if Marker != "Welcome to Oddjob" {
		t.Fatalf("marker changed to %q — the server's decoy.Marker must match", Marker)
	}
}
