package tasks

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func unb64(t *testing.T, s string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("not base64 any more: %v", err)
	}
	return string(b)
}

// A replay's request is base64, so the placeholder inside it was
// never seen by the walk and went to the target as literal text. The
// table covers where a placeholder can sit in a raw request and what
// must NOT change around it.
func TestSubstituteCallbackInsideRawB64(t *testing.T) {
	const addr, url = "198.51.100.7:443", "http://198.51.100.7:443/tok"
	cases := []struct {
		name  string
		raw   string // decoded raw_b64 going in
		want  string // decoded raw_b64 coming out
		count int
	}{
		{
			name:  "query string",
			raw:   "GET /?u={{callback_url}} HTTP/1.1\r\nHost: a.acme.example\r\n\r\n",
			want:  "GET /?u=" + url + " HTTP/1.1\r\nHost: a.acme.example\r\n\r\n",
			count: 1,
		},
		{
			name:  "header, every placeholder",
			raw:   "GET / HTTP/1.1\r\nX-A: {{callback}} {{callback_host}} {{callback_port}}\r\n\r\n",
			want:  "GET / HTTP/1.1\r\nX-A: " + addr + " 198.51.100.7 443\r\n\r\n",
			count: 3,
		},
		{
			// The operator could not know the substituted length, so a
			// Content-Length that was right before is kept right.
			name: "body with a matching content-length is corrected",
			raw: "POST / HTTP/1.1\r\nHost: a.acme.example\r\ncontent-length: 22\r\n\r\n" +
				"u=" + "{{callback_url}}" + "&x=1",
			want: fmt.Sprintf("POST / HTTP/1.1\r\nHost: a.acme.example\r\ncontent-length: %d\r\n\r\n",
				len("u="+url+"&x=1")) + "u=" + url + "&x=1",
			count: 1,
		},
		{
			// A deliberate mismatch is the operator's test and stays.
			name:  "body with a disagreeing content-length is left alone",
			raw:   "POST / HTTP/1.1\r\nContent-Length: 999\r\n\r\nu={{callback_url}}",
			want:  "POST / HTTP/1.1\r\nContent-Length: 999\r\n\r\nu=" + url,
			count: 1,
		},
		{
			name: "two content-lengths are left alone",
			raw: "POST / HTTP/1.1\r\nContent-Length: 18\r\nContent-Length: 18\r\n\r\n" +
				"u={{callback_url}}",
			want: "POST / HTTP/1.1\r\nContent-Length: 18\r\nContent-Length: 18\r\n\r\n" +
				"u=" + url,
			count: 1,
		},
		{
			name:  "bare LF request",
			raw:   "POST / HTTP/1.1\nContent-Length: 18\n\nu={{callback_url}}",
			want:  fmt.Sprintf("POST / HTTP/1.1\nContent-Length: %d\n\nu=%s", len("u="+url), url),
			count: 1,
		},
		{
			// Binary-safe: NUL and invalid UTF-8 around the placeholder
			// survive byte for byte.
			name:  "binary body",
			raw:   "POST / HTTP/1.1\r\n\r\n\x00\xff\xfe{{callback}}\x00\x80",
			want:  "POST / HTTP/1.1\r\n\r\n\x00\xff\xfe" + addr + "\x00\x80",
			count: 1,
		},
		{
			name:  "no placeholder is untouched",
			raw:   "GET / HTTP/1.1\r\nHost: a.acme.example\r\n\r\n\x00\xff",
			want:  "GET / HTTP/1.1\r\nHost: a.acme.example\r\n\r\n\x00\xff",
			count: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{"raw_b64": b64(tc.raw), "callback": "tcp"}
			n := substituteCallback(args, addr, "198.51.100.7", 443, "tok")
			if n != tc.count {
				t.Errorf("count = %d, want %d", n, tc.count)
			}
			out, _ := args["raw_b64"].(string)
			if got := unb64(t, out); got != tc.want {
				t.Errorf("\n got: %q\nwant: %q", got, tc.want)
			}
		})
	}
}

// What is not decodable, or has nothing to replace, comes back as
// the same string -- not a re-encoding of it. replay then reports
// bad base64 in its own words.
func TestSubstituteCallbackRawB64PassesThrough(t *testing.T) {
	for _, in := range []string{"not base64 {{callback}}", b64("GET / HTTP/1.1\r\n\r\n"), ""} {
		args := map[string]any{"raw_b64": in}
		n := substituteCallback(args, "198.51.100.7:80", "198.51.100.7", 80, "t")
		if args["raw_b64"] != in || n != 0 {
			t.Errorf("%q came back %q (n=%d)", in, args["raw_b64"], n)
		}
	}
}

func TestSubstituteCallbackCounts(t *testing.T) {
	cases := []struct {
		name string
		args map[string]any
		want int
	}{
		{"none", map[string]any{"url": "https://a.acme.example/"}, 0},
		{"the callback key itself is not a use", map[string]any{"callback": "{{callback}}"}, 0},
		{"plain", map[string]any{"url": "https://a.acme.example/?u={{callback_url}}"}, 1},
		{"nested", map[string]any{"v": map[string]any{"h": []any{"{{callback}}", "{{callback_port}}"}}}, 2},
		{"raw_b64", map[string]any{"raw_b64": b64("GET /{{callback_url}} HTTP/1.1\r\n\r\n")}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := substituteCallback(tc.args, "192.0.2.1:80", "192.0.2.1", 80, "t"); got != tc.want {
				t.Errorf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func probeLocal(nonce string) func(context.Context, int, string) (string, bool, string, error) {
	return func(_ context.Context, port int, proto string) (string, bool, string, error) {
		c, err := net.Dial(proto, fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return nonce, false, err.Error(), nil
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte(nonce))
		return nonce, true, "connected", nil
	}
}

// End to end through the real replay runner: the request the target
// receives carries the listener's address, not `{{callback_url}}`.
func TestReplayCallbackReachesTheWire(t *testing.T) {
	old := ProbeCallback
	defer func() { ProbeCallback = old }()
	ProbeCallback = probeLocal("oddjob-probe-replay")

	host, port, got := rawServer(t, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", 0)
	args := replayArgs(host, port,
		"GET /fetch?u={{callback_url}} HTTP/1.1\r\nHost: a.acme.example\r\n\r\n")
	args["callback"] = "tcp"
	args["callback_host"] = "127.0.0.1"
	args["callback_wait_s"] = 1

	res := Run(context.Background(), runReplay, args, t.TempDir())
	sent := got()
	if strings.Contains(sent, "{{callback") {
		t.Fatalf("the placeholder reached the target: %q", sent)
	}
	if !strings.Contains(sent, "GET /fetch?u=http://127.0.0.1:") {
		t.Errorf("the callback URL is not in the request: %q", sent)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(res.Output), &doc); err != nil {
		t.Fatalf("output: %v", err)
	}
	cb, _ := doc["callback"].(map[string]any)
	// Reachable, named, and nothing fetched it: a measured absent.
	if cb["state"] != "absent" {
		t.Errorf("state=%v why=%v", cb["state"], cb["why"])
	}
}

// A callback task that names the listener nowhere measured nothing,
// even with the port proved reachable. Calling that `absent` is the
// false clean the ticket was about.
func TestCallbackWithNoPlaceholderIsUnknown(t *testing.T) {
	old := ProbeCallback
	defer func() { ProbeCallback = old }()
	ProbeCallback = probeLocal("oddjob-probe-unnamed")

	res := runWithWindow(t, map[string]any{
		"callback": "tcp", "callback_host": "127.0.0.1",
		"url": "https://a.acme.example/?u=nothing-here",
	})
	var doc map[string]any
	_ = json.Unmarshal([]byte(res.Output), &doc)
	cb, _ := doc["callback"].(map[string]any)
	if cb["state"] != "unknown" {
		t.Fatalf("state=%v, want unknown: %+v", cb["state"], cb)
	}
	if why, _ := cb["why"].(string); !strings.Contains(why, "placeholder") {
		t.Errorf("the reason has to say no placeholder was used, got %q", why)
	}
}
