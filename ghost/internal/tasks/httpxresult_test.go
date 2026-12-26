package tasks

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func probeHTTPX(t *testing.T, target string, more map[string]any) Result {
	t.Helper()
	args := map[string]any{"targets": []any{target}, "fingerprint": false, "timeout_s": 2}
	for k, v := range more {
		args[k] = v
	}
	return runHTTPX(t.Context(), args, t.TempDir())
}

func hiPage(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<title>hi</title>") }

// rawAnswer answers with bytes net/http would never write.
func rawAnswer(s string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_, _ = io.WriteString(c, s)
			_ = c.Close()
		}
	}
}

// A live server always gives a result or a reason (#44): over http and
// https, given as a URL and as host:port.
func TestHTTPXNeverFinishesSilently(t *testing.T) {
	stall := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		live bool // a result is expected, not only a reason
	}{
		"plain":          {hiPage, true},
		"never answers":  {stall, false},
		"closes at once": {rawAnswer(""), false},
		"not http":       {rawAnswer("SSH-2.0-x\r\n"), false},
		"short body":     {rawAnswer("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc"), false},
		"binary":         {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte{0, 255, 254}) }, true},
		"error status":   {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, true},
		"redirect loop": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", r.URL.Path+"x")
			w.WriteHeader(http.StatusFound)
		}, true},
		"leaves the host": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://app.acme.example/", http.StatusFound)
		}, true},
		"bad redirect": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/%zz")
			w.WriteHeader(http.StatusFound)
		}, false},
		"bad gzip": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			hiPage(w, nil)
		}, false},
		"large headers": {func(w http.ResponseWriter, _ *http.Request) {
			for range 20 {
				w.Header().Add("X-Big", strings.Repeat("a", 60000))
			}
			hiPage(w, nil)
		}, true},
		"large body": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 6<<20)) }, true},
	} {
		srv := httptest.NewServer(c.h)
		tsrv := httptest.NewTLSServer(c.h)
		for _, target := range []string{srv.URL, strings.TrimPrefix(srv.URL, "http://"), tsrv.URL} {
			res := probeHTTPX(t, target, nil)
			if res.Status != "done" || (res.Output == "" && !strings.Contains(res.Summary, "gave no answer: ")) {
				t.Errorf("%s: no result and no reason: %+v", name, res)
			}
			if c.live && res.Output == "" {
				t.Errorf("%s: live server lost: %s", name, res.Summary)
			}
		}
		srv.Close()
		tsrv.Close()
	}
}

func TestHTTPXTLSVersions(t *testing.T) {
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(hiPage))
		srv.EnableHTTP2 = v >= tls.VersionTLS12
		srv.TLS = &tls.Config{MinVersion: v, MaxVersion: v}
		srv.StartTLS()
		if res := probeHTTPX(t, strings.TrimPrefix(srv.URL, "https://"), nil); res.Output == "" {
			t.Errorf("%s: %s", versionName(v), res.Summary)
		}
		srv.Close()
	}
}

// The library drops what its filters remove without a word.
func TestHTTPXSaysWhatItsFiltersRemoved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(hiPage))
	defer srv.Close()
	for _, extra := range []string{"-mc 404", "-fc 200-299", "-ml 1,2", "-fl 17", "-ms nope", "-fs TITLE", "-mr ^x", "-fe hi"} {
		res := probeHTTPX(t, srv.URL, map[string]any{"extra": extra})
		if res.Status != "done" || res.Output != "" || !strings.Contains(res.Summary, "1 answered and were left out") {
			t.Errorf("%s: %+v", extra, res)
		}
	}
	for _, extra := range []string{"-mc 200", "-fc 404", "-mc 100-299 -ms title", "-probe -irh -stats"} {
		if res := probeHTTPX(t, srv.URL, map[string]any{"extra": extra}); res.Output == "" {
			t.Errorf("%s: %s", extra, res.Summary)
		}
	}
	if res := probeHTTPX(t, srv.URL, map[string]any{"extra": "-mc ok"}); res.Status != "failed" {
		t.Errorf("a bad code list ran: %+v", res)
	}
}

func TestHTTPXTargetForms(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(hiPage))
	defer srv.Close()
	hp := strings.TrimPrefix(srv.URL, "http://")
	if res := probeHTTPX(t, hp+",", nil); res.Output == "" {
		t.Errorf("trailing comma: %s", res.Summary)
	}
	for target, want := range map[string]string{
		"http://%zz/":                "not a usable URL",
		"http://[fe80::1%25eth0]:80": "zone id",
		"2001:db8::/32":              "too large",
	} {
		res := probeHTTPX(t, target, nil)
		if res.Status != "failed" || !strings.Contains(res.Error, want) {
			t.Errorf("%s: %+v", target, res)
		}
	}
	res := runHTTPX(t.Context(), map[string]any{"fingerprint": false,
		"targets": []any{srv.URL, "http://%zz/"}}, t.TempDir())
	if res.Status != "done" || res.Output == "" || !strings.Contains(res.Summary, "not probed: not a usable URL (x1)") ||
		strings.Contains(res.Summary, notTestedMark) {
		t.Errorf("mixed list: %+v", res)
	}
}

func TestHTTPXOverIPv6(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback here")
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(hiPage)}} //nolint:gosec // G112: a test server
	srv.Start()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	for target, extra := range map[string]string{
		srv.URL: "", "[::1]:" + port: "", "::1": "-p http:" + port,
		"[::1]": "-p http:" + port, "::1/128": "-p http:" + port,
	} {
		if res := probeHTTPX(t, target, map[string]any{"extra": extra}); res.Output == "" {
			t.Errorf("%s: %s%s", target, res.Summary, res.Error)
		}
	}
}

// httpx ends the whole Ghost when it cannot create its files.
func TestHTTPXWithoutATempFolder(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir()+"/gone")
	if os.TempDir() == "" {
		t.Skip()
	}
	res := runHTTPX(context.Background(), map[string]any{"targets": []any{"192.0.2.1"}}, "")
	if res.Status != "failed" || !strings.Contains(res.Error, "temp folder") {
		t.Fatalf("%+v", res)
	}
}
