package livedriver

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// Chromium's proxy covers every target in the fresh profile, including
// popups and workers that are not attached to the recorder CDP session.
// The proxy only dials the account's origin; Chromium must not implicitly
// bypass it for loopback. The per-tab Fetch gate also rejects non-web
// schemes and stops cross-origin redirects before committing a document.

// ScopedProxy is `scopedProxy` for the native display, which is in another
// package and must use the SAME rule rather than a second copy of it: a
// recording and a replay that scoped the origin differently would disagree
// about what "inside the application" means.
func ScopedProxy(ctx context.Context, origin string) (string, func(), error) {
	return scopedProxy(ctx, origin, nil)
}

// DialCheck is a net.Dialer's Control: it sees the address a name resolved to
// and can refuse the connection.
type DialCheck = func(network, address string, c syscall.RawConn) error

// ScopedProxyChecked is ScopedProxy that asks `check` before it connects.
func ScopedProxyChecked(ctx context.Context, origin string, check DialCheck) (string, func(), error) {
	return scopedProxy(ctx, origin, check)
}

// SelectorJS is the selector builder of the recorder, for another runner that
// has to name an element the same way.
const SelectorJS = jsSelectorFor

// GateRequests is `gateRequests` for the native display: the same-origin
// Fetch gate, shared so the headed session is confined by the same rule the
// replay is.
func GateRequests(ctx context.Context, origin string) error { return gateRequests(ctx, origin) }

func scopedProxy(ctx context.Context, origin string, check DialCheck) (string, func(), error) {
	u, err := url.Parse(OriginKey(origin))
	if err != nil || u.Host == "" {
		return "", nil, fmt.Errorf("invalid browser origin")
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	target := net.JoinHostPort(u.Hostname(), port)
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: check}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, target)
	}}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			if u.Scheme != "https" || !strings.EqualFold(r.Host, target) {
				http.Error(w, "outside browser origin", http.StatusForbidden)
				return
			}
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "proxy tunnel unavailable", http.StatusInternalServerError)
				return
			}
			upstream, err := dialer.DialContext(r.Context(), "tcp", target)
			if err != nil {
				http.Error(w, "origin unavailable", http.StatusBadGateway)
				return
			}
			// Teardown is best-effort; after hijack there is no HTTP response
			// to report copy or close failures to.
			defer func() { _ = upstream.Close() }()
			down, buf, err := hijacker.Hijack()
			if err != nil {
				return
			}
			defer func() { _ = down.Close() }()
			_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
			if buf.Flush() != nil {
				return
			}
			go func() { _, _ = io.Copy(upstream, buf); _ = upstream.Close() }()
			_, _ = io.Copy(down, upstream)
			return
		}
		if u.Scheme != "http" || OriginKey(r.URL.String()) != OriginKey(origin) || r.URL.User != nil {
			http.Error(w, "outside browser origin", http.StatusForbidden)
			return
		}
		req := r.Clone(r.Context())
		req.RequestURI = ""
		req.Host = u.Host
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Proxy-Connection")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			http.Error(w, "origin unavailable", http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, values := range resp.Header {
			for _, v := range values {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})}
	go func() { _ = srv.Serve(ln) }()
	return "http://" + ln.Addr().String(), func() { _ = srv.Close(); tr.CloseIdleConnections() }, nil
}

func gateRequests(ctx context.Context, origin string) error {
	want := OriginKey(origin)
	chromedp.ListenTarget(ctx, func(ev any) {
		e, ok := ev.(*fetch.EventRequestPaused)
		if !ok {
			return
		}
		go func() {
			_ = chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
				if e.Request == nil || OriginKey(e.Request.URL) != want {
					return fetch.FailRequest(e.RequestID, network.ErrorReasonBlockedByClient).Do(ctx)
				}
				return fetch.ContinueRequest(e.RequestID).Do(ctx)
			}))
		}()
	})
	return chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		return fetch.Enable().WithPatterns([]*fetch.RequestPattern{{URLPattern: "*", RequestStage: fetch.RequestStageRequest}}).Do(ctx)
	}))
}
