package livedriver

// TLS and freshness as a replay sees them, driven against real browsers.
//
// # Why the certificate test generates its own certificate
//
// The option under test turns OFF verification for one origin. To show that
// it is the only thing that changed, the same server, address and page are
// served twice over TLS: once with a certificate Chromium rejects and once
// with one it accepts for this host. The rejected one names a DIFFERENT host
// (`mismatch.acme.example`) for an address on 127.0.0.1, which is exactly
// the shape of a customer application behind a proxy with the wrong
// certificate -- and it is generated here, in memory, so nothing is copied
// from a client and nothing is written to the tree.
//
// # Why the freshness test asserts on the fixture's own counter
//
// "A held jar was not used" cannot be shown by the result looking right: a
// restored jar that still works produces the same signed-in page as a fresh
// sign-in. So the fixture counts LOGIN POSTs. A run with `force_fresh` in
// its plan must increment it; a run without one and with a valid jar must
// not. That is the difference between "it worked" and "the flow was run".

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

// selfSigned makes a certificate for `names`, self-signed, for the test's
// own loopback server.
func selfSigned(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: names[0]},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              names,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	// Through PEM and back, which is the path a real certificate takes and
	// the one `tls.X509KeyPair` is written for.
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("key der: %v", err)
	}
	pair, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	return pair
}

// loginPage is the only page the TLS fixture serves: a sign-in form and,
// once signed in, a marker page. Enough for `Play` to land on a `check`.
const tlsLoginHTML = `<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in</h1>
<form method="post" action="/login">
  <label>Email <input type="email" name="email" id="email"></label>
  <label>Password <input type="password" name="password" id="password"></label>
  <button type="submit" id="go">Sign in</button>
</form></body></html>`

const tlsHomeHTML = `<!doctype html><html><head><title>Dashboard</title></head><body>
<h1>Signed in</h1><p id="who">tester@acme.example</p></body></html>`

// tlsFixture is the loopback HTTPS application, one certificate per server.
func tlsFixture(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if _, err := r.Cookie("sid"); err != nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(tlsHomeHTML))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(tlsLoginHTML))
			return
		}
		if r.FormValue("email") != "tester@acme.example" || r.FormValue("password") != "correct-horse-battery" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(tlsLoginHTML))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "sid-" + r.FormValue("email"), Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && err != http.ErrServerClosed {
			t.Errorf("serve TLS fixture: %v", err)
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + ln.Addr().String()
}

// The certificate test needs a Chromium that honours
// `--ignore-certificate-errors` per process. The default allocator options
// are copied and one switch appended, which is the same construction the
// driver uses; asserting the count of switch occurrences keeps a future
// default from silently adding a second, contradictory one.
func TestTLSFixtureIsActuallyRejected(t *testing.T) {
	exe := browserOrSkip(t)
	bad := tlsFixture(t, selfSigned(t, "mismatch.acme.example"))
	out := Play(context.Background(), Options{Browser: exe}, bad,
		[]Step{{Kind: "goto", URL: bad + "/login"}}, nil, 15*time.Second)
	if out.FailedClass != "certificate" {
		t.Fatalf("a mismatched certificate was not refused with the certificate class: %+v", out)
	}
	if strings.Contains(out.Failed, "mismatch.acme.example") {
		t.Fatalf("the refusal relayed the certificate's own name into the result: %q", out.Failed)
	}
}

// The same origin, the same server, the only difference being the plan's
// per-origin certificate option: verification on refuses, off signs in.
func TestAllowInvalidTLSIsWhatMakesAMismatchedCertificateWork(t *testing.T) {
	exe := browserOrSkip(t)
	url := tlsFixture(t, selfSigned(t, "mismatch.acme.example"))
	steps := []Step{
		{Kind: "goto", URL: url + "/login"},
		{Kind: "fill", Selector: "#email", Secret: "login.email"},
		{Kind: "fill", Selector: "#password", Secret: "login.password"},
		{Kind: "click", Selector: "#go"},
		{Kind: "check", Expect: "authenticated", Selector: "#who", URL: url + "/"},
	}
	values := func(_ context.Context, _ int, s Step) (string, error) {
		if s.Secret == "login.email" {
			return "tester@acme.example", nil
		}
		return "correct-horse-battery", nil
	}

	verified := Play(context.Background(), Options{Browser: exe}, url, steps, values, 15*time.Second)
	// Zero steps ran: `goto` is step 1 and the navigation is what the
	// certificate stopped. Nothing was typed into any page.
	if verified.Ran != 0 || verified.Facts.PasswordField || verified.FailedClass != "certificate" {
		t.Fatalf("with verification on the replay should stop at the certificate before typing: %d steps, class %q", verified.Ran, verified.FailedClass)
	}
	if !strings.Contains(verified.Failed, "accept an invalid TLS certificate") {
		t.Fatalf("the certificate refusal does not say how to proceed: %q", verified.Failed)
	}

	allowed := Play(context.Background(), Options{Browser: exe, AllowInvalidTLS: true}, url, steps, values, 15*time.Second)
	if allowed.Facts.Error != "" || allowed.Failed != "" {
		t.Fatalf("with the option on the same origin did not sign in: error %q, failed %q", allowed.Facts.Error, allowed.Failed)
	}
	if !allowed.Facts.Positive || !allowed.Facts.SessionCookie {
		t.Fatalf("the signed-in page was not recognised with the option on: %+v", allowed.Facts)
	}
	// The option is per browser and per origin: every browser this run
	// opened had it, which is what `Verify` is given here too.
	check := Step{Kind: "check", Expect: "authenticated", Selector: "#who", URL: url + "/"}
	if proof := CookieProof(context.Background(), Options{Browser: exe, AllowInvalidTLS: true}, url, check, allowed.Cookies); len(proof) == 0 {
		t.Fatalf("the cookie proof could not reach the same origin with the option on")
	}
	if anon := AnonymousDenied(context.Background(), Options{Browser: exe, AllowInvalidTLS: true}, url, check); !anon {
		t.Fatalf("the anonymous control could not be observed with the option on, so a positive would never be trusted")
	}
}

// A certificate Chromium ACCEPTS without the option must not be treated as
// one that needs it: the option is not a blanket "ignore TLS", and a run
// that turned it on by default would never notice a real certificate
// problem again.
func TestVerificationIsOnByDefault(t *testing.T) {
	exe := browserOrSkip(t)
	url := tlsFixture(t, selfSigned(t, "127.0.0.1"))
	// A self-signed certificate for 127.0.0.1 is still not trusted by the
	// system store, so verification on must refuse it. Trusting a
	// self-signed CA would require installing it, which this test does not
	// do: what it checks is that the DEFAULT refuses, which is the only
	// direction that protects anyone.
	out := Play(context.Background(), Options{Browser: exe}, url,
		[]Step{{Kind: "goto", URL: url + "/login"}}, nil, 15*time.Second)
	if out.FailedClass != "certificate" {
		t.Fatalf("verification was not the default: class %q, failed %q", out.FailedClass, out.Failed)
	}
}

// The browser the driver opens carries the switch exactly when the plan's
// per-origin option says so.
//
// Asserted on the ARGUMENTS of the real exec.Cmd Chromium is started with,
// captured through chromedp's own hook: an option is a closure over
// chromedp's private state, so "is the flag in the list" is not a question
// this package can answer, and "did Chromium get the flag" is the one that
// matters. The two lists must otherwise be identical.
func TestAllowInvalidTLSTouchesOnlyTheAllocatorOptions(t *testing.T) {
	browser := browserOrSkip(t)
	startArgs := func(o Options) []string {
		var captured []string
		orig := o
		// The hook is added where `start` builds the list, by wrapping the
		// one exported way in: a caller-supplied ModifyCmdFunc.
		ctx, closeAll, err := startWithCapture(context.Background(), orig, func(args []string) { captured = args })
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		defer closeAll()
		if err := chromedp.Run(ctx); err != nil {
			t.Fatalf("start the browser: %v", err)
		}
		if captured == nil {
			t.Fatal("the launch arguments were never captured")
		}
		return captured
	}
	off := startArgs(Options{Browser: browser})
	on := startArgs(Options{Browser: browser, AllowInvalidTLS: true})
	if strings.Contains(strings.Join(off, " "), "ignore-certificate-errors") {
		t.Fatalf("verification was disabled without the option: %v", off)
	}
	if n := strings.Count(strings.Join(on, " "), "ignore-certificate-errors"); n != 1 {
		t.Fatalf("the option added %d certificate switches, want exactly 1: %v", n, on)
	}
	strip := func(args []string) []string {
		out := make([]string, 0, len(args))
		for _, a := range args {
			if a == "--ignore-certificate-errors" || a == "ignore-certificate-errors" {
				continue
			}
			// The debugging port and the per-run profile differ every
			// time and are not what is under test.
			if strings.HasPrefix(a, "--remote-debugging-port") || strings.HasPrefix(a, "--user-data-dir") {
				continue
			}
			out = append(out, a)
		}
		return out
	}
	// Order is not meaningful: chromedp renders its flags from a map, so
	// two launches of the SAME options do not agree on order either. The
	// sets are what must match.
	strippedOff, strippedOn := strip(off), strip(on)
	sort.Strings(strippedOff)
	sort.Strings(strippedOn)
	if strings.Join(strippedOff, " ") != strings.Join(strippedOn, " ") {
		t.Fatalf("the certificate option changed more than the certificate switch:\noff: %v\non:  %v", off, on)
	}
}
