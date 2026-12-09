package tasks

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"testing"
	"time"
)

// makeCert builds a self-signed certificate for the test TLS server, with
// knobs for the weaknesses the grader is meant to catch.
func makeCert(t *testing.T, cn string, bits int, notBefore, notAfter time.Time) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     []string{cn},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// A live, weak TLS server: self-signed, speaks down to TLS 1.0, and will
// take a 3DES suite (insecure, no forward secrecy). Probing it should
// surface every category the grader covers except cert expiry.
func TestTestsslLiveWeakServer(t *testing.T) {
	cert, _ := makeCert(t, "weak.acme.invalid", 2048,
		time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour))
	// The deliberately-weak server the probe must detect: old protocols
	// and a 3DES suite. G402 is exactly what this fixture exists to trip.
	weakSuites := []uint16{
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, // insecure + static RSA (no PFS)
		tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	}
	cfg := &tls.Config{ //nolint:gosec // G402: intentionally weak test server (low MinVersion, 3DES)
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: weakSuites,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				_ = c.Close()
			}(c)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res := runTestssl(ctx, map[string]any{
		"targets": []any{"127.0.0.1:" + portStr},
	}, t.TempDir())
	if res.Status != "done" {
		t.Fatalf("status = %q", res.Status)
	}
	var reps []tlsReport
	if err := json.Unmarshal([]byte(res.Output), &reps); err != nil {
		t.Fatalf("output not JSON: %v\n%s", err, res.Output)
	}
	if len(reps) != 1 {
		t.Fatalf("want 1 report, got %d", len(reps))
	}
	got := map[string]bool{}
	for _, f := range reps[0].Findings {
		got[f.ID] = true
	}
	for _, want := range []string{"tls-proto-TLS10", "tls-cert-self-signed",
		"tls-weak-cipher", "tls-no-pfs"} {
		if !got[want] {
			t.Errorf("missing finding %q; got %v", want, keys(got))
		}
	}
	if !reps[0].Reachable {
		t.Error("server should be reachable")
	}
}

func TestGradeCertExpiredAndWeakKey(t *testing.T) {
	_, leaf := makeCert(t, "old.acme.invalid", 1024,
		time.Now().Add(-2*365*24*time.Hour), time.Now().Add(-24*time.Hour))
	obs := tlsObservation{host: "old.acme.invalid", leaf: leaf, reachable: true,
		versions: map[uint16]bool{tls.VersionTLS12: true}}
	got := map[string]bool{}
	for _, f := range gradeCert(obs, time.Now()) {
		got[f.ID] = true
	}
	if !got["tls-cert-expired"] {
		t.Error("expired cert not flagged")
	}
	if !got["tls-weak-key"] {
		t.Error("1024-bit RSA key not flagged")
	}
	if !got["tls-cert-self-signed"] {
		t.Error("self-signed not flagged")
	}
}

func TestGradeProtocols(t *testing.T) {
	obs := tlsObservation{versions: map[uint16]bool{
		tls.VersionTLS10: true, tls.VersionTLS12: true, tls.VersionTLS13: true,
	}}
	got := map[string]bool{}
	for _, f := range gradeProtocols(obs) {
		got[f.ID] = true
	}
	if !got["tls-proto-TLS10"] {
		t.Error("TLS 1.0 not flagged")
	}
	if got["tls-proto-TLS12"] || got["tls-proto-TLS13"] {
		t.Error("TLS 1.2/1.3 must not be flagged")
	}
}

func TestGradeCertNameMismatch(t *testing.T) {
	_, leaf := makeCert(t, "right.acme.invalid", 2048,
		time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	obs := tlsObservation{host: "wrong.acme.invalid", leaf: leaf, reachable: true,
		versions: map[uint16]bool{tls.VersionTLS12: true}}
	var mismatch bool
	for _, f := range gradeCert(obs, time.Now()) {
		if f.ID == "tls-cert-name-mismatch" {
			mismatch = true
		}
	}
	if !mismatch {
		t.Error("name mismatch not flagged")
	}
}

func TestParseHostPorts(t *testing.T) {
	cases := []struct {
		in        string
		taskPorts []int
		wantHost  string
		wantPorts []int
	}{
		{"example.invalid", nil, "example.invalid", []int{443}},
		{"example.invalid:8443", nil, "example.invalid", []int{8443}},
		{"https://example.invalid/x", nil, "example.invalid", []int{443}},
		{"example.invalid", []int{443, 8443}, "example.invalid", []int{443, 8443}},
		{"[2001:db8::1]:443", nil, "2001:db8::1", []int{443}},
	}
	for _, c := range cases {
		h, p := parseHostPorts(c.in, c.taskPorts)
		if h != c.wantHost {
			t.Errorf("parseHostPorts(%q) host = %q, want %q", c.in, h, c.wantHost)
		}
		if len(p) != len(c.wantPorts) {
			t.Errorf("parseHostPorts(%q) ports = %v, want %v", c.in, p, c.wantPorts)
			continue
		}
		for i := range p {
			if p[i] != c.wantPorts[i] {
				t.Errorf("parseHostPorts(%q) ports = %v, want %v", c.in, p, c.wantPorts)
			}
		}
	}
}

func TestTestsslNeedsTargets(t *testing.T) {
	res := runTestssl(context.Background(), map[string]any{}, t.TempDir())
	if res.Status != "failed" {
		t.Fatalf("want failure, got %q", res.Status)
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
