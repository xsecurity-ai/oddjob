package tasks

// testssl — TLS/SSL posture, in process, with crypto/tls. No binary.
//
// There is no Go library equal to testssl.sh, and the user's standing
// rule is libraries-not-binaries: so rather than install the bash script
// (which would also need bash, openssl and a writable temp dir on the
// agent), this runs the probe NATIVELY, the way portscan and vhost do —
// it opens TLS handshakes against the host:port itself, records what each
// protocol version and cipher suite negotiates, and grades the weak ones.
// Nothing is installed and nothing is shelled out to.
//
// What native crypto/tls CAN see, and does: which of TLS 1.0 / 1.1 / 1.2
// / 1.3 the server speaks, whether it accepts a cipher Go marks insecure
// (RC4, 3DES, CBC-mode), whether the negotiated TLS 1.2 suite offers
// forward secrecy, and the leaf certificate (expiry, self-signing, key
// strength, signature algorithm, name match).
//
// What it CANNOT, and why sslscan is the documented fallback for anyone
// who needs it: Go's crypto/tls removed SSLv3 and never spoke SSLv2, so
// those protocols cannot be probed from here at all; and Go implements
// no NULL, EXPORT or plain-DES cipher suites, so a server that ONLY
// offers those is seen as "no shared cipher" rather than graded on the
// weak suite by name. Both gaps are stated in each report so a reader is
// never told a host is clean of something that was never tested. If an
// engagement must grade SSLv3/EXPORT/NULL explicitly, add sslscan as an
// INSTALLABLE tool with an --xml runner; native is preferred because it
// needs no binary.

import (
	"context"
	"crypto/dsa" //nolint:staticcheck // SA1019: we WANT to detect legacy DSA keys as weak
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/recon"
)

// tlsFinding is one weak thing found. It maps straight onto a Vuln in the
// backend importer: title, severity, where, and the detail that is the
// evidence for the claim.
type tlsFinding struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

// tlsReport is one host:port probed. `findings` is what becomes Vulns;
// the rest is context so a reader can see what was and was not tested.
type tlsReport struct {
	Host      string       `json:"host"`
	Port      int          `json:"port"`
	Reachable bool         `json:"reachable"`
	Error     string       `json:"error,omitempty"`
	Protocols []string     `json:"protocols,omitempty"`
	Findings  []tlsFinding `json:"findings"`
	Note      string       `json:"note,omitempty"`
}

// tlsObservation is the raw result of probing, kept apart from grading so
// the grading is a pure function a test can drive with canned data —
// standing up a TLS server with an expired, self-signed, weak-key
// certificate inside a unit test is exactly the kind of fixture that
// rots, so the grading is tested directly instead.
type tlsObservation struct {
	host           string
	port           int
	reachable      bool
	connErr        string
	versions       map[uint16]bool   // version -> accepted
	cipherByVer    map[uint16]uint16 // version -> negotiated suite id
	insecureCipher uint16            // a Go-"insecure" suite the server took, or 0
	leaf           *x509.Certificate
}

// probeVersions are the protocol versions native crypto/tls can offer.
// SSLv3 and SSLv2 are absent because the library cannot speak them; that
// omission is reported, never passed off as "not vulnerable".
var probeVersions = []struct {
	id   uint16
	name string
}{
	{tls.VersionTLS10, "TLS 1.0"},
	{tls.VersionTLS11, "TLS 1.1"},
	{tls.VersionTLS12, "TLS 1.2"},
	{tls.VersionTLS13, "TLS 1.3"},
}

func versionName(v uint16) string {
	for _, p := range probeVersions {
		if p.id == v {
			return p.name
		}
	}
	return fmt.Sprintf("0x%04x", v)
}

// dialTLS attempts ONE handshake at a fixed version, optionally restricted
// to a set of cipher suites. InsecureSkipVerify is set because the point
// is to observe what the server offers, not to trust it — certificate
// problems are graded from the presented chain, deliberately, rather than
// aborting the handshake. Returns the connection state on success.
func dialTLS(ctx context.Context, addr string, serverName string,
	version uint16, ciphers []uint16) (*tls.ConnectionState, error) {

	d := net.Dialer{}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = raw.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	} else {
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	}
	cfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         version,
		MaxVersion:         version,
		InsecureSkipVerify: true, //nolint:gosec // G402: a posture probe must see weak/invalid certs, not reject them
	}
	// TLS 1.3 cipher suites are not configurable in crypto/tls, so only
	// set the list for <= 1.2. An empty list means "Go's defaults".
	if len(ciphers) > 0 && version <= tls.VersionTLS12 {
		cfg.CipherSuites = ciphers
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := conn.ConnectionState()
	return &st, nil
}

// insecureSuiteIDs are the suites Go itself marks insecure (RC4, 3DES,
// CBC-mode), offered explicitly to see whether the server will take one.
func insecureSuiteIDs() []uint16 {
	var out []uint16
	for _, s := range tls.InsecureCipherSuites() {
		out = append(out, s.ID)
	}
	return out
}

// allSuiteIDs is every suite Go implements, secure and insecure. Offered
// when probing which protocol VERSIONS a server speaks, because a server
// that only accepts a weak cipher would otherwise fail the handshake and
// be misread as not supporting the version at all — the exact blind spot
// that makes the weak host invisible. Which cipher it then negotiates is
// what gradeCiphers reads.
func allSuiteIDs() []uint16 {
	var out []uint16
	for _, s := range tls.CipherSuites() {
		out = append(out, s.ID)
	}
	return append(out, insecureSuiteIDs()...)
}

// probeTLS handshakes against host:port and records what it saw. Network
// I/O lives here and nowhere else, so grade* below need no socket.
func probeTLS(ctx context.Context, host string, port int) tlsObservation {
	obs := tlsObservation{
		host: host, port: port,
		versions:    map[uint16]bool{},
		cipherByVer: map[uint16]uint16{},
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	any := false
	allSuites := allSuiteIDs()
	for _, v := range probeVersions {
		st, err := dialTLS(ctx, addr, host, v.id, allSuites)
		if err != nil {
			continue
		}
		any = true
		obs.reachable = true
		obs.versions[v.id] = true
		obs.cipherByVer[v.id] = st.CipherSuite
		// The leaf certificate is the same across versions; keep the
		// first one seen.
		if obs.leaf == nil && len(st.PeerCertificates) > 0 {
			obs.leaf = st.PeerCertificates[0]
		}
	}
	if !any {
		// Could not complete a single handshake. Separate a refused/dead
		// port (not reachable, measured nothing) from a TLS host that
		// would not negotiate with Go's suites.
		if _, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr); err != nil {
			obs.connErr = err.Error()
			return obs
		}
		obs.reachable = true
		obs.connErr = "port is open but no handshake completed with the " +
			"protocol versions and cipher suites crypto/tls supports"
		return obs
	}

	// One more handshake offering ONLY the insecure suites, at the
	// strongest <=1.2 version the server took. If it negotiates one, the
	// server accepts a weak cipher.
	for i := len(probeVersions) - 1; i >= 0; i-- {
		v := probeVersions[i].id
		if v > tls.VersionTLS12 || !obs.versions[v] {
			continue
		}
		if st, err := dialTLS(ctx, addr, host, v, insecureSuiteIDs()); err == nil {
			obs.insecureCipher = st.CipherSuite
		}
		break
	}
	return obs
}

// --- grading: pure functions over an observation ---------------------

// gradeProtocols flags the weak protocol versions that were accepted.
func gradeProtocols(obs tlsObservation) []tlsFinding {
	var out []tlsFinding
	weak := []struct {
		id       uint16
		severity string
	}{
		{tls.VersionTLS10, "medium"},
		{tls.VersionTLS11, "medium"},
	}
	for _, w := range weak {
		if obs.versions[w.id] {
			out = append(out, tlsFinding{
				ID:       "tls-proto-" + slugVersion(w.id),
				Title:    "Weak TLS protocol supported: " + versionName(w.id),
				Severity: w.severity,
				Detail: versionName(w.id) + " is deprecated (RFC 8996) and " +
					"should be disabled; the server completed a handshake at " +
					"this version.",
			})
		}
	}
	return out
}

// gradeCiphers flags a weak negotiated cipher and missing forward secrecy.
func gradeCiphers(obs tlsObservation) []tlsFinding {
	var out []tlsFinding
	if obs.insecureCipher != 0 {
		out = append(out, tlsFinding{
			ID:       "tls-weak-cipher",
			Title:    "Weak cipher suite accepted: " + tls.CipherSuiteName(obs.insecureCipher),
			Severity: "medium",
			Detail: "The server negotiated " + tls.CipherSuiteName(obs.insecureCipher) +
				", which uses RC4, 3DES or a CBC construction now considered insecure.",
		})
	}
	// Forward secrecy on the TLS 1.2 suite. 1.3 is always forward-secret,
	// so it is not examined. A static-RSA key exchange (no ECDHE/DHE)
	// means a future key compromise decrypts past traffic.
	if c, ok := obs.cipherByVer[tls.VersionTLS12]; ok && c != 0 {
		name := tls.CipherSuiteName(c)
		if !strings.Contains(name, "ECDHE") && !strings.Contains(name, "DHE") {
			out = append(out, tlsFinding{
				ID:       "tls-no-pfs",
				Title:    "No forward secrecy on TLS 1.2",
				Severity: "low",
				Detail: "The TLS 1.2 handshake negotiated " + name +
					", a static key exchange without forward secrecy.",
			})
		}
	}
	return out
}

// gradeCert flags certificate problems on the presented leaf.
func gradeCert(obs tlsObservation, now time.Time) []tlsFinding {
	var out []tlsFinding
	c := obs.leaf
	if c == nil {
		return out
	}
	if now.After(c.NotAfter) {
		out = append(out, tlsFinding{
			ID:       "tls-cert-expired",
			Title:    "Expired TLS certificate",
			Severity: "high",
			Detail: fmt.Sprintf("The certificate for %q expired on %s.",
				c.Subject.CommonName, c.NotAfter.UTC().Format("2006-01-02")),
		})
	} else if now.Before(c.NotBefore) {
		out = append(out, tlsFinding{
			ID:       "tls-cert-not-yet-valid",
			Title:    "TLS certificate not yet valid",
			Severity: "high",
			Detail: fmt.Sprintf("The certificate is not valid until %s.",
				c.NotBefore.UTC().Format("2006-01-02")),
		})
	}
	// Self-signed: issuer equals subject and it is its own authority.
	if c.Issuer.String() == c.Subject.String() {
		out = append(out, tlsFinding{
			ID:       "tls-cert-self-signed",
			Title:    "Self-signed TLS certificate",
			Severity: "medium",
			Detail: fmt.Sprintf("The certificate for %q is self-signed "+
				"(issuer equals subject); no CA vouches for it.", c.Subject.CommonName),
		})
	}
	// Name mismatch, checked by hand because the handshake skipped it.
	if obs.host != "" && !isIPHost(obs.host) {
		if err := c.VerifyHostname(obs.host); err != nil {
			out = append(out, tlsFinding{
				ID:       "tls-cert-name-mismatch",
				Title:    "TLS certificate name mismatch",
				Severity: "medium",
				Detail: fmt.Sprintf("The certificate is not valid for %q: %v",
					obs.host, err),
			})
		}
	}
	out = append(out, gradeKey(c)...)
	return out
}

// gradeKey flags a weak public key or a weak signature algorithm.
func gradeKey(c *x509.Certificate) []tlsFinding {
	var out []tlsFinding
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			out = append(out, tlsFinding{
				ID:       "tls-weak-key",
				Title:    fmt.Sprintf("Weak RSA key (%d-bit)", k.N.BitLen()),
				Severity: "high",
				Detail: fmt.Sprintf("The certificate uses a %d-bit RSA key; "+
					"2048 bits is the modern minimum.", k.N.BitLen()),
			})
		}
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			out = append(out, tlsFinding{
				ID:       "tls-weak-key",
				Title:    fmt.Sprintf("Weak ECDSA key (%d-bit)", k.Curve.Params().BitSize),
				Severity: "high",
				Detail:   "The certificate uses an ECDSA key below 256 bits.",
			})
		}
	case *dsa.PublicKey:
		// DSA in a TLS certificate is obsolete regardless of size.
		out = append(out, tlsFinding{
			ID:       "tls-weak-key",
			Title:    "Obsolete DSA certificate key",
			Severity: "high",
			Detail:   "The certificate uses a DSA key, which is obsolete.",
		})
	}
	switch c.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA,
		x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		out = append(out, tlsFinding{
			ID:       "tls-weak-sig",
			Title:    "Weak certificate signature: " + c.SignatureAlgorithm.String(),
			Severity: "medium",
			Detail: "The certificate is signed with " + c.SignatureAlgorithm.String() +
				", a broken or deprecated hash.",
		})
	}
	return out
}

// grade turns an observation into one report.
func grade(obs tlsObservation, now time.Time) tlsReport {
	rep := tlsReport{
		Host: obs.host, Port: obs.port, Reachable: obs.reachable,
		Error:    obs.connErr,
		Findings: []tlsFinding{},
	}
	for _, p := range probeVersions {
		if obs.versions[p.id] {
			rep.Protocols = append(rep.Protocols, p.name)
		}
	}
	if !obs.reachable || obs.leaf == nil && len(obs.versions) == 0 {
		return rep
	}
	rep.Findings = append(rep.Findings, gradeProtocols(obs)...)
	rep.Findings = append(rep.Findings, gradeCiphers(obs)...)
	rep.Findings = append(rep.Findings, gradeCert(obs, now)...)
	// Say out loud what native crypto/tls could not test, so a clean
	// report is never mistaken for proof the host does not speak SSLv3 or
	// an EXPORT/NULL cipher.
	rep.Note = "native crypto/tls probe: SSLv2, SSLv3 and NULL/EXPORT/DES " +
		"cipher suites cannot be tested from Go and were not assessed"
	return rep
}

// --- orchestration ----------------------------------------------------

func slugVersion(v uint16) string {
	return strings.NewReplacer(" ", "", ".", "").Replace(versionName(v))
}

func isIPHost(h string) bool { return net.ParseIP(h) != nil }

// defaultTLSPorts is probed for a bare host with no port. 443 is the one
// that matters; the rest are the common second homes for TLS.
var defaultTLSPorts = []int{443}

// parseHostPorts expands one subject into host and the ports to probe.
// "host:port" fixes the port; a bare host uses the task's `ports` list or
// the defaults. An IPv6 literal must be bracketed to carry a port.
func parseHostPorts(subject string, taskPorts []int) (string, []int) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return "", nil
	}
	// Strip a scheme if someone pasted a URL.
	if i := strings.Index(subject, "://"); i >= 0 {
		subject = subject[i+3:]
		subject = strings.SplitN(subject, "/", 2)[0]
	}
	if h, p, err := net.SplitHostPort(subject); err == nil {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			return h, []int{n}
		}
		return h, nil
	}
	// No port. A bracketed IPv6 with no port strips the brackets here.
	host := strings.Trim(subject, "[]")
	if len(taskPorts) > 0 {
		return host, taskPorts
	}
	return host, defaultTLSPorts
}

func runTestssl(ctx context.Context, args map[string]any, _ string) Result {
	tg := subjects(args, "hosts", "host")
	if len(tg) == 0 {
		return failed("testssl needs `targets` (host or host:port)")
	}
	// Optional ports list for bare hosts, as nmap/masscan take.
	var taskPorts []int
	for _, p := range strings.FieldsFunc(str(args, "ports"), func(r rune) bool {
		return r == ',' || r == ' '
	}) {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && n > 0 {
			taskPorts = append(taskPorts, n)
		}
	}

	now := time.Now()
	reports := make([]tlsReport, 0, len(tg))
	probed, withFindings := 0, 0
	seen := map[string]bool{}
	for _, subj := range tg {
		host, ports := parseHostPorts(subj, taskPorts)
		if host == "" {
			continue
		}
		for _, port := range ports {
			key := host + ":" + strconv.Itoa(port)
			if seen[key] {
				continue
			}
			seen[key] = true
			// One handshake budget per host:port, bounded so a dead port
			// does not stall the batch.
			pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			obs := probeTLS(pctx, host, port)
			cancel()
			rep := grade(obs, now)
			if rep.Reachable {
				probed++
			}
			if len(rep.Findings) > 0 {
				withFindings++
			}
			reports = append(reports, rep)
		}
	}
	sort.Slice(reports, func(i, j int) bool {
		if reports[i].Host != reports[j].Host {
			return reports[i].Host < reports[j].Host
		}
		return reports[i].Port < reports[j].Port
	})

	return Result{
		Status:  "done",
		Output:  recon.JSON(reports),
		Summary: fmt.Sprintf("testssl probed %d endpoint(s), %d with weak TLS", probed, withFindings),
	}
}
