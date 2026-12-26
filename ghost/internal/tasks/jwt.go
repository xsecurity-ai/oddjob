package tasks

// jwt and jwt_active: what a captured JSON Web Token says about itself, and
// whether the endpoint it was seen on checks its signature.
//
// `jwt` sends nothing. `jwt_active` replays the token to the one URL it was
// captured on, with GET, unsigned or with a wrong signature. The claims are
// never changed, so an accepted token grants what the captured one granted.
// There is no key guessing of any kind.
//
// The server fills the token in when it hands the task over. It must never
// appear in the output: a fingerprint identifies it instead.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	jwtBudget       = 30
	jwtTimeout      = 5 * time.Minute
	longJWTLifetime = 30 * 24 * time.Hour
	maxJWT          = 16 << 10
)

type jwtParts struct {
	header, claims map[string]any
	raw            []string // the three encoded parts
}

func parseJWT(tok string) (*jwtParts, error) {
	if len(tok) > maxJWT {
		return nil, errors.New("the token is too long")
	}
	raw := strings.Split(tok, ".")
	if len(raw) != 3 {
		return nil, errors.New("not a signed JWT (it does not have three parts)")
	}
	p := &jwtParts{raw: raw}
	for i, dst := range []*map[string]any{&p.header, &p.claims} {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(raw[i], "="))
		if err != nil {
			return nil, errors.New("the token does not decode")
		}
		if err := json.Unmarshal(b, dst); err != nil {
			return nil, errors.New("the token does not hold JSON")
		}
	}
	if _, ok := p.header["alg"].(string); !ok {
		return nil, errors.New("the token names no algorithm")
	}
	return p, nil
}

func (p *jwtParts) alg() string { s, _ := p.header["alg"].(string); return s }

func jwtFingerprint(tok string) string {
	s := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(s[:6])
}

func claimTime(c map[string]any, name string) (time.Time, bool) {
	f, ok := c[name].(float64)
	if !ok || f <= 0 || f > 1e11 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0).UTC(), true
}

// claimNamesToCheck suggest a secret or personal data. Only the NAME is
// reported.
var claimNamesToCheck = []string{"password", "passwd", "pwd", "secret",
	"api_key", "apikey", "private_key", "ssn", "credit_card", "card_number"}

// assessJWT is the offline half: a pure function over one token.
func assessJWT(tok string, now time.Time) checkResult {
	p, err := parseJWT(tok)
	if err != nil {
		return untested("", "%v", err)
	}
	alg := p.alg()
	names := make([]string, 0, len(p.claims))
	for k := range p.claims {
		names = append(names, trunc(k, 60))
	}
	sort.Strings(names)
	if len(names) > 60 {
		names = names[:60]
	}
	info := map[string]any{"token": jwtFingerprint(tok), "alg": trunc(alg, 20), "claims": names}
	var notes, missing, odd []string
	for _, c := range []string{"exp", "iat", "iss", "aud"} {
		if _, ok := p.claims[c]; !ok {
			missing = append(missing, c)
		}
	}
	if len(missing) > 0 {
		info["missing_claims"] = missing
	}
	for _, n := range names {
		if slices.Contains(claimNamesToCheck, strings.ToLower(n)) {
			odd = append(odd, n)
		}
	}
	if len(odd) > 0 {
		notes = append(notes, "A claim is named like a secret or personal data: "+strings.Join(odd, ", ")+".")
	}

	res := checkResult{State: stateNotFound, Info: info}
	id := "Token " + jwtFingerprint(tok) + " (algorithm " + trunc(alg, 20) + ")"
	if strings.EqualFold(alg, "none") || p.raw[2] == "" {
		res.Findings = append(res.Findings, checkFinding{ID: "jwt-unsigned", Severity: "medium",
			Title: "A JSON Web Token in use has no signature",
			Detail: id + " was captured in this site's traffic with no signature, so whoever holds it can " +
				"change its claims. Whether the server accepts a changed token was not tested."})
	}
	exp, hasExp := claimTime(p.claims, "exp")
	iat, hasIat := claimTime(p.claims, "iat")
	switch {
	case !hasExp:
		if _, present := p.claims["exp"]; !present {
			res.Findings = append(res.Findings, checkFinding{ID: "jwt-no-expiry", Severity: "low",
				Title: "A JSON Web Token never expires",
				Detail: id + " has no `exp` claim. If it leaks, it stays valid until the signing key changes, " +
					"unless the server ends sessions some other way."})
		}
	default:
		info["expires"] = exp.Format(time.RFC3339)
		info["expired"] = exp.Before(now)
		if hasIat && exp.Sub(iat) > longJWTLifetime {
			res.Findings = append(res.Findings, checkFinding{ID: "jwt-long-lived", Severity: "low",
				Title: "A JSON Web Token is valid for more than 30 days",
				Detail: fmt.Sprintf("%s was issued %s and expires %s, %d days later.", id,
					iat.Format(time.RFC3339), exp.Format(time.RFC3339), int(exp.Sub(iat).Hours()/24))})
		}
	}
	up := strings.ToUpper(alg)
	if strings.HasPrefix(up, "RS") || strings.HasPrefix(up, "PS") || strings.HasPrefix(up, "ES") {
		notes = append(notes, "The token is signed with a private key. If the public key is published and the "+
			"server also accepts HS256, a token signed with the public key could pass. Not tested here.")
	}
	for _, h := range []string{"jku", "x5u", "jwk", "x5c"} {
		if _, ok := p.header[h]; ok {
			notes = append(notes, "The header carries `"+h+"`, which can let a token name its own key. Not tested here.")
		}
	}
	if kid, ok := p.header["kid"].(string); ok && strings.ContainsAny(kid, `/\'"`) {
		notes = append(notes, "The key id (`kid`) looks like a path or a query, so the server may look it up unsafely.")
	}
	if len(notes) > 0 {
		info["notes"] = notes
	}
	if len(res.Findings) > 0 {
		res.State = stateFound
	}
	return res
}

func runJWT(_ context.Context, args map[string]any, _ string) Result {
	tg, _ := checkTargets(args, "url", "urls")
	if len(tg) != 1 {
		return failed("jwt needs one URL in `targets`: where the token was seen")
	}
	tok := str(args, "token")
	if tok == "" {
		return failed("jwt was handed no token: the captured exchange no longer holds one")
	}
	r := assessJWT(tok, time.Now())
	r.Target = tg[0]
	if u, err := checkURL(tg[0]); err == nil {
		r.URL, r.Host, r.Port = u.String(), u.Hostname(), urlPort(u)
	}
	return withoutToken(checkDoc{Check: "jwt", Results: []checkResult{r}}.finish(), tok)
}

// jwtCarrier is how the token travels in the captured request.
type jwtCarrier struct{ in, name, prefix string }

func (c jwtCarrier) request(u *neturl.URL, tok string) (string, map[string]string) {
	switch c.in {
	case "cookie":
		if tok == "" {
			return u.String(), nil
		}
		return u.String(), map[string]string{"Cookie": c.name + "=" + tok}
	case "query":
		v := *u
		q := v.Query()
		q.Del(c.name)
		if tok != "" {
			q.Set(c.name, tok)
		}
		v.RawQuery = q.Encode()
		return v.String(), nil
	default:
		if tok == "" {
			return u.String(), nil
		}
		return u.String(), map[string]string{c.name: c.prefix + tok}
	}
}

func runJWTActive(ctx context.Context, args map[string]any, _ string) Result {
	if tg, _ := checkTargets(args, "url", "urls"); len(tg) != 1 {
		return failed("jwt_active needs one URL in `targets`: the one the token was sent to")
	}
	tok := str(args, "token")
	if tok == "" {
		return failed("jwt_active was handed no token: the captured request no longer holds one")
	}
	c := jwtCarrier{in: strOr(args, "token_in", "header"),
		name: strOr(args, "token_name", "Authorization")}
	// Not strOr: it trims, and the space after "Bearer" is part of it.
	if v, ok := args["token_prefix"].(string); ok {
		c.prefix = v
	}
	return withoutToken(runWebCheck(ctx, args, "jwt_active", jwtBudget, jwtTimeout,
		func(ctx context.Context, p *prober, u *neturl.URL) checkResult {
			p.secret = true
			return testJWT(ctx, p, u, tok, c)
		}), tok)
}

// withoutToken is the last line of defense: the server strips the token
// from the URL it sends, and nothing here writes it, but a report is stored.
func withoutToken(r Result, tok string) Result {
	r.Output = strings.ReplaceAll(r.Output, tok, "REMOVED")
	r.Summary = strings.ReplaceAll(r.Summary, tok, "REMOVED")
	return r
}

func testJWT(ctx context.Context, p *prober, u *neturl.URL, tok string, c jwtCarrier) checkResult {
	parts, err := parseJWT(tok)
	if err != nil {
		return untested("", "%v", err)
	}
	// The project's own credential would answer for the token.
	switch c.in {
	case "cookie":
		p.headers.Del("Cookie")
	case "header":
		p.headers.Del(c.name)
	}
	send := func(t string) (*checkAnswer, error) {
		target, hdr := c.request(u, t)
		return p.do(ctx, http.MethodGet, target, "", hdr)
	}
	cannot := func(err error) checkResult { return untested("", "%v", jwtErr(err, tok)) }

	good, err := send(tok)
	if err != nil {
		return cannot(err)
	}
	again, err := send(tok)
	if err != nil {
		return cannot(err)
	}
	none, err := send("")
	if err != nil {
		return cannot(err)
	}
	slack := max(abs(len(good.Body)-len(again.Body))*2, 16)
	info := map[string]any{"token": jwtFingerprint(tok), "alg": trunc(parts.alg(), 20),
		"status_with_token": good.Status, "status_without": none.Status}
	stop := func(why string) checkResult {
		r := untested("", "%s", why)
		r.Info = info
		return r
	}
	if good.Status < 200 || good.Status > 299 {
		return stop(fmt.Sprintf("the captured token is no longer accepted here (HTTP %d)", good.Status))
	}
	if !alike(good, again, slack) {
		return stop("the page changes on every request, so an accepted token cannot be told from a refused one")
	}
	if alike(good, none, slack) {
		return stop("the page answers the same without the token, so it does not show whether one was accepted")
	}

	accepted := func(t string) (bool, error) {
		// Twice, and the no-token control again: one odd answer, or a
		// page that has just become public, must not become a finding.
		for range 2 {
			a, err := send(t)
			if err != nil {
				return false, err
			}
			if !alike(good, a, slack) {
				return false, nil
			}
		}
		n, err := send("")
		if err != nil {
			return false, err
		}
		return !alike(good, n, slack), nil
	}
	res := checkResult{State: stateNotFound, Info: info}
	where := map[string]string{"cookie": "cookie `" + c.name + "`", "query": "query parameter `" + c.name + "`"}[c.in]
	if where == "" {
		where = "header `" + c.name + "`"
	}
	var tested []string
	for _, v := range forgedJWTs(parts) {
		ok, err := accepted(v.token)
		if err != nil {
			if len(res.Findings) == 0 {
				return cannot(err)
			}
			info["stopped"] = jwtErr(err, tok).Error()
			break
		}
		tested = append(tested, v.what)
		if ok {
			res.State = stateFound
			res.Findings = append(res.Findings, checkFinding{ID: v.id, Severity: "critical",
				Title: v.title,
				Detail: fmt.Sprintf("GET %s\n\nThe captured token (fingerprint %s) was sent in the %s %s. "+
					"The page answered HTTP %d as it does for the real token; without a token it answers HTTP %d. "+
					"The claims were not changed, but nothing protects them: a token written by anyone passes the same check.\n\n"+
					"To reproduce: take a valid token for this site, %s, and send the same request.",
					u.Redacted(), jwtFingerprint(tok), where, v.what, good.Status, none.Status, v.how)})
			break // One proof is enough; the rest say the same thing.
		}
	}
	info["tested"] = tested
	return res
}

type forgedJWT struct{ id, title, what, how, token string }

func forgedJWTs(p *jwtParts) []forgedJWT {
	bad := make([]byte, 32)
	_, _ = rand.Read(bad)
	out := []forgedJWT{
		{"jwt-signature-not-checked", "The server does not check a JSON Web Token's signature",
			"with a random signature", "replace its signature with random characters",
			p.raw[0] + "." + p.raw[1] + "." + base64.RawURLEncoding.EncodeToString(bad)},
		{"jwt-signature-stripped", "The server accepts a JSON Web Token with its signature removed",
			"with its signature removed", "delete everything after the second dot",
			p.raw[0] + "." + p.raw[1] + "."},
	}
	for _, alg := range []string{"none", "None"} {
		h := make(map[string]any, len(p.header))
		for k, v := range p.header {
			h[k] = v
		}
		h["alg"] = alg
		b, _ := json.Marshal(h)
		out = append(out, forgedJWT{"jwt-alg-none", "The server accepts a JSON Web Token with the algorithm set to none",
			"with its algorithm set to `" + alg + "` and no signature",
			"set `alg` to `" + alg + "` in its header and delete the signature",
			base64.RawURLEncoding.EncodeToString(b) + "." + p.raw[1] + "."})
	}
	return out
}

// jwtErr keeps a token carried in the query string out of a transport error,
// which quotes the URL.
func jwtErr(err error, tok string) error {
	s := trimErr(err)
	if p := strings.Split(tok, "."); len(p) == 3 && strings.Contains(s, p[1]) {
		return errors.New("the request failed")
	}
	return errors.New(s)
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}
