package tasks

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"

	titus "github.com/praetorian-inc/titus"
	ttypes "github.com/praetorian-inc/titus/pkg/types"
	"github.com/praetorian-inc/titus/pkg/validator"

	"github.com/xsecurity-ai/oddjob/ghost/internal/browserfetch"
)

// Secret detection over every response the crawl read.
//
// The same Titus scanner katana's `Options.Secrets` installs, run as
// our own knowledgebase.Extractor rather than katana's. katana's
// version keeps a rule id and a score and throws away the matched
// value and where it was, which leaves Oddjob nothing to store in
// `finding_secrets` and nothing for a proof to work from. This keeps
// both, and reports them once per distinct (rule, value) with the
// pages that served it.
//
// The value travels in the task result -- as it already does inside
// the captured response bodies -- and the importer moves it into
// `finding_secrets`, behind the role check and audit entry, never
// into a finding's description.
//
// # Validation
//
// Off unless `validate_secrets` is set. Validating sends the
// credential to its issuer, which is a request to a third party the
// engagement does not cover, logged against the credential's owner.
// When asked for, it is confined three ways:
//
//   - only validators in secretValidatorHosts run: GET-only checks
//     against a fixed provider host;
//   - every connection is checked as it is made, and one to any host
//     but that validator's own is cancelled before it is dialled;
//   - every host contacted is recorded on the secret, with the
//     validator's name, so "who did we send this key to" has an
//     answer.
//
// Server-side, a secret also becomes a finding that the existing
// proof flow (app/agent/pocworker.py) can act on; this does not
// replace that, it answers the narrower "is the key live" question
// where an operator has explicitly allowed it.

type secretHit struct {
	Rule     string `json:"rule"`
	Kind     string `json:"kind"`
	Secret   string `json:"secret"`
	URL      string `json:"url"`
	Line     int    `json:"line,omitempty"`
	Severity string `json:"severity,omitempty"`
	Score    int    `json:"score,omitempty"`
	// Other pages that served the same value, capped.
	AlsoAt     []string          `json:"also_at,omitempty"`
	Validation *secretValidation `json:"validation,omitempty"`

	match *ttypes.Match
}

type secretValidation struct {
	Status    string   `json:"status"` // valid | invalid | undetermined | skipped
	Validator string   `json:"validator,omitempty"`
	Message   string   `json:"message,omitempty"`
	Contacted []string `json:"contacted,omitempty"`
	Refused   []string `json:"refused,omitempty"`
}

// : How many further pages to name per secret. A key inlined in a
// : site-wide template appears on every page; the first and a sample
// : are evidence, ten thousand copies are not.
const secretAlsoAtCap = 20

// : Values longer than this are not a credential, they are a blob a
// : greedy rule swallowed.
const secretMaxLen = 4096

type katanaSecrets struct {
	scanner *titus.Scanner
	mu      sync.Mutex
	hits    map[string]*secretHit
	order   []string
}

func newKatanaSecrets() (*katanaSecrets, error) {
	s, err := titus.NewScanner(titus.WithScoring())
	if err != nil {
		return nil, err
	}
	return &katanaSecrets{scanner: s, hits: map[string]*secretHit{}}, nil
}

// Name is the KnowledgeBase key. Returning nil from Extract keeps
// the per-page output free of it; secrets are reported once, at the
// top of the result.
func (k *katanaSecrets) Name() string { return "secrets" }

func (k *katanaSecrets) Close() error {
	if k.scanner == nil {
		return nil
	}
	return k.scanner.Close()
}

func (k *katanaSecrets) Extract(body string, req *http.Request, resp *http.Response) map[string]any {
	if body == "" || req == nil || req.URL == nil {
		return nil
	}
	// A block or challenge page is the filter's content, not the
	// client's: scanning it files per-request interstitial base64 as
	// vendor keys. The URL shape is caught in scan(); a refusing status
	// with a block signature is caught here, where the response is.
	// (issue #438)
	if resp != nil && browserfetch.Blocked(resp.StatusCode, resp.Header, []byte(body)) != "" {
		return nil
	}
	k.scan(body, req.URL.String())
	return nil
}

func (k *katanaSecrets) scan(body, pageURL string) {
	// A bot-challenge / block interstitial is not the client's content;
	// its random base64 body trips the vendor-prefix rules constantly.
	// (issue #438)
	if isChallengeURL(pageURL) {
		return
	}
	findings, err := k.scanner.ScanStringWithFindings(context.Background(), body)
	if err != nil {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, f := range findings {
		if len(f.Matches) == 0 {
			continue
		}
		// The first occurrence that is not just the fraction of a number.
		m := f.Matches[0]
		for _, o := range f.Matches {
			if !decimalFraction(o.RuleID, o.Snippet.Before) {
				m = o
				break
			}
		}
		if decimalFraction(m.RuleID, m.Snippet.Before) {
			continue
		}
		val := string(secretValue(m))
		if val == "" || len(val) > secretMaxLen {
			continue
		}
		// A case-insensitive vendor rule that matched the wrong-case
		// prefix found coincidental base64, not that vendor's key.
		// (issue #439)
		if !prefixCaseOK(m.RuleID, val) {
			continue
		}
		// A match sliced out of a longer run of credential characters
		// (a challenge token, a base64 blob) is not a credential,
		// however well its shape fits. (issue #440)
		if !boundaryOK(m.Snippet.Before, m.Snippet.After) {
			continue
		}
		key := m.RuleID + "\x00" + val
		if h := k.hits[key]; h != nil {
			if h.URL != pageURL && len(h.AlsoAt) < secretAlsoAtCap &&
				!containsStr(h.AlsoAt, pageURL) {
				h.AlsoAt = append(h.AlsoAt, pageURL)
			}
			continue
		}
		h := &secretHit{Rule: m.RuleID, Kind: m.RuleName, Secret: val,
			URL: pageURL, Line: m.Location.Source.Start.Line, match: m}
		if f.Score != nil {
			h.Score = f.Score.Final
			h.Severity = f.Score.SuggestedSeverity
		}
		k.hits[key] = h
		k.order = append(k.order, key)
	}
}

// secretValue is the credential itself, by the same rule titus's
// validators use to pick it: a named group if the rule has one, the
// whole match otherwise.
func secretValue(m *ttypes.Match) []byte {
	for _, name := range []string{"secret", "token", "key", "password",
		"secret_key", "api_key"} {
		if v := m.NamedGroups[name]; len(v) > 0 {
			return v
		}
	}
	return m.Snippet.Matching
}

func (k *katanaSecrets) results() []*secretHit {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]*secretHit, 0, len(k.order))
	for _, key := range k.order {
		out = append(out, k.hits[key])
	}
	return out
}

func containsStr(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// allowedValidators is titus's embedded validator set, filtered to the
// allowlist. Built per call: cheap, and nothing is shared between
// tasks that could carry one task's state into another.
func allowedValidators() ([]validator.Validator, error) {
	all, err := validator.LoadEmbeddedValidators()
	if err != nil {
		return nil, err
	}
	var out []validator.Validator
	for _, v := range all {
		if _, ok := secretValidatorHosts[v.Name()]; ok {
			out = append(out, v)
		}
	}
	return out, nil
}

// validateSecrets asks each secret's issuer whether it is live, within
// the confinement described at the top of this file. Serial, with a
// per-check timeout: a handful of provider calls is not worth racing,
// and serial is what keeps "contacted" exact per secret.
func validateSecrets(ctx context.Context, hits []*secretHit,
	vs []validator.Validator, perCheck time.Duration) {
	for _, h := range hits {
		if ctx.Err() != nil {
			return
		}
		var v validator.Validator
		for _, c := range vs {
			if c.CanValidate(h.Rule) {
				v = c
				break
			}
		}
		if v == nil || h.match == nil {
			h.Validation = &secretValidation{Status: "skipped",
				Message: "no permitted validator for this kind of secret"}
			continue
		}
		h.Validation = runValidator(ctx, v, h.match,
			secretValidatorHosts[v.Name()], perCheck)
	}
}

func runValidator(ctx context.Context, v validator.Validator, m *ttypes.Match,
	allowed string, perCheck time.Duration) *secretValidation {
	out := &secretValidation{Validator: v.Name()}
	cctx, cancel := context.WithTimeout(ctx, perCheck)
	defer cancel()
	var mu sync.Mutex
	// GetConn runs before any connection is taken from the pool or
	// dialled, so cancelling here stops the request before a packet is
	// sent anywhere.
	cctx = httptrace.WithClientTrace(cctx, &httptrace.ClientTrace{
		GetConn: func(hostPort string) {
			host, _, err := net.SplitHostPort(hostPort)
			if err != nil {
				host = hostPort
			}
			mu.Lock()
			defer mu.Unlock()
			if !strings.EqualFold(host, allowed) {
				out.Refused = append(out.Refused, hostPort)
				cancel()
				return
			}
			if !containsStr(out.Contacted, hostPort) {
				out.Contacted = append(out.Contacted, hostPort)
			}
		},
	})
	res, err := v.Validate(cctx, m)
	mu.Lock()
	defer mu.Unlock()
	switch {
	case len(out.Refused) > 0:
		out.Status = "undetermined"
		out.Message = fmt.Sprintf("refused: the validator tried to reach "+
			"%s, which is not %s", strings.Join(out.Refused, ", "), allowed)
	case err != nil:
		out.Status = "undetermined"
		out.Message = tail(err.Error(), 200)
	case res == nil:
		out.Status = "undetermined"
	default:
		out.Status = string(res.Status)
		out.Message = tail(res.Message, 200)
	}
	return out
}

// secretSummary is the secrets clause of the one-line summary.
func secretSummary(hits []*secretHit) string {
	if len(hits) == 0 {
		return ""
	}
	live := 0
	for _, h := range hits {
		if h.Validation != nil && h.Validation.Status == "valid" {
			live++
		}
	}
	s := fmt.Sprintf("; %d secret(s)", len(hits))
	if live > 0 {
		s += fmt.Sprintf(", %d confirmed live", live)
	}
	return s
}
