package tasks

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	titus "github.com/praetorian-inc/titus"
	ttypes "github.com/praetorian-inc/titus/pkg/types"
	"github.com/praetorian-inc/titus/pkg/validator"
)

// On-demand validation of ONE stored secret (issue #444).
//
// The crawl validates what it finds, when `validate_secrets` is on, for
// the whole crawl (katana_secrets.go). This is the per-finding form: the
// server queues `secret_validate` with a finding id and nothing else,
// this agent fetches the credential and its detector over its own
// identity -- the same sealed route an authenticating proof uses -- and
// runs the SAME allow-listed validator through the SAME confinement:
//
//   - only validators in secretValidatorHosts, which are GET-only and
//     name one fixed provider host each;
//   - every connection checked as it is made, and one to any host but
//     that validator's own cancelled before it is dialled (runValidator);
//   - every host contacted reported back, so "who did we send this key
//     to" has an answer on the finding.
//
// The task carries no host and no URL, so there is nothing in it a
// caller could point somewhere else. And the value never leaves this
// host again: the result names the validator and the verdict, and the
// output is scrubbed of the value before it is built (scrub), in case
// a provider echoed the key back in its message.

func init() { Runners["secret_validate"] = runSecretValidate }

// ValidationSecret fetches the credential a `secret_validate` task checks,
// and the detector (titus rule id) that found it. Set by the agent, like
// TaskSecret.
//
// **Nil means the safe answer, which here is "undetermined"**: without a
// way to fetch the value nothing can be sent, and reporting "invalid"
// would demote a finding on the strength of a check that never ran.
var ValidationSecret func(ctx context.Context, taskID int64) (secret, detector string, err error)

// validationPerCheck bounds the one provider call. The crawl uses 15s per
// secret; one finding gets a little longer since nothing else waits on it.
const validationPerCheck = 20 * time.Second

// Test seams. Production: titus's embedded validators filtered to the
// allowlist, and the allowlist itself.
var (
	loadValidators  = allowedValidators
	validatorHostOf = func(name string) string { return secretValidatorHosts[name] }
)

type secretValidateOut struct {
	SecretValidation *secretValidation `json:"secret_validation"`
}

func runSecretValidate(ctx context.Context, args map[string]any, _ string) Result {
	undetermined := func(msg string) Result {
		return validationResult(&secretValidation{Status: "undetermined",
			Message: msg}, "")
	}
	if ValidationSecret == nil {
		return undetermined("this agent has no way to fetch the credential, " +
			"so nothing was sent")
	}
	value, detector, err := ValidationSecret(ctx, int64(intArg(args, TaskIDKey, 0)))
	// `err` is the agent's own plumbing -- the fetch failed, so it cannot
	// contain the credential. The server's refusal (the ROE switch turned
	// off since the task was queued, say) arrives here as its message.
	if err != nil {
		return undetermined("the credential was not released: " + tail(err.Error(), 200))
	}
	if strings.TrimSpace(value) == "" {
		return undetermined("the credential was not released")
	}
	if len(value) > secretMaxLen {
		return undetermined("the stored value is too long to be a credential")
	}
	vs, err := loadValidators()
	if err != nil {
		return undetermined("could not load the validators: " + tail(err.Error(), 200))
	}
	var v validator.Validator
	for _, c := range vs {
		if c.CanValidate(detector) {
			v = c
			break
		}
	}
	if v == nil {
		return validationResult(&secretValidation{Status: "skipped",
			Message: fmt.Sprintf("no permitted validator for this kind of "+
				"secret (%s)", tail(detector, 120))}, value)
	}
	host := validatorHostOf(v.Name())
	if host == "" {
		// Belt and braces: loadValidators already filtered on the
		// allowlist, but a validator with no pinned host must never run.
		return validationResult(&secretValidation{Status: "skipped",
			Validator: v.Name(),
			Message:   "the validator has no fixed host, so it is not used"}, value)
	}
	out := runValidator(ctx, v, matchFor(ctx, detector, value), host,
		validationPerCheck)
	return validationResult(out, value)
}

// scrub removes a credential from anything leaving this host.
func scrub(res Result, secret string) Result {
	res.Output = redact(res.Output, secret)
	res.Summary = redact(res.Summary, secret)
	return res
}

// validationResult is the one place a result is built, so the scrub
// cannot be skipped by one return path.
func validationResult(v *secretValidation, secret string) Result {
	if secret != "" {
		v.Message = strings.ReplaceAll(v.Message, secret, "[redacted]")
	}
	b, _ := json.Marshal(secretValidateOut{SecretValidation: v})
	sum := "secret_validate: " + v.Status
	if v.Validator != "" {
		sum += " by " + v.Validator
	}
	if len(v.Contacted) > 0 {
		sum += ", contacting " + strings.Join(v.Contacted, ", ")
	}
	return scrub(Result{Status: "done", Output: string(b), Summary: sum}, secret)
}

// matchFor rebuilds the titus match a validator reads from the stored
// value. Rescanning it first gives the rule's own named groups, which is
// what the validator was written against. A value whose rule needed
// surrounding context to match (a keyword before the key) will not match
// on its own, so the fallback hands the value to every group name the
// validators use for a single-secret check. A validator needing TWO
// parts (an id and a secret) cannot be satisfied from one stored value;
// it fails on the missing group and that reads `undetermined` -- the
// honest answer, not `invalid`.
func matchFor(ctx context.Context, detector, value string) *ttypes.Match {
	if s, err := titus.NewScanner(); err == nil {
		defer func() { _ = s.Close() }()
		if fs, err := s.ScanStringWithFindings(ctx, value); err == nil {
			for _, f := range fs {
				for _, m := range f.Matches {
					if m.RuleID == detector && string(secretValue(m)) == value {
						return m
					}
				}
			}
		}
	}
	b := []byte(value)
	groups := map[string][]byte{}
	for _, name := range []string{"secret", "token", "key", "password",
		"secret_key", "api_key"} {
		groups[name] = b
	}
	return &ttypes.Match{RuleID: detector, NamedGroups: groups,
		Groups: [][]byte{b}, Snippet: ttypes.Snippet{Matching: b}}
}
