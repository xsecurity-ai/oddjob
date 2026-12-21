package tasks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/praetorian-inc/titus/pkg/rule"
)

// The server decides which secret findings to queue for automatic
// validation (issue #541) from a list of the rule ids this agent can
// actually validate: backend/app/data/secret_validator_rules.json. A
// rule id missing from that list is never queued (its finding says
// "skipped, no permitted validator" without a round trip); an id listed
// that the agent cannot validate is queued and comes back `skipped`.
// Neither is dangerous, but both are wrong answers, so the two lists
// are tied together here: the file must be EXACTLY the set of titus
// built-in rule ids that one of the allow-listed validators claims.
//
// Regenerate after a titus bump or an allowlist change with
//
//	ODDJOB_WRITE_VALIDATOR_RULES=1 go test ./internal/tasks -run TestSecretValidatorRuleList
const validatorRulesFile = "../../../backend/app/data/secret_validator_rules.json"

func validatableRuleIDs(t *testing.T) []string {
	t.Helper()
	rules, err := rule.NewLoader().LoadBuiltinRules()
	if err != nil {
		t.Fatal(err)
	}
	vs, err := allowedValidators()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rules {
		for _, v := range vs {
			if v.CanValidate(r.ID) {
				out[r.ID] = v.Name()
				break
			}
		}
	}
	ids := make([]string, 0, len(out))
	for id := range out {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func TestSecretValidatorRuleList(t *testing.T) {
	want := validatableRuleIDs(t)
	if len(want) == 0 {
		t.Fatal("no built-in rule has an allow-listed validator; the titus API moved")
	}
	path := filepath.Clean(validatorRulesFile)
	if os.Getenv("ODDJOB_WRITE_VALIDATOR_RULES") == "1" {
		b, _ := json.MarshalIndent(want, "", "  ")
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil { //nolint:gosec // G306: a checked-in data file
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var have []string
	if err := json.Unmarshal(b, &have); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	sort.Strings(have)
	hs, ws := map[string]bool{}, map[string]bool{}
	for _, h := range have {
		hs[h] = true
	}
	for _, w := range want {
		ws[w] = true
		if !hs[w] {
			t.Errorf("%s is validatable by the agent but missing from %s", w, path)
		}
	}
	for _, h := range have {
		if !ws[h] {
			t.Errorf("%s is listed in %s but no allow-listed validator claims it", h, path)
		}
	}
}
