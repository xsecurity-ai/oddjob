package tasks

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	ttypes "github.com/praetorian-inc/titus/pkg/types"
	"github.com/praetorian-inc/titus/pkg/validator"
)

// echoValidator reports the key it was handed back in its message, the
// worst thing a provider could do, so the scrub is exercised.
type echoValidator struct{ url string }

func (e echoValidator) Name() string              { return "fake" }
func (e echoValidator) CanValidate(r string) bool { return r == "rule.fake" }
func (e echoValidator) Validate(ctx context.Context, m *ttypes.Match) (*ttypes.ValidationResult, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, e.url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	return ttypes.NewValidationResult(ttypes.StatusValid, 1,
		"key "+string(m.NamedGroups["token"])+" accepted"), nil
}

func decodeValidation(t *testing.T, r Result) *secretValidation {
	t.Helper()
	var out secretValidateOut
	if err := json.Unmarshal([]byte(r.Output), &out); err != nil || out.SecretValidation == nil {
		t.Fatalf("output %q: %v", r.Output, err)
	}
	return out.SecretValidation
}

func withSeams(t *testing.T, fetch func(context.Context, int64) (string, string, error),
	vs []validator.Validator, host string) {
	t.Helper()
	oldF, oldL, oldH := ValidationSecret, loadValidators, validatorHostOf
	t.Cleanup(func() { ValidationSecret, loadValidators, validatorHostOf = oldF, oldL, oldH })
	ValidationSecret = fetch
	loadValidators = func() ([]validator.Validator, error) { return vs, nil }
	validatorHostOf = func(string) string { return host }
}

const fakeKey = "not-a-real-key-for-a-validator-test"

func TestSecretValidateIsARegisteredKind(t *testing.T) {
	if _, ok := Runners["secret_validate"]; !ok {
		t.Fatal("secret_validate has no runner")
	}
}

func TestSecretValidateValidAndScrubbed(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	defer srv.Close()
	var asked int64
	withSeams(t, func(_ context.Context, id int64) (string, string, error) {
		asked = id
		return fakeKey, "rule.fake", nil
	}, []validator.Validator{echoValidator{srv.URL}}, "127.0.0.1")

	r := runSecretValidate(context.Background(), map[string]any{TaskIDKey: float64(42)}, "")
	if asked != 42 {
		t.Errorf("fetched for task %d, want 42", asked)
	}
	v := decodeValidation(t, r)
	if r.Status != "done" || v.Status != "valid" || v.Validator != "fake" ||
		len(v.Contacted) != 1 || !strings.HasPrefix(v.Contacted[0], "127.0.0.1:") {
		t.Errorf("result %+v / %+v", r, v)
	}
	for _, s := range []string{r.Output, r.Summary, r.Error, r.Stderr} {
		if strings.Contains(s, fakeKey) {
			t.Fatalf("the credential left the agent: %q", s)
		}
	}
	if hits != 1 {
		t.Errorf("provider hit %d times", hits)
	}
}

// The SSRF guard: the validator's pinned host is not where it tried to
// go, so the request is cancelled before a packet is sent.
func TestSecretValidateConfinedToPinnedHost(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	defer srv.Close()
	withSeams(t, func(context.Context, int64) (string, string, error) {
		return fakeKey, "rule.fake", nil
	}, []validator.Validator{echoValidator{srv.URL}}, "api.acme.example")

	v := decodeValidation(t, runSecretValidate(context.Background(), map[string]any{}, ""))
	if v.Status != "undetermined" || len(v.Refused) != 1 || len(v.Contacted) != 0 {
		t.Errorf("not refused: %+v", v)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Errorf("the refused validator reached the server %d time(s)", hits)
	}
}

func TestSecretValidateNoValidatorIsSkipped(t *testing.T) {
	withSeams(t, func(context.Context, int64) (string, string, error) {
		return fakeKey, "rule.other", nil
	}, []validator.Validator{echoValidator{"http://192.0.2.1/"}}, "192.0.2.1")
	v := decodeValidation(t, runSecretValidate(context.Background(), map[string]any{}, ""))
	if v.Status != "skipped" || len(v.Contacted) != 0 {
		t.Errorf("%+v", v)
	}
}

// No way to fetch, or a refused release: undetermined, never invalid,
// and nothing sent.
func TestSecretValidateNotReleasedIsUndetermined(t *testing.T) {
	withSeams(t, nil, nil, "")
	v := decodeValidation(t, runSecretValidate(context.Background(), map[string]any{}, ""))
	if v.Status != "undetermined" {
		t.Errorf("nil fetch: %+v", v)
	}
	withSeams(t, func(context.Context, int64) (string, string, error) {
		return "", "", errors.New("403 not released: rules of engagement")
	}, nil, "")
	v = decodeValidation(t, runSecretValidate(context.Background(), map[string]any{}, ""))
	if v.Status != "undetermined" || !strings.Contains(v.Message, "not released") {
		t.Errorf("refused fetch: %+v", v)
	}
}

func TestMatchForFallbackCarriesTheValue(t *testing.T) {
	m := matchFor(context.Background(), "rule.fake", fakeKey)
	if m.RuleID != "rule.fake" || string(m.NamedGroups["token"]) != fakeKey ||
		string(m.NamedGroups["secret"]) != fakeKey || len(m.Groups) != 1 {
		t.Errorf("%+v", m)
	}
}
