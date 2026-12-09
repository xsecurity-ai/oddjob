package tasks

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
)

func TestLeadOnlyWordlistSendsOnlyTheLeadWords(t *testing.T) {
	dir := t.TempDir()
	p, builtin, err := wordlistPath(map[string]any{
		"lead_words_only": true,
		"lead_words":      []any{"/fms-api", "fms-api", "codename", "../etc", "http://x", "a b", "q?x"},
		"extra_words":     []any{"should-not-appear"},
	}, dir)
	if err != nil || builtin {
		t.Fatalf("err=%v builtin=%v", err, builtin)
	}
	b, _ := os.ReadFile(p) // #nosec G304 -- a path the test's own temp dir produced
	got := strings.Fields(string(b))
	if strings.Join(got, ",") != "fms-api,codename" {
		t.Fatalf("lead-only list = %v", got)
	}
}

func TestLeadOnlyWithNothingUsableFails(t *testing.T) {
	if _, _, err := wordlistPath(map[string]any{
		"lead_words_only": true, "lead_words": []any{"../x"}}, t.TempDir()); err == nil {
		t.Fatal("expected an error for no usable words")
	}
}

func TestLeadWordsAppendWithoutOnly(t *testing.T) {
	dir := t.TempDir()
	p, _, err := wordlistPath(map[string]any{"lead_words": []any{"zz-lead-word"}}, dir)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p) // #nosec G304 -- a path the test's own temp dir produced
	s := string(b)
	if !strings.Contains(s, "zz-lead-word") || strings.Count(s, "\n") < 1000 {
		t.Fatalf("expected the base list plus the lead word (%d lines)", strings.Count(s, "\n"))
	}
}

func fakeDNS(t *testing.T, answers map[string][]string, wildcard []string) {
	t.Helper()
	old := bruteLookup
	bruteLookup = func(_ context.Context, _ []string, host string) ([]string, error) {
		if a, ok := answers[host]; ok {
			return a, nil
		}
		if strings.HasPrefix(host, "oj-") && wildcard != nil {
			return wildcard, nil
		}
		if strings.HasPrefix(host, "err.") {
			return nil, &net.DNSError{Err: "timeout", IsTimeout: true}
		}
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	t.Cleanup(func() { bruteLookup = old })
}

func bruteOut(t *testing.T, r Result) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(r.Output), &m); err != nil {
		t.Fatalf("output: %v (%s)", err, r.Output)
	}
	return m
}

func TestAmassBruteReportsOnlyNamesThatResolve(t *testing.T) {
	fakeDNS(t, map[string][]string{"staging.acme.example": {"198.51.100.7"}}, nil)
	r := runAmassLib(context.Background(), map[string]any{
		"domain": "acme.example", "brute_only": true,
		"brute_words": []any{"staging", "nope", "STAGING", "../x", "a/b"},
	}, t.TempDir())
	m := bruteOut(t, r)
	names, _ := m["names"].([]any)
	if r.Status != "done" || len(names) != 1 || names[0] != "staging.acme.example" ||
		m["mode"] != "brute" || m["complete"] != true || m["tried"] != float64(2) {
		t.Fatalf("got %s", r.Output)
	}
}

func TestAmassBruteIgnoresWildcardAnswers(t *testing.T) {
	fakeDNS(t, map[string][]string{
		"anything.acme.example": {"203.0.113.9"},  // the wildcard
		"real.acme.example":     {"198.51.100.8"}, // somewhere else
	}, []string{"203.0.113.9"})
	r := runAmassLib(context.Background(), map[string]any{
		"domain": "acme.example", "brute_only": true,
		"brute_words": []any{"anything", "real"},
	}, t.TempDir())
	m := bruteOut(t, r)
	names, _ := m["names"].([]any)
	if len(names) != 1 || names[0] != "real.acme.example" || m["wildcard"] != true {
		t.Fatalf("got %s", r.Output)
	}
}

func TestAmassBruteSaysWhenALookupErrored(t *testing.T) {
	fakeDNS(t, map[string][]string{}, nil)
	r := runAmassLib(context.Background(), map[string]any{
		"domain": "acme.example", "brute_only": true,
		"brute_words": []any{"err.x"},
	}, t.TempDir())
	m := bruteOut(t, r)
	if m["complete"] != false || !strings.Contains(r.Summary, "floor") {
		t.Fatalf("got %s / %s", r.Output, r.Summary)
	}
}
