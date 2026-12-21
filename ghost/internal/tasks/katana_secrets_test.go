package tasks

import "testing"

func TestPrefixCaseOK(t *testing.T) {
	cases := []struct {
		name string
		rule string
		val  string
		want bool
	}{
		{"supabase right case", "kingfisher.supabase.1", "sbp_abc123", true},
		{"supabase wrong case", "kingfisher.supabase.1", "SBP_abc123", false},
		{"supabase mixed case", "kingfisher.supabase.1", "Sbp_abc123", false},
		{"alibaba right case", "kingfisher.alibabacloud.1", "LTAI5GqyJ", true},
		{"alibaba wrong case", "kingfisher.alibabacloud.1", "ltai5GqyJ", false},
		{"confluent right case", "kingfisher.confluent.3", "cfltABCD", true},
		{"confluent wrong case", "kingfisher.confluent.3", "cFlTABCD", false},
		{"unknown rule passes", "np.github.1", "GHP_whatever", true},
	}
	for _, c := range cases {
		if got := prefixCaseOK(c.rule, c.val); got != c.want {
			t.Errorf("%s: prefixCaseOK(%q, %q) = %v, want %v",
				c.name, c.rule, c.val, got, c.want)
		}
	}
}

func TestBoundaryOK(t *testing.T) {
	cases := []struct {
		name   string
		before string
		after  string
		want   bool
	}{
		{"quoted", `"`, `"`, true},
		{"equals and newline", "=", "\n", true},
		{"colon and space", ":", " ", true},
		{"angle brackets", ">", "<", true},
		{"start and end of blob", "", "", true},
		{"base64url dash before", "aZ3-", `"`, false},
		{"base64url continues after", `"`, "9xQ", false},
		{"underscore before", "_", " ", false},
		{"both sides blob", "AbC", "dEf", false},
	}
	for _, c := range cases {
		if got := boundaryOK([]byte(c.before), []byte(c.after)); got != c.want {
			t.Errorf("%s: boundaryOK(%q, %q) = %v, want %v",
				c.name, c.before, c.after, got, c.want)
		}
	}
}

func TestIsChallengeURL(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://app.acme.example/", false},
		{"https://app.acme.example/main.js", false},
		{"https://www.acme.example/cdn-cgi/challenge-platform/h/g/v1", true},
		{"https://www.acme.example/CDN-CGI/l/chk_jschl", true},
		{"https://www.acme.example/?__cf_chl_rt_tk=abc123", true},
		{"https://www.acme.example/?__CF_CHL_TK=xyz", true},
	}
	for _, c := range cases {
		if got := isChallengeURL(c.url); got != c.want {
			t.Errorf("isChallengeURL(%q) = %v, want %v", c.url, got, c.want)
		}
	}
}

// Through the real titus scanner: a correct-case Supabase token in a
// quoted context is reported, the same token on a challenge URL is not,
// and the wrong-case spelling is dropped by the prefix guard.
func TestScanFiltersEndToEnd(t *testing.T) {
	// 40 base36-ish chars after the prefix, with enough digits to clear
	// the rule's min_digits/entropy requirements. Built from pieces so
	// no literal sbp_-shaped token sits in the source for a secret
	// scanner (ours or GitHub's push protection) to flag.
	tok := "sbp" + "_" + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0"
	body := "const SUPABASE_KEY = \"" + tok + "\";\n"

	count := func(pageURL, b string) int {
		k, err := newKatanaSecrets()
		if err != nil {
			t.Fatalf("newKatanaSecrets: %v", err)
		}
		defer func() { _ = k.Close() }()
		k.scan(b, pageURL)
		return len(k.results())
	}

	if n := count("https://app.acme.example/app.js", body); n != 1 {
		t.Fatalf("clean page: got %d hits, want 1 (titus must detect the token)", n)
	}
	if n := count("https://www.acme.example/?__cf_chl_rt_tk=abc", body); n != 0 {
		t.Errorf("challenge URL: got %d hits, want 0 (issue #438)", n)
	}
	wrong := "const SUPABASE_KEY = \"" + "SBP_" + tok[4:] + "\";\n"
	if n := count("https://app.acme.example/app.js", wrong); n != 0 {
		t.Errorf("wrong-case prefix: got %d hits, want 0 (issue #439)", n)
	}
	// The same token with no delimiters, run together with more base64,
	// is a slice of a blob, not a credential.
	blob := "x9Q" + tok + "7Kp"
	if n := count("https://app.acme.example/app.js", blob); n != 0 {
		t.Errorf("mid-blob match: got %d hits, want 0 (issue #440)", n)
	}
}
