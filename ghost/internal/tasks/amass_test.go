package tasks

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/owasp-amass/config/config"
)

func TestIntArg(t *testing.T) {
	cases := []struct {
		name string
		args map[string]any
		want int
	}{
		// What the server actually sends: JSON numbers decode as float64.
		{"a json number", map[string]any{"n": 500.0}, 500},
		{"a go int", map[string]any{"n": 500}, 500},
		{"absent", map[string]any{}, 7},
		// Zero means "use the default", not "no queries at all". The
		// second reading gives an agent that looks alive and finds
		// nothing, which is the worst of the three outcomes.
		{"zero falls back", map[string]any{"n": 0.0}, 7},
		{"negative falls back", map[string]any{"n": -1.0}, 7},
		{"a string is not a number", map[string]any{"n": "500"}, 7},
		{"nil", map[string]any{"n": nil}, 7},
	}
	for _, c := range cases {
		if got := intArg(c.args, "n", 7); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
}

func TestBoolArg(t *testing.T) {
	// Absent and false are different answers. The default for
	// `recursive` is true, so reading a missing key as false would
	// silently turn recursion off for every task that did not mention
	// it -- a much smaller enumeration that still reports success.
	if !boolArg(map[string]any{}, "recursive", true) {
		t.Error("absent did not fall back to the default")
	}
	if boolArg(map[string]any{"recursive": false}, "recursive", true) {
		t.Error("an explicit false was overridden by the default")
	}
	if !boolArg(map[string]any{"recursive": true}, "recursive", false) {
		t.Error("an explicit true did not win")
	}
	if boolArg(map[string]any{"recursive": "yes"}, "recursive", false) {
		t.Error("a string was read as a bool")
	}
}

func TestBuildResolvers(t *testing.T) {
	// The ghost's OWN nameservers go first, then the public fallbacks,
	// de-duplicated with order preserved. A ghost inside a client's
	// network must ask that network's resolvers before the public ones,
	// or an internal-only name does not resolve at all -- the operator
	// wants that view of the zone, split horizon and all.
	got := buildResolvers([]string{"192.0.2.53", "198.51.100.53"}, nil)
	want := []string{"192.0.2.53", "198.51.100.53", "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("ordering wrong:\n got %v\nwant %v", got, want)
	}
	// A system resolver that duplicates a public one appears once, in
	// its first (system) position.
	got = buildResolvers([]string{"8.8.8.8"}, nil)
	if strings.Join(got, ",") != "8.8.8.8,8.8.4.4,1.1.1.1,1.0.0.1" {
		t.Errorf("dedup wrong: %v", got)
	}
	// With no system resolvers it is just the public fallbacks.
	if got := buildResolvers(nil, nil); strings.Join(got, ",") != "8.8.8.8,8.8.4.4,1.1.1.1,1.0.0.1" {
		t.Errorf("no-system case wrong: %v", got)
	}
	// An explicit list from the task wins outright -- no fallbacks
	// appended, order preserved, still de-duplicated.
	got = buildResolvers([]string{"192.0.2.53"}, []string{"10.0.0.1", "10.0.0.2", "10.0.0.1"})
	if strings.Join(got, ",") != "10.0.0.1,10.0.0.2" {
		t.Errorf("explicit resolvers not used verbatim: %v", got)
	}
}

func TestResolversFor(t *testing.T) {
	// Explicit resolvers from the task are used verbatim.
	got := resolversFor(map[string]any{"resolvers": []any{"10.0.0.1", "10.0.0.2"}})
	if len(got) != 2 || got[0] != "10.0.0.1" {
		t.Errorf("explicit resolvers not used: %v", got)
	}
	// With none named, the public fallbacks are always present (the
	// system resolvers, if any, come before them).
	got = resolversFor(map[string]any{})
	if got[len(got)-4] != "8.8.8.8" || got[len(got)-1] != "1.0.0.1" {
		t.Errorf("public fallbacks missing or out of order: %v", got)
	}
}

func TestSystemResolvers(t *testing.T) {
	// Reads `nameserver` lines, skips comments and junk, validates the
	// address. A missing file is not an error -- the public fallbacks
	// carry the run.
	dir := t.TempDir()
	f := dir + "/resolv.conf"
	if err := os.WriteFile(f, []byte(
		"# a comment\nnameserver 192.0.2.53\noptions edns0\n"+
			"nameserver not-an-ip\nnameserver 198.51.100.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := resolvConf
	resolvConf = f
	defer func() { resolvConf = old }()
	got := systemResolvers()
	if strings.Join(got, ",") != "192.0.2.53,198.51.100.53" {
		t.Errorf("parsed resolv.conf wrong: %v", got)
	}
	resolvConf = dir + "/does-not-exist"
	if got := systemResolvers(); got != nil {
		t.Errorf("missing file should yield nil, got %v", got)
	}
}

func TestAmassRefusesMoreThanOneZone(t *testing.T) {
	// Reached before any network setup, so this costs nothing and does
	// not enumerate anything.
	r := runAmassLib(context.Background(),
		map[string]any{"domains": []any{"a.example", "b.example"}}, t.TempDir())
	if r.Status != "failed" || !strings.Contains(r.Error, "one domain per task") {
		t.Fatalf("two zones were not refused: %+v", r)
	}
	r = runAmassLib(context.Background(), map[string]any{}, t.TempDir())
	if r.Status != "failed" {
		t.Fatalf("no domain was not refused: %+v", r)
	}
}

func TestApplyAmassConfigDefaults(t *testing.T) {
	// No mode given => ACTIVE. This is the headline change: "running
	// active should be default". Passive is the explicit opt-out.
	cfg := config.NewConfig()
	plan := applyAmassConfig(cfg, map[string]any{})
	if plan.mode != "active" || cfg.Passive || !cfg.Active {
		t.Fatalf("default mode not active: mode=%q Passive=%v Active=%v",
			plan.mode, cfg.Passive, cfg.Active)
	}
	if !cfg.BruteForcing || !cfg.Alterations || !cfg.Recursive {
		t.Errorf("brute/alterations/recursive should default on: %+v", cfg)
	}
	if cfg.MinForRecursive != 2 {
		t.Errorf("min_for_recursive default: got %d want 2", cfg.MinForRecursive)
	}

	// Passive is selectable and flips Active off.
	cfg = config.NewConfig()
	plan = applyAmassConfig(cfg, map[string]any{"mode": "passive"})
	if plan.mode != "passive" || !cfg.Passive || cfg.Active {
		t.Fatalf("passive not honoured: mode=%q Passive=%v Active=%v",
			plan.mode, cfg.Passive, cfg.Active)
	}

	// Each knob is overridable.
	cfg = config.NewConfig()
	applyAmassConfig(cfg, map[string]any{
		"bruteforce": false, "alterations": false,
		"recursive": false, "min_for_recursive": 5.0,
	})
	if cfg.BruteForcing || cfg.Alterations || cfg.Recursive {
		t.Errorf("explicit-off knobs not honoured: %+v", cfg)
	}
	if cfg.MinForRecursive != 5 {
		t.Errorf("min_for_recursive override: got %d want 5", cfg.MinForRecursive)
	}
}

func TestApplyAmassConfigWordlist(t *testing.T) {
	cfg := config.NewConfig()
	plan := applyAmassConfig(cfg, map[string]any{
		// The server sends []any of strings; duplicates and case and
		// blanks are the belt-and-braces clean dedupLabels does.
		"wordlist": []any{"api", "dev", "API", " api ", "", "www"},
	})
	want := []string{"api", "dev", "www"}
	if strings.Join(cfg.Wordlist, ",") != strings.Join(want, ",") {
		t.Errorf("wordlist on cfg: got %v want %v", cfg.Wordlist, want)
	}
	if len(plan.wordlist) != 3 {
		t.Errorf("plan wordlist count: got %d want 3", len(plan.wordlist))
	}
	// No wordlist => cfg.Wordlist left unset (not an empty slice), so
	// amass falls back to its embedded list rather than walking nothing.
	cfg = config.NewConfig()
	plan = applyAmassConfig(cfg, map[string]any{})
	if len(cfg.Wordlist) != 0 || len(plan.wordlist) != 0 {
		t.Errorf("empty wordlist should be unset: cfg=%v plan=%v",
			cfg.Wordlist, plan.wordlist)
	}
}

func TestApplyDataSourceKeys(t *testing.T) {
	cfg := config.NewConfig()
	keyed := applyDataSourceKeys(cfg, map[string]any{
		"source_keys": map[string]any{
			"Shodan":     "FAKEKEYSHODAN",
			"VirusTotal": "FAKEKEYVT",
			"Empty":      "",  // dropped: no value
			"":           "x", // dropped: no name
		},
	})
	// Names only, sorted, no value leakage.
	if strings.Join(keyed, ",") != "Shodan,VirusTotal" {
		t.Fatalf("keyed names: got %v want [Shodan VirusTotal]", keyed)
	}
	if cfg.DataSrcConfigs == nil {
		t.Fatal("DataSrcConfigs not set")
	}
	// The key is retrievable through amass's own credential API, matched
	// on the exact source name — which is what the Lua scripts read.
	creds := cfg.DataSrcConfigs.GetCredentials("Shodan")
	if creds == nil || creds.Apikey != "FAKEKEYSHODAN" {
		t.Errorf("Shodan credentials not set via amass API: %+v", creds)
	}
	// No source_keys => no names returned, and no datasource with
	// credentials added. (NewConfig pre-populates an empty
	// DataSrcConfigs, so the test is that it gained no datasources.)
	cfg = config.NewConfig()
	before := len(cfg.DataSrcConfigs.Datasources)
	if got := applyDataSourceKeys(cfg, map[string]any{}); len(got) != 0 {
		t.Errorf("no keys should return no names: got=%v", got)
	}
	if len(cfg.DataSrcConfigs.Datasources) != before {
		t.Errorf("no keys should add no datasources: before=%d after=%d",
			before, len(cfg.DataSrcConfigs.Datasources))
	}
}

// TestAmassEnumerates is the only test here that touches the network.
//
// Off by default: it queries third-party OSINT sources, which is not
// something a unit test run should do on somebody's laptop or in CI on
// every push. `example.com` is reserved for documentation, so when it
// IS run it enumerates nothing belonging to anyone.
//
//	GHOST_TEST_AMASS=1 go test ./internal/tasks/ -run Enumerates -v
func TestAmassEnumerates(t *testing.T) {
	if os.Getenv("GHOST_TEST_AMASS") == "" {
		t.Skip("set GHOST_TEST_AMASS=1 to run the live enumeration")
	}
	start := time.Now()
	r := runAmassLib(context.Background(), map[string]any{
		"domain": "example.com", "timeout_seconds": 180.0,
	}, t.TempDir())
	if r.Status != "done" {
		t.Fatalf("status %s: %s", r.Status, r.Summary)
	}
	var out struct {
		Domain   string   `json:"domain"`
		Names    []string `json:"names"`
		Mode     string   `json:"mode"`
		Complete bool     `json:"complete"`
	}
	if err := json.Unmarshal([]byte(r.Output), &out); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if out.Domain != "example.com" {
		t.Errorf("domain %q", out.Domain)
	}
	if out.Mode != "active" {
		t.Errorf("mode %q — active is the default now and must stay so", out.Mode)
	}
	// Under the zone asked about and nothing else: the graph holds
	// whatever the sources mentioned, which on a shared certificate is
	// somebody else's estate.
	for _, n := range out.Names {
		if n != "example.com" && !strings.HasSuffix(n, ".example.com") {
			t.Errorf("%q is not under example.com", n)
		}
	}
	t.Logf("%d name(s) in %s, complete=%v",
		len(out.Names), time.Since(start).Round(time.Second), out.Complete)
}
