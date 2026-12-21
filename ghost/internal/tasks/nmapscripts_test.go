package tasks

import (
	"strings"
	"testing"
)

// The `scripts` mode (#558), every mode against every technique,
// privileged and not.
//
// The property that matters is the negative one: in `none` and
// `banner` nothing from the curated set reaches the command line on
// ANY path. A positive test per path would pass while one forgotten
// branch still appended NSEScripts, so the table walks all of them.
func TestNmapScriptsModeTable(t *testing.T) {
	techniques := []struct {
		name string
		args map[string]any
		// versioned: the path runs -sV, which is what scripts ride on.
		versioned bool
	}{
		{"default", map[string]any{}, true},
		{"quick", map[string]any{"profile": "quick"}, true},
		{"syn", map[string]any{"technique": "syn"}, false},
		{"connect", map[string]any{"technique": "connect"}, false},
		{"version", map[string]any{"technique": "version"}, true},
		{"udp", map[string]any{"technique": "udp"}, true},
	}
	for _, mode := range []string{"", ScriptsCurated, ScriptsNone, ScriptsBanner} {
		for _, tc := range techniques {
			for _, raw := range []bool{true, false} {
				args := map[string]any{}
				for k, v := range tc.args {
					args[k] = v
				}
				if mode != "" {
					args["scripts"] = mode
				}
				argv, err := buildNmapArgv(args, "/tmp/o.xml", []string{"h.example"}, raw)
				if err != nil {
					t.Fatalf("mode=%q %s raw=%v: refused: %v", mode, tc.name, raw, err)
				}
				joined := strings.Join(argv, " ")
				label := "mode=" + mode + " " + tc.name
				if argv[len(argv)-1] != "h.example" {
					t.Errorf("%s: target not last: %v", label, argv)
				}
				for _, f := range []string{"-sC", "-A", "-O"} {
					if has(argv, f) {
						t.Errorf("%s raw=%v: %s on a non-aggressive scan: %v",
							label, raw, f, argv)
					}
				}
				switch mode {
				case "", ScriptsCurated:
					want := tc.versioned
					if got := strings.Contains(joined, "--script "+NSEScripts); got != want {
						t.Errorf("%s raw=%v: curated set present=%v, want %v: %v",
							label, raw, got, want, argv)
					}
					if got := has(argv, "--script-args"); got != want {
						t.Errorf("%s raw=%v: user agent present=%v, want %v: %v",
							label, raw, got, want, argv)
					}
				case ScriptsNone:
					if has(argv, "--script") || has(argv, "--script-args") {
						t.Errorf("%s raw=%v: scripts on a none scan: %v", label, raw, argv)
					}
				case ScriptsBanner:
					n := strings.Count(joined, "--script ")
					if tc.versioned && (n != 1 || !strings.Contains(joined, "--script banner")) {
						t.Errorf("%s raw=%v: want exactly --script banner: %v",
							label, raw, argv)
					}
					if !tc.versioned && n != 0 {
						t.Errorf("%s raw=%v: banner added scripts to a scan "+
							"with no -sV: %v", label, raw, argv)
					}
					if has(argv, "--script-args") {
						t.Errorf("%s raw=%v: --script-args with banner: %v",
							label, raw, argv)
					}
				}
				if mode == ScriptsNone || mode == ScriptsBanner {
					// Not one script of the curated set, by name.
					for _, s := range strings.Split(NSEScripts, ",") {
						if s == "banner" {
							continue
						}
						for i, a := range argv {
							if i > 0 && argv[i-1] == "--script" &&
								strings.Contains(","+a+",", ","+s+",") {
								t.Errorf("%s: curated script %q on the line: %v",
									label, s, argv)
							}
						}
					}
				}
			}
		}
	}
}

// The exact command lines, so a reviewer can read what each mode runs.
func TestNmapScriptsModeExactArgv(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want string
	}{
		{ScriptsCurated, "-oX /tmp/o.xml -sV -sS --script " + NSEScripts +
			" --script-args http.useragent=\"" + userAgent(nil) + "\" h"},
		{ScriptsNone, "-oX /tmp/o.xml -sV -sS h"},
		{ScriptsBanner, "-oX /tmp/o.xml -sV -sS --script banner h"},
	} {
		argv, err := buildNmapArgv(map[string]any{"scripts": tc.mode},
			"/tmp/o.xml", []string{"h"}, true)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(argv, " "); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.mode, got, tc.want)
		}
	}
	argv, _ := buildNmapArgv(map[string]any{"scripts": ScriptsBanner,
		"technique": "udp"}, "/tmp/o.xml", []string{"h"}, true)
	if got, want := strings.Join(argv, " "),
		"-oX /tmp/o.xml -sU --top-ports "+UDPTopPorts+" -sV --script banner h"; got != want {
		t.Errorf("udp banner:\n got %s\nwant %s", got, want)
	}
}

// Combinations that contradict the mode are refused, never merged and
// never resolved by one side silently winning.
func TestNmapScriptsModeRefusals(t *testing.T) {
	for _, mode := range []string{ScriptsNone, ScriptsBanner} {
		for _, extra := range []string{
			"--script vuln", "--script=vuln", "-script vuln", "-script=vuln",
			"-sC", "-sCV", "-sVC", "-A", "-Pn -sC",
		} {
			args := map[string]any{"scripts": mode, "extra": extra}
			if _, err := buildNmapArgv(args, "/tmp/o.xml", []string{"h"}, true); err == nil {
				t.Errorf("mode=%s extra=%q was accepted", mode, extra)
			}
		}
		for _, raw := range []bool{true, false} {
			args := map[string]any{"scripts": mode, "aggressive": true}
			if _, err := buildNmapArgv(args, "/tmp/o.xml", []string{"h"}, raw); err == nil {
				t.Errorf("mode=%s aggressive raw=%v was accepted", mode, raw)
			}
		}
		// Harmless extras still go through.
		args := map[string]any{"scripts": mode, "extra": "-Pn -O --version-all"}
		argv, err := buildNmapArgv(args, "/tmp/o.xml", []string{"h"}, true)
		if err != nil {
			t.Errorf("mode=%s: harmless extra refused: %v", mode, err)
		}
		if !has(argv, "-Pn") || !has(argv, "-O") {
			t.Errorf("mode=%s: extra not passed: %v", mode, argv)
		}
	}
	if _, err := buildNmapArgv(map[string]any{"scripts": "vuln"},
		"/tmp/o.xml", []string{"h"}, true); err == nil {
		t.Error("an unknown mode was accepted")
	}
	// Curated keeps today's behaviour: a caller's own --script and -A
	// are both still allowed.
	for _, args := range []map[string]any{
		{"scripts": ScriptsCurated, "extra": "--script ssl-cert"},
		{"scripts": ScriptsCurated, "aggressive": true},
		{"extra": "-sC"},
	} {
		if _, err := buildNmapArgv(args, "/tmp/o.xml", []string{"h"}, true); err != nil {
			t.Errorf("%v: curated refused: %v", args, err)
		}
	}
}

// Even called without the check, nmapArgv itself never adds the curated
// set or aggressive flags in a restricted mode.
func TestNmapArgvRestrictedModeNeverAddsAggressive(t *testing.T) {
	for _, mode := range []string{ScriptsNone, ScriptsBanner, "typo"} {
		for _, raw := range []bool{true, false} {
			argv := nmapArgv(map[string]any{"scripts": mode, "aggressive": true},
				"/tmp/o.xml", []string{"h"}, raw)
			joined := strings.Join(argv, " ")
			if has(argv, "-A") || has(argv, "-sC") || has(argv, "-O") ||
				strings.Contains(joined, NSEScripts) {
				t.Errorf("mode=%s raw=%v: %v", mode, raw, argv)
			}
		}
	}
}

func TestEnablesScripts(t *testing.T) {
	for _, a := range []string{"-sC", "-sCV", "-sSCV", "-A", "--script",
		"--script=x", "-script", "-script=x"} {
		if !enablesScripts(a) {
			t.Errorf("%q not recognised", a)
		}
	}
	for _, a := range []string{"-sV", "-sS", "-Pn", "--script-args",
		"--script-args=x", "-O", "--scan-delay", "-sU", "script"} {
		if enablesScripts(a) {
			t.Errorf("%q wrongly recognised", a)
		}
	}
}
