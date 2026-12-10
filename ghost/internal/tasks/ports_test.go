package tasks

import (
	"context"
	"strings"
	"testing"
)

// The port list reaches nmap as exactly one argv element after -p,
// never split on whitespace.
func TestNmapPortsIsOneArgvElement(t *testing.T) {
	argv := nmapArgv(map[string]any{"ports": "22,80,443,4200-4203"},
		"/tmp/o.xml", []string{"h.acme.example"}, false)
	for i, a := range argv {
		if a == "-p" {
			if i+1 >= len(argv) || argv[i+1] != "22,80,443,4200-4203" {
				t.Fatalf("-p not followed by the whole list as one element: %v", argv)
			}
			return
		}
	}
	t.Fatalf("no -p in %v", argv)
}

func TestCheckPorts(t *testing.T) {
	good := []string{"", "80", "22,80,443", "1-1024", "T:80,U:53", "-1024", "1024-"}
	for _, p := range good {
		if err := checkPorts(p); err != nil {
			t.Errorf("checkPorts(%q) refused a port list: %v", p, err)
		}
	}
	bad := []string{
		"80,443 -O -A",  // flags typed into the port field
		"80 443",        // whitespace of any kind
		"80,\t443",      // ditto
		"--script=vuln", // a flag on its own
		"80;id",         // anything outside the set
		"80,443,S:132",  // SCTP is not in the set the server allows
	}
	for _, p := range bad {
		if err := checkPorts(p); err == nil {
			t.Errorf("checkPorts(%q) accepted a value that is not a port list", p)
		}
	}
}

// The runners refuse it before anything else -- no binary, no network
// and no root needed to see the refusal.
func TestPortRunnersRefuseFlagsInPorts(t *testing.T) {
	args := map[string]any{
		"targets": []any{"h.acme.example"},
		"ports":   "80,443,465 -O -A",
	}
	for name, run := range map[string]Runner{
		"nmap": runNmap, "masscan": runMasscan, "portscan": runPortscan,
	} {
		r := run(context.Background(), args, t.TempDir())
		if r.Status != "failed" || !strings.Contains(r.Error, "not a port list") {
			t.Errorf("%s: want a failed task naming the bad port list, got %+v",
				name, r)
		}
	}
}
