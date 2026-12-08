package tasks

import (
	"reflect"
	"strings"
	"testing"
)

// nmap scans one address family per run, so a task naming both has to
// become two runs. The split is the part that decides which.
func TestSplitNmapFamilies(t *testing.T) {
	v4, v6 := splitNmapFamilies([]string{
		"198.51.100.7", "2001:db8::10", "[2001:db8::11]", "2001:db8::/120",
		"web.acme.example", "198.51.100.0/28", "::ffff:198.51.100.9",
	})
	wantV4 := []string{"198.51.100.7", "web.acme.example", "198.51.100.0/28",
		"::ffff:198.51.100.9"}
	wantV6 := []string{"2001:db8::10", "2001:db8::11", "2001:db8::/120"}
	if !reflect.DeepEqual(v4, wantV4) {
		t.Errorf("v4 = %v, want %v", v4, wantV4)
	}
	if !reflect.DeepEqual(v6, wantV6) {
		t.Errorf("v6 = %v, want %v", v6, wantV6)
	}
}

func TestSplitNmapFamiliesV4Only(t *testing.T) {
	v4, v6 := splitNmapFamilies([]string{"203.0.113.1", "a.acme.example"})
	if len(v6) != 0 || len(v4) != 2 {
		t.Fatalf("an all-IPv4 task must stay one run: v4=%v v6=%v", v4, v6)
	}
}

// The second run's hosts must land in the first document, before its
// runstats, or the importer sees half the scan.
func TestMergeNmapXML(t *testing.T) {
	a := `<?xml version="1.0"?><nmaprun><host><address addr="198.51.100.7" addrtype="ipv4"/></host>` +
		`<runstats><finished/></runstats></nmaprun>`
	b := `<?xml version="1.0"?><nmaprun><host starttime="1"><address addr="2001:db8::10" addrtype="ipv6"/></host>` +
		`<runstats><finished/></runstats></nmaprun>`
	m := mergeNmapXML(a, b)
	if strings.Count(m, "<host") != 2 {
		t.Fatalf("want both hosts, got %s", m)
	}
	if strings.Index(m, "2001:db8::10") > strings.Index(m, "<runstats>") {
		t.Fatalf("v6 host must precede runstats: %s", m)
	}
	if strings.Count(m, "<nmaprun>") != 1 {
		t.Fatalf("must stay one document: %s", m)
	}
	if mergeNmapXML("", b) != b || mergeNmapXML(a, "") != a {
		t.Fatal("an empty side must leave the other unchanged")
	}
}
