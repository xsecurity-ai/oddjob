package tasks

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

// Against a real Samba, because a fake server written beside the client
// agrees with its mistakes. Needs ODDJOB_TEST_SMB; see
// scripts/smb-test-server.sh. CI sets it and fails if this skips.
func TestSharesSambaLive(t *testing.T) {
	addr := os.Getenv("ODDJOB_TEST_SMB")
	if addr == "" {
		t.Skip("ODDJOB_TEST_SMB is not set")
	}
	r := runSMBShares(context.Background(), map[string]any{"targets": []any{addr}}, "")
	t.Log(r.Summary)
	var d checkDoc
	if err := json.Unmarshal([]byte(r.Output), &d); err != nil {
		t.Fatal(err)
	}
	res := d.Results[0]
	if res.State != stateFound {
		t.Fatalf("state %s: %s", res.State, res.Reason)
	}
	got := map[string]smbShare{}
	for _, s := range res.Shares {
		got[s.Name] = s
	}
	pub := got["public"]
	if pub.Access != "readable" || pub.Comment != "Test files" ||
		!slices.Contains(pub.Names, "readme.txt") || !slices.Contains(pub.Names, "reports/") {
		t.Errorf("public share: %+v", pub)
	}
	if p := got["private"]; p.Access != "refused" || len(p.Names) != 0 {
		t.Errorf("private share: %+v", p)
	}
	if got["IPC$"].Type != "pipe" || got["IPC$"].Access != "not_opened" {
		t.Errorf("IPC$: %+v", got["IPC$"])
	}
	if len(res.Findings) != 2 {
		t.Errorf("findings: %+v", res.Findings)
	}
}
