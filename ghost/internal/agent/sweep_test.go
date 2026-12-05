package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/xsecurity-ai/oddjob/ghost/internal/config"
	"github.com/xsecurity-ai/oddjob/ghost/internal/tasks"
)

// One task finishing must not delete the output of a scan still running
// beside it. It used to: every nmap-*.xml went, nmap wrote on into an
// unlinked file, and the scan came home `done` with empty output.
func TestCleanupTaskSparesOutputARunningTaskHolds(t *testing.T) {
	dir := t.TempDir()
	a := &Agent{cfg: &config.Config{WorkDir: dir}}

	running := filepath.Join(dir, "nmap-111.xml")
	orphan := filepath.Join(dir, "nmap-222.xml")
	pocDir := filepath.Join(dir, "poc-333")
	for _, p := range []string{running, orphan} {
		if err := os.WriteFile(p, []byte("<nmaprun/>"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(pocDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tasks.Hold(running)
	tasks.Hold(pocDir)
	defer tasks.Release(running)
	defer tasks.Release(pocDir)

	a.cleanupTask()

	if _, err := os.Stat(running); err != nil {
		t.Fatalf("a running scan's output was swept: %v", err)
	}
	if _, err := os.Stat(pocDir); err != nil {
		t.Fatalf("a running proof's directory was swept: %v", err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("an orphan nobody holds survived the sweep (err=%v)", err)
	}

	tasks.Release(running)
	a.cleanupTask()
	if _, err := os.Stat(running); !os.IsNotExist(err) {
		t.Fatalf("output was still kept after its task let go (err=%v)", err)
	}
}
