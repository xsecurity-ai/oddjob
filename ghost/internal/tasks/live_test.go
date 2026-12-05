package tasks

import "testing"

func TestOutFileIsHeldUntilCleanup(t *testing.T) {
	p, cleanup, err := outFile(t.TempDir(), "nmap", "xml")
	if err != nil {
		t.Fatal(err)
	}
	if !InUse(p) {
		t.Fatal("a fresh output file is not marked in use")
	}
	cleanup()
	if InUse(p) {
		t.Fatal("output file still marked in use after cleanup")
	}
}
