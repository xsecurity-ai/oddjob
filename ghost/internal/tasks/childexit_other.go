//go:build !unix

package tasks

import "os"

// signalOf: no Unix signals here, so a child always "exited" and is
// reported by its exit code, as it was before this existed.
func signalOf(*os.ProcessState) (int, string, bool) { return 0, "", false }
