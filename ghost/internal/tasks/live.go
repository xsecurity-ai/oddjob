package tasks

import (
	"path/filepath"
	"sync"
)

// live holds the scratch paths that a running task still owns: an
// nmap -oX file, a masscan list, a poc- directory. Tasks run in
// parallel in one shared workdir, so the agent's sweeps for orphaned
// output must be able to tell "left behind by a crash" from "being
// written right now by the scan next door".
//
// Before this existed, every finished task deleted every nmap-*.xml
// in the workdir. nmap keeps writing to the unlinked file, exits 0,
// and the runner then reads nothing back: a scan that ran for ten
// minutes was reported `done` with empty output, which reads as
// "looked, found nothing" -- the one result a coverage report must
// never fabricate.
var live sync.Map // cleaned absolute path -> struct{}

// Hold marks p as owned by a running task until Release.
func Hold(p string) string {
	live.Store(filepath.Clean(p), struct{}{})
	return p
}

// Release ends the claim Hold made.
func Release(p string) {
	live.Delete(filepath.Clean(p))
}

// InUse reports whether a running task owns path. A sweep of the
// workdir must skip any path for which this is true.
func InUse(path string) bool {
	_, ok := live.Load(filepath.Clean(path))
	return ok
}
