//go:build !windows && !linux

package shell

import "syscall"

// applyJailAmbientCaps is a no-op on non-Linux unixes: syscall.SysProcAttr has
// no AmbientCaps field there, and ambient capabilities are a Linux concept. The
// agent only ever spawns jailed shells inside its Linux container; this stub
// exists so the package still builds on a dev macOS/BSD box, where the jail
// spawn path is never taken (it is a var replaced by a fake in tests).
func applyJailAmbientCaps(_ *syscall.SysProcAttr) {}
