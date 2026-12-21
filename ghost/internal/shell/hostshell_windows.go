//go:build windows

package shell

import "errors"

// errHostShellUnsupported is returned where there is no pty to open. A
// Ghost almost always runs in a Linux container, so this path is the
// cross-compile target rather than a real deployment -- but the agent
// builds "for every target", and a stub that compiles is how that
// stays true.
var errHostShellUnsupported = errors.New(
	"host shell is not supported on this platform")

// HostShellSupported is false here: no controlling-pty login shell on
// Windows through this agent. Reported to the server as the capability,
// so the terminal is never offered on a Ghost that cannot serve it.
func HostShellSupported() bool { return false }

// spawnHostShell refuses before anything is opened: there is no proc to
// return, which is why there is no hostProc on this platform.
var spawnHostShell = func() (hostShellProc, error) {
	return nil, errHostShellUnsupported
}

// spawnJailedShell likewise refuses: no pty, and no iptables to cage it
// with. HostShellSupported being false means this is never reached at
// run time, but the symbol must exist for the package to build here.
var spawnJailedShell = func(JailSpec) (hostShellProc, error) {
	return nil, errHostShellUnsupported
}

// SweepStaleJails is a no-op on a platform that never installs a cage.
func SweepStaleJails() {}
