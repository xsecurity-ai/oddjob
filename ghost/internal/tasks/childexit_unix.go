//go:build unix

package tasks

import (
	"os"
	"syscall"
)

// sigNames are the signals worth naming. Built from the syscall
// constants rather than numbers because the numbers differ between
// Unixes (SIGBUS is 7 on Linux and 10 on the BSDs).
var sigNames = map[syscall.Signal]string{
	syscall.SIGKILL: "SIGKILL", syscall.SIGTERM: "SIGTERM",
	syscall.SIGINT: "SIGINT", syscall.SIGHUP: "SIGHUP",
	syscall.SIGQUIT: "SIGQUIT", syscall.SIGABRT: "SIGABRT",
	syscall.SIGSEGV: "SIGSEGV", syscall.SIGBUS: "SIGBUS",
	syscall.SIGILL: "SIGILL", syscall.SIGFPE: "SIGFPE",
	syscall.SIGPIPE: "SIGPIPE", syscall.SIGXCPU: "SIGXCPU",
}

// signalOf reports the signal a finished child was killed by. ok is
// false for a child that exited, however it exited.
func signalOf(ps *os.ProcessState) (sig int, name string, ok bool) {
	if ps == nil {
		return 0, "", false
	}
	ws, isWS := ps.Sys().(syscall.WaitStatus)
	if !isWS || !ws.Signaled() {
		return 0, "", false
	}
	s := ws.Signal()
	return int(s), sigNames[s], true
}
