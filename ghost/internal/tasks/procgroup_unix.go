//go:build unix

package tasks

import (
	"os/exec"
	"syscall"
)

// setProcessGroup starts cmd as the leader of a group of its own, so
// the whole tree it spawns can be signalled at once.
func setProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// terminateGroup asks the group to exit. ESRCH -- it has already gone --
// is success: there is nothing left to stop.
func terminateGroup(cmd *exec.Cmd) error {
	return signalGroup(cmd, syscall.SIGTERM)
}

// killGroup is the end of the grace period. Best-effort for the same
// reason.
func killGroup(cmd *exec.Cmd) { _ = signalGroup(cmd, syscall.SIGKILL) }

func signalGroup(cmd *exec.Cmd, sig syscall.Signal) error {
	if cmd.Process == nil || cmd.Process.Pid <= 0 {
		return nil
	}
	// Negative pid: the group whose id is the leader's pid, which
	// Setpgid made it.
	if err := syscall.Kill(-cmd.Process.Pid, sig); err != nil && err != syscall.ESRCH {
		return err
	}
	return nil
}
