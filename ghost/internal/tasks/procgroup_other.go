//go:build !unix

package tasks

import (
	"errors"
	"os"
	"os/exec"
)

// No process groups to signal and no SIGTERM to send: a cancel is the
// plain kill exec.CommandContext always did here. The grace period is
// skipped rather than faked -- there is no gentler signal to wait on.
func setProcessGroup(*exec.Cmd) {}

func terminateGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	// Already gone is what was wanted.
	if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}

func killGroup(*exec.Cmd) {}
