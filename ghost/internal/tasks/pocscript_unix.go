//go:build !windows

package tasks

import (
	"os"
	"os/exec"
	"syscall"
)

// The uid and gid a script proof runs as when the Ghost is root:
// `nobody`, which the image has. Not configurable, deliberately.
const scriptUID, scriptGID = 65534, 65534

func asRoot() bool { return os.Geteuid() == 0 }

// ownForScript hands the proof's directory, scratch space and script to
// `nobody`. A Ghost that is not root (a developer's laptop) runs the
// script as itself and has nothing to hand over.
func ownForScript(paths ...string) error {
	if !asRoot() {
		return nil
	}
	for _, p := range paths {
		if err := os.Chown(p, scriptUID, scriptGID); err != nil {
			return err
		}
	}
	return nil
}

// isolateScript runs the script in its own process group, as `nobody`
// when the Ghost is root, and kills the whole group at the deadline --
// a script that forks a background process must not outlive its proof.
func isolateScript(cmd *exec.Cmd) {
	attr := &syscall.SysProcAttr{Setpgid: true}
	if asRoot() {
		attr.Credential = &syscall.Credential{Uid: scriptUID, Gid: scriptGID}
	}
	cmd.SysProcAttr = attr
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
