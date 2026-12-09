//go:build windows

package tasks

import "os/exec"

// Windows Ghosts run a script as the agent's own user; there is no
// `nobody` to drop to and no process group to kill.
func ownForScript(...string) error { return nil }

func isolateScript(*exec.Cmd) {}
