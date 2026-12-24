package tasks

import (
	"slices"
	"testing"
)

func TestAScanTypeInExtraReplacesTheDefault(t *testing.T) {
	for _, flag := range []string{"-sT", "-sTV"} {
		argv := nmapArgv(map[string]any{"extra": flag + " -p 443"}, "out.xml", []string{"192.0.2.1"}, true)
		if slices.Contains(argv, "-sS") || !slices.Contains(argv, flag) {
			t.Errorf("argv = %v", argv)
		}
	}
	argv := nmapArgv(map[string]any{"extra": "-sVC"}, "out.xml", []string{"192.0.2.1"}, true)
	if !slices.Contains(argv, "-sS") {
		t.Errorf("no TCP scan named, argv = %v", argv)
	}
}
