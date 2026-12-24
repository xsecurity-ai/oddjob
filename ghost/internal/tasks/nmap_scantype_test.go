package tasks

import (
	"slices"
	"strings"
	"testing"
)

func TestAScanTypeInExtraReplacesTheDefault(t *testing.T) {
	for _, flag := range []string{"-sT", "-sTV", "-s T"} {
		argv := nmapArgv(map[string]any{"extra": flag + " -p 443"}, "out.xml", []string{"192.0.2.1"}, true)
		if slices.Contains(argv, "-sS") || !slices.Contains(argv, strings.Fields(flag)[0]) {
			t.Errorf("argv = %v", argv)
		}
	}
	for _, other := range []string{"-sVC", "-sY"} {
		argv := nmapArgv(map[string]any{"extra": other}, "out.xml", []string{"192.0.2.1"}, true)
		if !slices.Contains(argv, "-sS") {
			t.Errorf("no TCP scan named by %s, argv = %v", other, argv)
		}
	}
}
