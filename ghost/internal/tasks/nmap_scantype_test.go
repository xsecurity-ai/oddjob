package tasks

import (
	"slices"
	"testing"
)

func TestAScanTypeInExtraReplacesTheDefault(t *testing.T) {
	argv := nmapArgv(map[string]any{"extra": "-sT -p 443"}, "out.xml", []string{"192.0.2.1"}, true)
	if slices.Contains(argv, "-sS") || !slices.Contains(argv, "-sT") {
		t.Errorf("argv = %v", argv)
	}
}
