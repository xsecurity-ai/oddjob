package portscan

import (
	"net"
	"os"
	"syscall"
	"testing"
)

func TestWinsockFailuresAreLocal(t *testing.T) {
	for _, n := range []syscall.Errno{10013, 10049, 10055} {
		err := &net.OpError{Op: "dial", Err: os.NewSyscallError("connectex", n)}
		if !localFailure(err) {
			t.Errorf("%d read as a sent probe", n)
		}
	}
}
