//go:build linux

package shell

import (
	"testing"

	"golang.org/x/sys/unix"
)

// The jailed shell runs as an unprivileged uid but must still be able to open
// raw sockets so in-cage recon (nmap -sS, ping, masscan) works. That is done
// with a single ambient capability, CAP_NET_RAW, and it is a security boundary:
// too few caps and the tools break, CAP_NET_ADMIN and the caged uid could run
// iptables and delete its own egress cage. Pin both ends here.
//
// Linux-only: syscall.SysProcAttr.AmbientCaps exists only on Linux, which is
// also the only OS the agent ever spawns a jailed shell on.
func TestJailCredentialAmbientCapsAreNetRawOnly(t *testing.T) {
	attr := jailCredential(60000)

	if attr.Credential == nil || attr.Credential.Uid != 60000 {
		t.Fatalf("jail shell must still be dropped to the unprivileged uid; cred = %+v",
			attr.Credential)
	}

	hasRaw, hasAdmin := false, false
	for _, c := range attr.AmbientCaps {
		switch c {
		case uintptr(unix.CAP_NET_RAW):
			hasRaw = true
		case uintptr(unix.CAP_NET_ADMIN):
			hasAdmin = true
		}
	}

	if !hasRaw {
		t.Errorf("AmbientCaps missing CAP_NET_RAW (%d): raw-socket tools would fail "+
			"inside the cage; got %v", unix.CAP_NET_RAW, attr.AmbientCaps)
	}
	if hasAdmin {
		t.Errorf("AmbientCaps contains CAP_NET_ADMIN (%d): the caged uid could run "+
			"iptables and delete its own egress cage; got %v",
			unix.CAP_NET_ADMIN, attr.AmbientCaps)
	}
	// Exactly one capability, and it is NET_RAW. A wider set is a wider escape
	// surface, so the count is pinned too.
	if len(attr.AmbientCaps) != 1 {
		t.Errorf("AmbientCaps must be exactly {CAP_NET_RAW}; got %v", attr.AmbientCaps)
	}
}
