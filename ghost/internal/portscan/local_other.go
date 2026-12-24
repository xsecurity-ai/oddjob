//go:build !windows

package portscan

import "syscall"

// Not EHOSTUNREACH, which a router on the path can answer with.
var localErrnos = []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS,
	syscall.ENOMEM, syscall.EADDRNOTAVAIL, syscall.ENETUNREACH, syscall.EACCES,
	syscall.EPERM, syscall.EAFNOSUPPORT}
