package portscan

import "syscall"

// Winsock has its own numbers, which the POSIX names do not match:
// WSAEACCES, WSAEMFILE, WSAEAFNOSUPPORT, WSAEADDRNOTAVAIL, WSAENETUNREACH,
// WSAENOBUFS.
var localErrnos = []syscall.Errno{10013, 10024, 10047, 10049, 10051, 10055}
