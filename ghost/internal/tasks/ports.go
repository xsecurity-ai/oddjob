package tasks

import (
	"fmt"
	"regexp"
)

// portListRe is what a `ports` value may contain: digits, commas,
// ranges and nmap's T:/U: protocol prefixes. The server applies the
// same rule at queue time (backend/app/portspec.py); this is the
// second check, for a task queued by a server that predates it.
var portListRe = regexp.MustCompile(`^[0-9,\-TU:]+$`)

// checkPorts refuses a `ports` value that is anything but a port list.
//
// `ports` is handed to the scanner as ONE argv element after `-p`, and
// is never split on whitespace. A value carrying a space is therefore
// not "several arguments"; it is a mistake -- one task arrived with
// "80,443,465 -O -A", flags typed into the port field -- and running
// it would be a scan nobody asked for in either reading. So the task
// fails, saying why, rather than guessing. Flags go in `extra`.
//
// Empty is allowed: every runner has a default for it.
func checkPorts(ports string) error {
	if ports == "" {
		return nil
	}
	if !portListRe.MatchString(ports) {
		return fmt.Errorf("ports %q is not a port list: only digits, commas, "+
			"ranges and T:/U: prefixes are allowed (scanner flags belong "+
			"in `extra`)", ports)
	}
	return nil
}
