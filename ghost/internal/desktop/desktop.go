//go:build linux

// Package desktop runs a NATIVE browser a person can see, behind RFB.
//
// # What this is for
//
// An engagement needs test accounts on a client's own application, and the
// account that matters is the one a SIGNUP created. The first recorder got that
// by inferring clicks from coordinates and filling forms through its own
// commands, with a JPEG screencast standing in for the page. That is not the
// browser an operator uses: no address bar, no tabs, no real file picker, and a
// "click" that is a point on an image.
//
// What this package runs instead is an ordinary Chromium WINDOW on a private X
// display, relayed to the server's viewer as RFB. A click in the viewer is the
// browser's own click and a key is its own keystroke, and what gets recorded is
// what the browser DID with those events, read from DevTools.
//
// # What keeps it from becoming a login shell
//
// A stock Chromium can Ctrl+O any file the process can read, and on a Ghost that
// includes the agent identity, the spool of results and whatever else lives on
// the box. So the browser does not run on the Ghost's filesystem at all: it runs
// inside bubblewrap with a private /proc, private /tmp, /root, /var, /run and
// /home, and no mount of the host's home or temp at all. See `JailArgs` for the
// mounts and `Options.Prefix` for the trusted wrapper an administrator may need
// to make that possible on a host whose policy forbids unprivileged namespaces.
//
// # Networking is the recording's scoping, not the jail's
//
// Bubblewrap does NOT unshare the network: Chromium is pointed at the
// origin-scoped proxy the replay uses and its tab is Fetch-gated per origin. A
// namespace here would be a second, weaker copy of a rule that already exists
// one level up -- and it would break the proxy, which the browser reaches over
// loopback.
package desktop

import (
	"strings"
)

// Options is one session's display, jail and browser.
type Options struct {
	// Browser is the Chromium binary. Required: this is a NATIVE browser with
	// a window, and `headless_shell` has none.
	Browser string
	// Width and Height are the display's; the window is sized for them.
	Width, Height int
	// Prefix wraps every process this package starts: Xvfb, the RFB endpoint
	// and the browser. A TRUSTED argv from this Ghost's own configuration,
	// never built from anything the server sends.
	Prefix []string
	// AllowInvalidTLS skips certificate verification in the browser, for an
	// application whose certificate is self-signed or mis-named. Off means
	// the browser validates and the operator sees the error.
	AllowInvalidTLS bool
}

func (o Options) w() int {
	if o.Width > 0 {
		return o.Width
	}
	return 1440
}

func (o Options) h() int {
	if o.Height > 0 {
		return o.Height
	}
	return 900
}

// nodeDescription is the element lookup `resolveNodes` fills.
type nodeDescription struct {
	NodeName   string
	Attributes []string
}

// attr returns one attribute of a described node.
func (n nodeDescription) attr(name string) string {
	for i := 0; i+1 < len(n.Attributes); i += 2 {
		if n.Attributes[i] == name {
			return n.Attributes[i+1]
		}
	}
	return ""
}

// tag is the element's lower-case name.
func (n nodeDescription) tag() string { return strings.ToLower(n.NodeName) }
