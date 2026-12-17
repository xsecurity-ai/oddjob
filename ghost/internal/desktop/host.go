//go:build linux

package desktop

// The host's own answers, kept in one place: which programs exist, which
// wrapper the host needs, and how the origin rule is shared with the replay.

import (
	"context"
	"os"
	"os/exec"

	"github.com/xsecurity-ai/oddjob/ghost/internal/livedriver"
)

// scopedProxyFor is the origin rule from `livedriver`, SHARED rather than
// copied: one implementation of "this browser may reach this origin" for the
// recording and for the replay, so the two cannot disagree.
func scopedProxyFor(ctx context.Context, origin string) (string, func(), error) {
	return livedriver.ScopedProxy(ctx, origin)
}

// defaultPrefixIfAvailable is Ubuntu's own answer to its AppArmor rule on
// unprivileged user namespaces: the distribution ships a `chrome` profile
// precisely so bubblewrap and Chromium can still create a namespace.
//
// Used only when both exist. It is applied to every process the session
// starts and is harmless where it is not needed -- the profile is
// unconfined, and its one grant is `userns,` -- but an operator can override
// it with GHOST_DISPLAY_PREFIX, and a host with neither gets a plain
// bubblewrap and a ClearID error naming the policy when it refuses.
//
// The probe decides whether it is applied: a host where plain bubblewrap already
// works gets no wrapper, so the session runs under no profile it does not need.
func defaultPrefixIfAvailable(ctx context.Context) []string {
	if Probe(ctx, nil) == nil {
		return nil
	}
	return appArmorPrefix()
}

// appArmorPrefix is the wrapper Ubuntu needs, if this host has the pieces.
func appArmorPrefix() []string {
	aa, err := exec.LookPath("aa-exec")
	if err != nil {
		return nil
	}
	if _, err := os.Stat("/etc/apparmor.d/chrome"); err != nil {
		return nil
	}
	return []string{aa, "-p", "chrome", "--"}
}

// SelfCheck reports what a host is missing for the live browser, and why it
// matters. Empty means the feature can start one.
//
// Every item is checked separately because each has a different fix and a
// different failure: a missing x11vnc is "install it", a missing bubblewrap is
// "the browser would have this host's files", and a refused user namespace is
// "your kernel policy, and here is the wrapper that satisfies it".
//
// Only PROBLEMS are returned. A ready host gets an empty list and one line in
// the log rather than a list of things that are fine.
func SelfCheck(ctx context.Context, browser string, prefix []string) []string {
	var out []string
	if _, err := exec.LookPath("Xvfb"); err != nil {
		out = append(out, "no Xvfb: install xvfb (the browser needs a virtual display)")
	}
	if _, err := exec.LookPath("x11vnc"); err != nil {
		out = append(out, "no x11vnc: install x11vnc (the display is relayed through it)")
	}
	if _, err := exec.LookPath("xauth"); err != nil {
		out = append(out, "no xauth: install xauth (the private X cookie needs it)")
	}
	resolved := browser
	if resolved == "" {
		resolved = findBrowser()
	}
	if resolved == "" {
		out = append(out, "no browser: set GHOST_BROWSER to a Chromium binary, "+
			"or put one named chromium/google-chrome on PATH")
	} else if _, err := NewJail(resolved); err != nil {
		out = append(out, err.Error())
	}
	if prefix == nil {
		prefix = defaultPrefixIfAvailable(ctx)
	}
	if err := Probe(ctx, prefix); err != nil {
		out = append(out, err.Error())
	}
	return out
}

// findBrowser resolves the binary the same way Start does.
func findBrowser() string {
	for _, n := range []string{"chromium", "chromium-browser", "google-chrome",
		"google-chrome-stable", "chrome"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}
