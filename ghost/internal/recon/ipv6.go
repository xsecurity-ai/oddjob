package recon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// IPv6 is whether this host can really send traffic over IPv6.
//
// An address on an interface is not enough: a cloud image gives itself
// one with no route behind it, and a scan from there finds every IPv6
// host "down". So OK is set only by a connection that completed.
type IPv6 struct {
	OK bool
	// Outbound is the IPv6 address our traffic comes from. May be empty
	// when OK is an operator's word (GHOST_IPV6=on).
	Outbound string
	// Note is how it was decided, or what failed.
	Note string
}

func (v IPv6) String() string {
	if !v.OK {
		return "no: " + v.Note
	}
	return fmt.Sprintf("yes: %s (%s)", v.Outbound, v.Note)
}

// v6Probe is what CheckIPv6 consults, so a test can supply all of it.
type v6Probe struct {
	// route is the source address for the public IPv6 internet, "" for
	// no route.
	route func() string
	// public asks the address service over IPv6; nil when switched off.
	public func(context.Context) (string, error)
	// server connects to Oddjob over IPv6 and returns our own address.
	server func(context.Context) (string, error)
}

// CheckIPv6 finds out. mode is GHOST_IPV6: "on" and "off" are the
// operator's own answer -- "on" for an internal network with IPv6 and no
// way out to prove it by.
func CheckIPv6(ctx context.Context, mode, publicURL, serverURL string) IPv6 {
	p := v6Probe{route: route6, server: func(ctx context.Context) (string, error) {
		return dialServer6(ctx, serverURL)
	}}
	if publicURL != "" {
		// No proxy: the question is what this host can reach itself.
		d := &net.Dialer{Timeout: publicIPTimeout}
		hc := &http.Client{Timeout: publicIPTimeout, Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp6", addr)
			},
		}}
		p.public = func(ctx context.Context) (string, error) {
			return publicIP(ctx, hc, publicURL)
		}
	}
	return checkIPv6(ctx, mode, p)
}

func checkIPv6(ctx context.Context, mode string, p v6Probe) IPv6 {
	src := p.route()
	switch mode {
	case "off":
		return IPv6{Note: "switched off on this Ghost (GHOST_IPV6=off)"}
	case "on":
		return IPv6{OK: true, Outbound: src, Note: "set by the operator (GHOST_IPV6=on), not checked"}
	}
	if src == "" {
		return IPv6{Note: "no IPv6 address with a route to the internet"}
	}
	var why []string
	if p.public != nil {
		ip, err := p.public(ctx)
		if err == nil && isV6(ip) {
			return IPv6{OK: true, Outbound: ip, Note: "a public service answered over IPv6"}
		}
		if err == nil {
			err = fmt.Errorf("answered with %s", ip)
		}
		why = append(why, "the public lookup over IPv6 failed: "+trunc(errText(err), 120))
	} else {
		why = append(why, "public lookup disabled")
	}
	ip, err := p.server(ctx)
	if err == nil {
		return IPv6{OK: true, Outbound: ip, Note: "Oddjob answered over IPv6"}
	}
	why = append(why, "Oddjob could not be reached over IPv6: "+trunc(errText(err), 120))
	return IPv6{Note: "this host has " + src + " and a route, but " + strings.Join(why, "; ")}
}

func isV6(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() == nil
}

// route6 is the source address the kernel would use for the IPv6
// internet. A UDP dial sends nothing.
func route6() string {
	c, err := net.Dial("udp6", "[2001:4860:4860::8888]:53") //nolint:noctx // sends no packet; see OutboundIP
	if err != nil {
		return ""
	}
	defer func() { _ = c.Close() }()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok && a.IP.IsGlobalUnicast() {
		return a.IP.String()
	}
	return ""
}

func dialServer6(ctx context.Context, serverURL string) (string, error) {
	u, err := url.Parse(serverURL)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("no usable server address")
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	d := &net.Dialer{Timeout: publicIPTimeout}
	c, err := d.DialContext(ctx, "tcp6", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	a, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok || a.IP.IsLoopback() || a.IP.IsLinkLocalUnicast() {
		// A server on this same machine or link says nothing about the
		// networks targets are on.
		return "", errors.New("the server is on this machine or link, which proves nothing")
	}
	return a.IP.String(), nil
}
