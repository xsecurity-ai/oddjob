package tasks

// smb_shares: which Windows file shares does this host list to somebody
// with no account, and which of them open?
//
// A null session only: an empty user name and no password, once per host.
// Share names come from the server's own list; none is guessed. Each disk
// share is opened for listing and its top-level names are read. No file is
// opened, and this client has no code to create, write or delete one.
//
// The protocol half is in smbwire.go.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	smbTimeout     = 10 * time.Minute
	smbHostTimeout = 45 * time.Second
	smbMaxShares   = 100
	smbMaxOpened   = 20
	smbMaxNames    = 100
)

type smbShare struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Comment string `json:"comment,omitempty"`
	// "readable", "refused", "not_opened" (not a disk, or past the
	// limit) or "could_not_test".
	Access string   `json:"access"`
	Reason string   `json:"reason,omitempty"`
	Names  []string `json:"names,omitempty"`
	More   bool     `json:"more,omitempty"`
}

func runSMBShares(ctx context.Context, args map[string]any, _ string) Result {
	tg, skipped := checkTargets(args, "hosts", "host")
	if len(tg) == 0 {
		return failed("smb_shares needs `targets` (host or host:port)")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout(args, smbTimeout))
	defer cancel()
	doc := checkDoc{Check: "smb_shares", Skipped: skipped}
	pace := newPacer(args)
	for _, t := range tg {
		host, ports := parseHostPorts(t, []int{445})
		if host == "" || len(ports) == 0 {
			doc.Results = append(doc.Results, untested(t, "not a host or host:port"))
			continue
		}
		if err := pace.wait(ctx); err != nil {
			doc.Results = append(doc.Results, untested(t, "the task ran out of time first"))
			continue
		}
		hctx, stop := context.WithTimeout(ctx, smbHostTimeout)
		r, sent := checkShares(hctx, host, ports[0])
		stop()
		r.Target, r.Host, r.Port = t, host, ports[0]
		doc.Requests += sent
		doc.Results = append(doc.Results, r)
	}
	return doc.finish()
}

func checkShares(ctx context.Context, host string, port int) (checkResult, int) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return untested("", "%v", trimErr(err)), 0
	}
	defer func() { _ = conn.Close() }()
	// Closing is what ends a read when the task is cancelled.
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()

	c := &smbConn{conn: conn}
	sent := func() int { return int(min(c.msgID, 1<<20)) }
	if err := c.negotiate(); err != nil {
		return untested("", "the host did not speak SMB 2 or 3: %v", trimErr(err)), sent()
	}
	info := map[string]any{"dialect": c.dialectName(), "signing_required": c.signing}
	if err := c.nullSession(); err != nil {
		var st ntStatus
		if errors.As(err, &st) && st.refusal() {
			return checkResult{State: stateNotFound, Info: info,
				Reason: "a sign-in with no name and no password is refused"}, sent()
		}
		r := untested("", "the null session failed: %v", trimErr(err))
		r.Info = info
		return r, sent()
	}
	info["session"] = "null"
	if c.guest {
		info["session"] = "guest"
	}
	shares, err := c.listShares(host)
	if err != nil {
		var st ntStatus
		if errors.As(err, &st) && st.refusal() {
			return checkResult{State: stateNotFound, Info: info,
				Reason: "the null session is accepted, but listing the shares is refused"}, sent()
		}
		r := untested("", "the share list could not be read: %v", trimErr(err))
		r.Info = info
		return r, sent()
	}
	if len(shares) > smbMaxShares {
		info["shares_not_kept"] = len(shares) - smbMaxShares
		shares = shares[:smbMaxShares]
	}
	res := checkResult{State: stateFound, Info: info}
	opened := 0
	var listed, readable []string
	for _, s := range shares {
		out := smbShare{Name: trunc(s.name, 100), Type: s.kindName(), Comment: trunc(s.comment, 200), Access: "not_opened"}
		listed = append(listed, out.Name+" ("+out.Type+")")
		if s.kind&0xFFFF == 0 && opened < smbMaxOpened {
			opened++
			names, more, err := c.topLevel(host, s.name)
			var st ntStatus
			switch {
			case err == nil:
				out.Access, out.Names, out.More = "readable", names, more
				line := out.Name
				if len(names) > 0 {
					line += ": " + strings.Join(names[:min(len(names), 20)], ", ")
				} else {
					line += ": empty"
				}
				readable = append(readable, line)
			case errors.As(err, &st) && st.refusal():
				out.Access = "refused"
			default:
				out.Access, out.Reason = "could_not_test", trimErr(err)
			}
		}
		res.Shares = append(res.Shares, out)
	}
	if len(listed) > 0 {
		res.Findings = append(res.Findings, checkFinding{ID: "smb-shares-listed", Severity: "low",
			Title: "Windows file shares are listed without a password",
			Detail: fmt.Sprintf("%s lists its shares to a session with no user name and no password.\n\n%s\n\n"+
				"To reproduce: smbclient -N -L //%s -p %d", addr, strings.Join(listed, "\n"), host, port)})
	}
	if len(readable) > 0 {
		res.Findings = append(res.Findings, checkFinding{ID: "smb-share-readable", Severity: "medium",
			Title: "A Windows file share opens without a password",
			Detail: fmt.Sprintf("These shares on %s open with no user name and no password. Only the top-level "+
				"names were read; no file was opened.\n\n%s\n\nTo reproduce: smbclient -N //%s/SHARE -p %d -c ls",
				addr, strings.Join(readable, "\n"), host, port)})
	}
	if len(shares) == 0 {
		res.State, res.Reason = stateNotFound, "the host lists no shares"
	}
	return res, sent()
}
