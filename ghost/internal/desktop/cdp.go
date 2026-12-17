//go:build linux

package desktop

// The chromedp plumbing: the few helpers that ask the browser something, each
// called from a goroutine of its own.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
)

// chromedpRun is chromedp.Run under another name, so this package's helpers read
// as "run against the tab".
func chromedpRun(ctx context.Context, f func(context.Context) error) error {
	return chromedp.Run(ctx, chromedp.ActionFunc(f))
}

// getResponseBody fetches a body that has finished loading.
func getResponseBody(ctx context.Context, id network.RequestID) ([]byte, error) {
	var body []byte
	err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		b, e := network.GetResponseBody(id).Do(ctx)
		body = b
		return e
	}))
	return body, err
}

// listTargets reads the browser endpoint's target list over HTTP.
//
// `GET /json/list`, not `target.GetTargets`: that call needs a session on the
// BROWSER target, and creating one from a bare context answers "invalid context"
// -- a reply about the caller rather than about the browser. The HTTP listing is
// what the port file's host serves before any session exists, which is exactly
// when this runs.
type pageTarget struct {
	ID   target.ID `json:"id"`
	Type string    `json:"type"`
	URL  string    `json:"url"`
}

func listTargets(ctx context.Context, port string) ([]pageTarget, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://127.0.0.1:"+port+"/json/list", nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("/json/list answered %s", resp.Status)
	}
	var out []pageTarget
	if err := decodeJSON(resp.Body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ptr is a string pointer for an event field that may legitimately be empty:
// `value` is absent when nothing was read, and "" when the operator cleared the
// field, and those are different facts.
func ptr(s string) *string { return &s }

func decodeJSON(r io.Reader, v any) error { return json.NewDecoder(r).Decode(v) }

// originCookies reads the live jar for trace evidence. Fresh replay does not
// consume this jar. Cap count and total bytes without altering cookie values.
func originCookies(ctx context.Context, origin string) ([]map[string]any, error) {
	jar := make([]map[string]any, 0)
	total := 0
	err := chromedpRun(ctx, func(ctx context.Context) error {
		all, err := storage.GetCookies().Do(ctx)
		if err != nil {
			return err
		}
		for _, c := range all {
			if c == nil || !cookieInOrigin(c, origin) || c.Secure && !strings.HasPrefix(origin, "https://") {
				continue
			}
			size := len(c.Name) + len(c.Value) + len(c.Domain) + len(c.Path)
			if size > 8192 || total+size > 64<<10 || len(jar) >= 100 {
				continue
			}
			jar = append(jar, map[string]any{"name": c.Name, "value": c.Value, "domain": c.Domain, "path": c.Path, "secure": c.Secure, "http_only": c.HTTPOnly, "same_site": string(c.SameSite), "expires": c.Expires})
			total += size
		}
		return nil
	})
	return jar, err
}

// cookieInOrigin is the browser's own domain rule written out: an exact host
// match, or a domain cookie whose name is a parent of the host.
func cookieInOrigin(c *network.Cookie, origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	d := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
	return host == d || (strings.HasPrefix(c.Domain, ".") && strings.HasSuffix(host, "."+d))
}
