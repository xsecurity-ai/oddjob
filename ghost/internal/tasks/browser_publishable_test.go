package tasks

// The durable-result gate, tested where it is enforced.
//
// `publishable` decides what may be filed into a task's output and summary.
// It accepts a sentence only if it is EXACTLY one the driver writes for this
// plan, or one of the runner's own fixed sentences. It is tested on its own
// because the failure it prevents -- page text in a durable result -- is
// invisible in a passing run.

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/xsecurity-ai/oddjob/ghost/internal/livedriver"
)

const filedSentinel = "SENTINEL-9f3c-DO-NOT-FILE"

func testPlan(kind string) *livedriver.ReplayPlanWire {
	return &livedriver.ReplayPlanWire{
		URL: "http://127.0.0.1:9/login", StepCount: 1,
		Steps: []livedriver.Step{{Kind: kind}},
	}
}

func TestPublishableRefusesPageText(t *testing.T) {
	plan := testPlan("click")
	for _, raw := range []string{
		`no visible element matches "#pw-` + filedSentinel + `" on this page now`,
		`HTTP 500 body: ` + filedSentinel,
		// The exact opening of a real sentence with a page's text appended:
		// a prefix rule accepted this, and it is why the rule is now whole.
		`step 1 (click) did not run; the browser's own message is not repeated here: ` + filedSentinel,
		`{"token":"` + filedSentinel + `"}`,
		"http://127.0.0.1:9 " + filedSentinel,
	} {
		got := publishable(raw, plan, 0)
		if strings.Contains(got, filedSentinel) {
			t.Fatalf("page-controlled text was published: %q (from %q)", got, raw)
		}
		if got == "" {
			t.Fatalf("a refused reason became nothing, so the result says nothing")
		}
	}
}

func TestPublishableKeepsThePublishedSentences(t *testing.T) {
	cases := []struct {
		text string
		plan *livedriver.ReplayPlanWire
		ran  int
	}{
		{`step 1 (click) did not run; the browser's own message is not repeated here`, testPlan("click"), 0},
		{`step 2 (fill): the recorded value could not be fetched over the sealed channel, so nothing was typed; the replay stopped`, testPlan("fill"), 1},
		{`step 1 (goto): the recorded flow navigates outside http://127.0.0.1:9, which a replay may not follow`, testPlan("goto"), 0},
		{"could not verify that the signed-in marker was private", testPlan("check"), 0},
		{"the browser could not be started: no usable Chromium on this host, or the named one could not be run", testPlan("goto"), 0},
		// A classified navigation sentence is confirmed by the function
		// that wrote it, not by this list.
		{"http://127.0.0.1:9 presented a certificate Chromium would not accept, so no page was loaded. If this application's certificate is expected and the engagement authorises it, turn on the account's \"accept an invalid TLS certificate\" option and replay", testPlan("goto"), 0},
	}
	for _, c := range cases {
		if got := publishable(c.text, c.plan, c.ran); got != c.text {
			t.Fatalf("a published sentence was replaced:\n want %q\n got  %q", c.text, got)
		}
	}
}

func TestPublishableTrimsToOneLineAndLength(t *testing.T) {
	plan := testPlan("goto")
	if got := publishable("", plan, 0); got != "" {
		t.Fatalf("an empty reason became %q", got)
	}
	long := "step 1 (goto): " + strings.Repeat("x", 900)
	if got := publishable(long, plan, 0); len(got) > 300 {
		t.Fatalf("the filed reason is %d bytes; it is read in a task list", len(got))
	}
	multi := "step 1 (goto): first line\nsecond line with " + filedSentinel
	if strings.Contains(publishable(multi, plan, 0), filedSentinel) {
		t.Fatalf("a reason's second line was published")
	}
}

// The gate is only as good as what reaches it: the runner must scrub BOTH
// fields it files. This drives `runBrowserReplay` itself, with a driver that
// fails a click whose selector carries the sentinel, and reads the filed
// payload and summary back.
func TestReplayPayloadCarriesNeitherSelectorNorQuery(t *testing.T) {
	if browser := os.Getenv("CHROME"); browser != "" {
		t.Setenv("GHOST_BROWSER", browser)
	}
	oldPlan, oldStep, oldSession := ReplayPlan, ReplayStep, BrowserSession
	t.Cleanup(func() { ReplayPlan, ReplayStep, BrowserSession = oldPlan, oldStep, oldSession })
	plan := &livedriver.ReplayPlanWire{
		URL: "http://127.0.0.1:9/private-" + filedSentinel + "?token=fixture", Account: 4, StepCount: 2,
		Steps: []livedriver.Step{
			{Kind: "goto", URL: "http://127.0.0.1:9/login"},
			{Kind: "click", Selector: "#" + filedSentinel},
		},
	}
	ReplayPlan = func(context.Context, int64) (*livedriver.ReplayPlanWire, error) { return plan, nil }
	ReplayStep = func(context.Context, int64, int) (*livedriver.SessionValue, error) {
		return &livedriver.SessionValue{}, nil
	}
	filed := map[string]any{}
	BrowserSession = func(_ context.Context, _ int64, body any, out any) error {
		if m, ok := body.(map[string]any); ok && m["action"] == "file" {
			filed = m
		}
		if b, ok := out.(*struct {
			State     string `json:"state"`
			SessionID int    `json:"session_id"`
		}); ok {
			b.State = "unauthenticated"
		}
		return nil
	}
	res := runBrowserReplay(context.Background(), browserReplayArgs(21), "")
	if res.Status != "done" {
		t.Fatalf("status = %q (%s)", res.Status, res.Error)
	}
	raw, _ := json.Marshal(filed["facts"])
	body := res.Output + res.Summary + string(raw)
	if strings.Contains(body, filedSentinel) {
		t.Fatalf("the durable result carried page-controlled text: %s", body)
	}
	if !strings.Contains(string(raw), "not repeated") && !strings.Contains(string(raw), "no usable Chromium") {
		t.Fatalf("the filed reason says nothing about what happened: %s", raw)
	}
	// The origin is the account's, with the plan's query dropped.
	if strings.Contains(res.Output, "token=") {
		t.Fatalf("the plan's query reached the result: %s", res.Output)
	}
}
