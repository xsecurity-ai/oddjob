package capacity

import (
	"slices"
	"testing"
)

// The case this exists for, measured on real hosts.
//
// nuclei peaks at 185 MB merely compiling its CVE template set --
// before a request is sent -- and that cost is fixed: `-c 1` is the
// gentlest pacing there is and does not move it. A 458 MB droplet
// reporting 143 MB available cannot run nuclei however politely it
// is asked, while a 4.9 GB host in the same pool can.
func TestUnaffordableKeepsNucleiOffATinyHost(t *testing.T) {
	tiny := Unaffordable(143)
	if !slices.Contains(tiny, "nuclei") || !slices.Contains(tiny, "nuclei_tech") {
		t.Errorf("143 MB host was offered nuclei: %v", tiny)
	}
	// It is not useless -- the light tools are unconstrained and it
	// must still take them. Reporting a host as unable to do
	// anything is how a small agent ends up idle instead of useful.
	for _, light := range []string{"nmap", "masscan", "nslookup", "replay"} {
		if slices.Contains(tiny, light) {
			t.Errorf("%s was refused on a 143 MB host; it runs in tens of MB", light)
		}
	}
	// A crawl is not light any more: it runs in the agent's own heap.
	if !slices.Contains(tiny, "katana") {
		t.Errorf("143 MB host was offered an in-process crawl: %v", tiny)
	}

	if big := Unaffordable(4900); len(big) != 0 {
		t.Errorf("a 4.9 GB host was refused work: %v", big)
	}
}

// A browser is the heaviest thing the agent can be asked to run, and
// the 458 MB droplet is the host this check exists for. A ghost that
// accepted a screenshot task there would start chromium, be OOM
// killed, and take the scan it was already running with it.
func TestUnaffordableKeepsChromiumOffASmallHost(t *testing.T) {
	if !slices.Contains(Unaffordable(143), "screenshot") {
		t.Error("a 143 MB host was offered a headless browser")
	}
	// A box with room for one, though, must still get them. The
	// point is to size the work to the host, not to decide that only
	// large hosts may take pictures.
	if slices.Contains(Unaffordable(1024), "screenshot") {
		t.Error("a 1 GB host was refused a screenshot it can hold")
	}
	// And it is sized above nuclei, which is the next heaviest
	// thing here. If that stops being true it is a sign somebody
	// lowered this without measuring.
	if kindMemMB["screenshot"] <= kindMemMB["nuclei"] {
		t.Errorf("screenshot is budgeted at %d MB, no more than nuclei's %d",
			kindMemMB["screenshot"], kindMemMB["nuclei"])
	}
}

// The reserve is subtracted first. Spending the last megabyte is the
// condition this package exists to avoid, and the OOM killer takes
// the agent rather than the scanner.
func TestUnaffordableCountsTheReserve(t *testing.T) {
	// Just above nuclei's requirement before the reserve, just under
	// it after -- the window where forgetting the reserve is the
	// difference between a scan and a dead agent.
	avail := kindMemMB["nuclei"] + reserveMemMB - 1
	if got := Unaffordable(avail); !slices.Contains(got, "nuclei") {
		t.Errorf("%d MB passed nuclei (needs %d + %d reserved): %v",
			avail, kindMemMB["nuclei"], reserveMemMB, got)
	}
	if got := Unaffordable(avail + 2); slices.Contains(got, "nuclei") {
		t.Errorf("%d MB refused nuclei with room to spare: %v", avail+2, got)
	}
}

// An unreadable figure must not refuse everything. A measurement gap
// should not become an outage -- the same rule `assess` and `pace`
// already follow.
func TestUnaffordableSaysNothingWhenMemoryIsUnknown(t *testing.T) {
	if got := Unaffordable(0); got != nil {
		t.Errorf("unknown memory refused work: %v", got)
	}
	if got := Unaffordable(-1); got != nil {
		t.Errorf("unreadable memory refused work: %v", got)
	}
}

// The case that was OOM-killing agents: the host figure says there is
// room, but crawls the agent has just claimed are still growing in its
// own heap. Their expected size is charged until the agent has grown
// by it.
func TestUnaffordableChargesInProcessWorkStillGrowing(t *testing.T) {
	// 700 MB available: one katana fits on its own.
	if got := UnaffordableUnder(700, Load{}); slices.Contains(got, "katana") {
		t.Fatalf("700 MB idle host refused katana: %v", got)
	}
	// Two crawls just claimed, the agent not grown yet: 768 MB of
	// pending growth eats the whole figure.
	l := Load{Running: []string{"katana", "katana"}, AgentMB: 60, AgentBaseMB: 60}
	if got := UnaffordableUnder(700, l); !slices.Contains(got, "katana") {
		t.Errorf("a third crawl was offered with two still growing: %v", got)
	}
	// Once the agent HAS grown by that much, MemAvailable already
	// shows it -- charging it again would be counting it twice.
	l.AgentMB = 60 + 2*KindMemMB("katana")
	if p := l.pendingInProcessMB(); p != 0 {
		t.Errorf("grown agent still charged %d MB pending", p)
	}
	// External kinds are not charged to the agent's heap.
	ext := Load{Running: []string{"nuclei", "nmap"}, AgentMB: 60, AgentBaseMB: 60}
	if p := ext.pendingInProcessMB(); p != 0 {
		t.Errorf("child processes charged as in-process: %d MB", p)
	}
}

// The agent's own budget. On a t3.medium shared four ways the limit
// is ~660 MB: one crawl fits beside an idle agent, a second does not
// while the first runs, and a light probe still does.
func TestUnaffordableHoldsInProcessWorkToTheAgentLimit(t *testing.T) {
	l := Load{Running: []string{"katana"}, AgentMB: 120, AgentBaseMB: 60,
		AgentLimitMB: 660}
	got := UnaffordableUnder(3000, l)
	if !slices.Contains(got, "katana") {
		t.Errorf("a second crawl was offered under a 660 MB agent limit: %v", got)
	}
	if slices.Contains(got, "httpx") {
		t.Errorf("httpx refused with room for it under the limit: %v", got)
	}
	// Child processes do not live in the agent's heap; the agent
	// limit has nothing to say about them.
	if slices.Contains(got, "nuclei") {
		t.Errorf("nuclei refused by the agent's own limit: %v", got)
	}
	// What the agent actually holds counts when it is above the
	// estimate -- that is the heap growing past what was budgeted.
	l.AgentMB = 600
	if got := UnaffordableUnder(3000, l); !slices.Contains(got, "httpx") {
		t.Errorf("httpx offered to an agent at 600 of 660 MB: %v", got)
	}
}

// With nothing in-process running, the agent limit refuses nothing:
// on a small box that runs one ghost, the default four-way share can
// put the limit below one crawl, and one at a time beats never.
func TestAgentLimitNeverRefusesTheFirstInProcessTask(t *testing.T) {
	l := Load{Running: []string{"nmap"}, AgentMB: 50, AgentBaseMB: 50,
		AgentLimitMB: 179}
	if got := UnaffordableUnder(900, l); slices.Contains(got, "katana") {
		t.Errorf("a 1 GB box was refused its only crawl: %v", got)
	}
}

func TestInProcessKindsAreCosted(t *testing.T) {
	for k := range inProcessKinds {
		if _, ok := kindMemMB[k]; !ok && k != "amass" {
			t.Errorf("in-process kind %s has no cost; it would be charged "+
				"the generic %d MB", k, taskMemMB)
		}
	}
	if KindMemMB("katana") < 300 {
		t.Errorf("katana budgeted at %d MB; JS-heavy crawls were seen past 300",
			KindMemMB("katana"))
	}
	if KindMemMB("no-such-kind") != taskMemMB {
		t.Error("an unlisted kind is not charged the generic per-task figure")
	}
}
