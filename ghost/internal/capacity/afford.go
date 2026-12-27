package capacity

import (
	"slices"
	"sort"
)

// What one task of each kind needs resident, in MB.
//
// Measured, not guessed, and the reason this file exists: nuclei
// peaks at 185 MB merely LOADING the CVE template set and exiting --
// `/usr/bin/time -v nuclei -tags cve -severity critical,high -tl` on
// one of our own agents, before a single request is sent. That cost
// is template compilation, so it is fixed: `-c 1` is the gentlest
// pacing there is and it does not move the number at all.
//
// A 458 MB droplet reporting 143 MB available therefore cannot run
// nuclei however politely it is asked, and a host that cannot hold a
// task has not failed it -- it is the wrong host for it. Pacing
// answers "how hard"; this answers "at all".
//
// Kinds absent from this map are unconstrained: nmap, masscan and
// the lookups run in tens of megabytes, and inventing a figure for
// each would be the guess this map exists to avoid.
//
// The in-process kinds used to be on that list, and were taken off it
// when they stopped being separate processes (#281, #284). A katana or
// httpx task is now the AGENT's heap, so its cost is not "tens of
// megabytes of some child" but growth of the one process that holds
// every other task too -- see inProcessKinds.
var kindMemMB = map[string]int{
	// 185 measured, rounded up for the scan itself: sockets, response
	// bodies and matcher state on top of the compiled templates.
	"nuclei":      256,
	"nuclei_tech": 256,
	// Same binary, but NOT the same cost: a -dast run was measured at
	// 120-600 MB RSS on a ghost (the kernel's OOM report: 595 MB anon),
	// because it holds the mutated requests and responses of every
	// parameter it is fuzzing. Sized at the top of that, not the middle.
	"nuclei_dast":    512,
	"nuclei_confirm": 256,
	// Measured at 438 MB resident on one of our ghosts, which is
	// where `taskMemMB`'s "safe side of amass" figure came from.
	"amass": 512,
	// A headless Chromium, which is the heaviest thing this agent
	// can be asked to do.
	//
	// Measured, and the measurement is a FLOOR rather than the
	// figure. This agent's own runner, capturing a page inside the
	// ghost image with the same `--cap-drop=ALL` the fleet runs
	// with, read from the container's `memory.peak`:
	//
	//	1 GB limit   430 MB peak
	//	384 MB limit 204 MB peak, capture fine
	//	256 MB limit 204 MB peak, capture fine
	//
	// The first number is mostly reclaimable page cache -- chromium
	// is 376 MB of files and the cgroup counts them as they are read
	// -- which is why squeezing the limit does not break the
	// capture. The working set for that page is about 200 MB.
	//
	// The figure is 512 because 200 MB is the cheapest possible case
	// and a real engagement is not it. The page in that test loaded
	// nothing: no images, no fonts, no third-party scripts, no
	// video, and a renderer's memory is almost entirely the page's.
	// A single-page application on a client's estate routinely costs
	// several times a static page, and the agent is holding up to
	// 24 MB of PNG on top of it, which the JSON encode before
	// posting transiently doubles.
	//
	// Erring high is the cheap direction here. Too high and a 1 GB
	// box is not offered screenshots it could probably have taken;
	// too low and the OOM killer takes the agent, with it the scan
	// it was running, and -- as this fleet has already seen once --
	// the host's ability to complete an SSH banner exchange.
	//
	// So: measured on a page built to be cheap, and sized for one
	// that is not. What would replace the estimate with a figure is
	// the same thing that produced the nuclei and amass numbers --
	// a capture of a real client-estate page on a real ghost, watched
	// while it runs.
	"screenshot": 512,
	// Source code analysis. Semgrep is a Python process that holds the
	// rule set and the source in memory; on a large monorepo it can
	// reach 500 MB. Trufflehog and osv-scanner are lighter (Go binaries)
	// but still hold dependency graphs or git history in memory.
	"semgrep":    512,
	"trufflehog": 256,
	"osv":        256,

	// In process. Not measured one by one on a ghost yet, so these
	// are sized from what the agents that were OOM-killed looked
	// like: 470-660 MB RSS with a handful of crawls and probes in
	// flight, on a process that idles in tens of MB.
	//
	// katana: JS scraping, jsluice, the secrets scanner and
	// wappalyzer are all on by default, and the result -- up to
	// 32 MB of bodies plus 64 MB of assets -- is held whole and
	// transiently doubled by the JSON encode. "300+ MB" was the
	// figure seen for a JS-heavy site; a headless crawl adds a
	// chromium on top of it, outside this heap.
	"katana": 384,
	// 50 threads each reading up to 4 MB, plus the 32 MB body
	// budget held for the result and doubled on encode.
	"httpx": 160,
	// A wordlist in memory and a worker pool; vhost is the same
	// library asking a different question.
	"gobuster": 96,
	"vhost":    96,
	"dnsx":     64,
	"testssl":  64,
	"portscan": 64,
	// One request at a time and one bounded body held.
	"params": 48, "graphql": 32, "jwt": 32, "jwt_active": 32, "smb_shares": 32,
	// A Chromium, as `screenshot`, and sized like it.
	"xss": 512, "browse": 512,
	// A request or a lookup. Listed so the in-process budget charges
	// them what they cost rather than the generic per-task figure.
	"replay":     32,
	"nslookup":   32,
	"reverse_ip": 32,
	// One provider GET, plus a titus scanner built to re-match the
	// stored value -- the rule set, compiled, is most of this.
	"secret_validate": 64,
	// A pack streamed to disk, and an object cache.
	"repo_pull": 128,
}

// inProcessKinds are the kinds that run inside the agent's own
// process rather than as a child. Their memory is the agent's heap:
// when the kernel kills the agent for it, every task in flight dies
// with it, not just the heavy one. So they are budgeted twice -- once
// against the host, like everything else, and once against the
// agent's own memory limit (see memlimit.go).
//
// amass is here too: it has been the owasp-amass library, not the
// binary, since the agent stopped shelling out for it.
var inProcessKinds = map[string]bool{
	"katana": true, "httpx": true, "gobuster": true, "vhost": true,
	"amass": true, "dnsx": true, "testssl": true, "portscan": true,
	"replay": true, "nslookup": true, "reverse_ip": true,
	"secret_validate": true, "params": true, "graphql": true, "jwt": true,
	"jwt_active": true, "smb_shares": true, "repo_pull": true,
}

// KindMemMB is what one task of `kind` is assumed to want resident.
// Kinds without a figure get the generic per-task one (`taskMemMB`):
// "unconstrained" means "not refused on size", not "free".
func KindMemMB(kind string) int {
	if v, ok := kindMemMB[kind]; ok {
		return v
	}
	return taskMemMB
}

// InProcess reports whether a kind runs inside the agent's own heap.
func InProcess(kind string) bool { return inProcessKinds[kind] }

// Load is what the agent is already carrying, for the affordability
// decision. The zero value is "nothing running, agent memory unknown",
// which reduces to the plain host check.
type Load struct {
	// Running is the kind of every task in flight.
	Running []string
	// AgentMB is the agent's own Go memory now; AgentBaseMB what it
	// held idle; AgentLimitMB its soft limit (0 for none).
	AgentMB      int
	AgentBaseMB  int
	AgentLimitMB int
}

// pendingInProcessMB is the memory the running in-process tasks are
// still expected to take, beyond what the agent has already grown by.
//
// The reason it exists: a crawl is claimed at once and grows for
// minutes. The host figure (MemAvailable) only shows what it has
// ALREADY taken, so a ghost that judged the next claim on that figure
// alone kept saying yes while three crawls it had just started were
// still on their way up. What the agent has grown by since idle is
// taken as already counted, so this does not charge the same memory
// twice once a crawl is at full size.
func (l Load) pendingInProcessMB() int {
	want := 0
	for _, k := range l.Running {
		if inProcessKinds[k] {
			want += KindMemMB(k)
		}
	}
	grown := 0
	if l.AgentMB > l.AgentBaseMB && l.AgentBaseMB > 0 {
		grown = l.AgentMB - l.AgentBaseMB
	}
	if want -= grown; want < 0 {
		return 0
	}
	return want
}

func (l Load) runningInProcess() bool {
	for _, k := range l.Running {
		if inProcessKinds[k] {
			return true
		}
	}
	return false
}

// agentCommittedMB is what the agent will hold once its in-process
// tasks are at full size: its idle base plus their costs, or what it
// holds now if that is already more.
func (l Load) agentCommittedMB() int {
	c := l.AgentBaseMB
	for _, k := range l.Running {
		if inProcessKinds[k] {
			c += KindMemMB(k)
		}
	}
	if l.AgentMB > c {
		c = l.AgentMB
	}
	return c
}

// Unaffordable lists the task kinds this host cannot currently hold.
//
// Reported on the heartbeat so the SERVER skips them when choosing
// work, rather than the agent taking one and handing it back. Handing
// it back would be a livelock: the task returns to the pool, the same
// small host takes it again, and the queue spins. The existing
// `_has_tool` and `_needs_privilege` checks leave a candidate queued
// for an agent that can take it, and this is the same shape of answer
// for the same reason.
//
// Unknown memory reports nothing unaffordable. An agent on a platform
// whose figures cannot be read must keep working -- the same rule
// `assess` and `pace` already follow, because a measurement gap
// should not become an outage.
func Unaffordable(availMB int) []string { return UnaffordableUnder(availMB, Load{}) }

// UnaffordableUnder is Unaffordable with what the agent is already
// carrying taken into account. Two budgets:
//
//   - the host's: what is available, less the reserve, less what the
//     running in-process tasks are still expected to grow by;
//   - for in-process kinds, the agent's own: its committed memory plus
//     the new task must fit under its soft limit. That is the one that
//     binds on a shared host -- a second 384 MB crawl in a ghost with a
//     660 MB limit is refused while the first is running, and an httpx
//     beside it is not.
func UnaffordableUnder(availMB int, l Load) []string {
	var out []string
	if availMB > 0 {
		// Against what is left after the reserve, not against the raw
		// figure: spending the last megabyte is the condition the whole
		// package exists to avoid, and the OOM killer takes the agent
		// rather than the scanner.
		budget := availMB - reserveMemMB - l.pendingInProcessMB()
		for kind, need := range kindMemMB {
			if need > budget {
				out = append(out, kind)
			}
		}
	}
	// Only while another in-process task is running. With none, the
	// agent's limit is not allowed to refuse one: the limit is derived
	// for a host shared four ways by default, and on a small box that
	// runs one ghost it can be smaller than a crawl -- which would
	// mean never crawling at all, where one at a time is right. The
	// host check above still applies, and so does AgentPressure.
	if l.AgentLimitMB > 0 && l.runningInProcess() {
		committed := l.agentCommittedMB()
		for kind := range inProcessKinds {
			if committed+KindMemMB(kind) > l.AgentLimitMB &&
				!slices.Contains(out, kind) {
				out = append(out, kind)
			}
		}
	}
	// Stable, so a heartbeat that says the same thing looks the same.
	sort.Strings(out)
	return out
}

// CannotRun is Unaffordable for this host, read now, with nothing
// running and the agent's memory unread.
func CannotRun() []string { return Unaffordable(availableMemMB()) }

// CannotRunWith is CannotRun given the kinds in flight and an idle
// baseline for the agent's own memory (0 if never seen idle). Reads
// the host and the agent's own memory now.
func CannotRunWith(running []string, agentBaseMB int) []string {
	used, limit := AgentMemoryMB()
	return UnaffordableUnder(availableMemMB(), Load{
		Running: running, AgentMB: used, AgentBaseMB: agentBaseMB,
		AgentLimitMB: limit,
	})
}
