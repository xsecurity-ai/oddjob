// Package blockwatch tells a block apart from a cold failure.
//
// The rule the whole package exists to enforce: a host is "blocked"
// only once this Ghost has seen it answer NORMALLY and then stop. A
// host that never answered is not blocked, it is unreachable, down, or
// out of this Ghost's reach -- and reporting that as a block would have
// Oddjob cycle an address and requeue work to chase a host that was
// never going to answer from anywhere. "Just because a host doesn't
// respond does not mean it is blocked" is the requirement; `seenHealthy`
// is where it lives.
//
// A Ghost feeds every HTTP-ish result through Observe: the empty string
// for a normal answer, or what browserfetch.Blocked named for a refusal.
// The agent drains Reports() onto each heartbeat, and calls Rebaseline
// when Oddjob tells it the outbound address changed.
package blockwatch

import (
	"fmt"
	"sync"
)

// Report is one host's change in block status, shaped for the heartbeat
// (the JSON matches the server's BlockReport exactly).
type Report struct {
	Host     string `json:"host"`
	Waf      string `json:"waf,omitempty"`
	Status   int    `json:"status,omitempty"`
	Evidence string `json:"evidence,omitempty"`
	Cleared  bool   `json:"cleared,omitempty"`
}

type host struct {
	// seenHealthy is the baseline: this host answered normally at least
	// once. Nothing is ever reported as a block until this is true, and
	// it is never unset -- a host's ability to answer is a fact about
	// the host, not about the address we reach it from.
	seenHealthy bool
	blockedBy   string // non-empty: currently considered blocked
	status      int
	hits        int  // refusals seen in the current block episode
	dirty       bool // has a transition the server has not been told
	cleared     bool // the pending transition is a clear, not a block
}

// Watch is a per-host health tracker. Safe for concurrent use: runners
// Observe from task goroutines while the heartbeat loop drains Reports.
type Watch struct {
	mu    sync.Mutex
	hosts map[string]*host
}

// New returns an empty Watch.
func New() *Watch { return &Watch{hosts: map[string]*host{}} }

// Observe records one result for a host. blocked is "" for a normal
// answer, or what refused it (browserfetch.Blocked's name) for a
// refusal; status is the HTTP status that came with it.
func (w *Watch) Observe(name, blocked string, status int) {
	if name == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	h := w.hosts[name]
	if h == nil {
		h = &host{}
		w.hosts[name] = h
	}

	if blocked == "" {
		// A normal answer. This is the baseline, and it is also how a
		// block ends: a host that was refusing and now answers has
		// recovered, so tell the server to clear it.
		was := h.blockedBy != ""
		h.seenHealthy = true
		if was {
			h.blockedBy = ""
			h.status = status
			h.hits = 0
			h.dirty = true
			h.cleared = true
		}
		return
	}

	// A refusal fingerprint. It counts as a BLOCK only against the
	// baseline -- a host we never saw answer is not something we can
	// say stopped answering.
	if !h.seenHealthy {
		return
	}
	if h.blockedBy == "" {
		h.blockedBy = blocked
		h.status = status
		h.hits = 1
	} else {
		h.blockedBy = blocked
		h.status = status
		h.hits++
	}
	// Dirty on every refusal, not just the first: a dropped heartbeat
	// then self-heals on the next scan attempt against the host rather
	// than losing the block for good. The server's ingest is idempotent.
	h.dirty = true
	h.cleared = false
}

// Reports drains the pending transitions and marks them sent. The agent
// puts these on the next heartbeat.
func (w *Watch) Reports() []Report {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []Report
	for name, h := range w.hosts {
		if !h.dirty {
			continue
		}
		if h.cleared {
			out = append(out, Report{Host: name, Cleared: true})
			h.dirty = false
			h.cleared = false
			continue
		}
		out = append(out, Report{
			Host:   name,
			Waf:    h.blockedBy,
			Status: h.status,
			Evidence: fmt.Sprintf("answered before, now %s on %d (x%d)",
				h.blockedBy, h.status, h.hits),
		})
		h.dirty = false
	}
	return out
}

// Rebaseline is called when Oddjob reports a new outbound address for
// this Ghost (an IP cycle). Every open block was measured from the OLD
// address; from a fresh one the host may well be reachable, so each is
// marked cleared and left to reopen if the refusal repeats. The healthy
// baseline is kept. Returns the hosts whose blocks were lifted.
func (w *Watch) Rebaseline() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var lifted []string
	for name, h := range w.hosts {
		if h.blockedBy != "" {
			h.blockedBy = ""
			h.hits = 0
			h.dirty = true
			h.cleared = true
			lifted = append(lifted, name)
		}
	}
	return lifted
}

// Blocked reports whether a host is currently considered blocked. For
// the agent's own use -- e.g. to avoid re-queuing straight back onto a
// host it already knows is refusing it.
func (w *Watch) Blocked(name string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	h := w.hosts[name]
	return h != nil && h.blockedBy != ""
}
