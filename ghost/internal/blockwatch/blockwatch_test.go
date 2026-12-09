package blockwatch

import "testing"

func reportFor(rs []Report, host string) (Report, bool) {
	for _, r := range rs {
		if r.Host == host {
			return r, true
		}
	}
	return Report{}, false
}

// The requirement in one test: a host that never answered is NOT a
// block, however many times it refuses.
func TestColdHostIsNotABlock(t *testing.T) {
	w := New()
	w.Observe("cold.acme.example", "Cloudflare", 403)
	w.Observe("cold.acme.example", "Cloudflare", 403)
	w.Observe("cold.acme.example", "Cloudflare", 403)
	if rs := w.Reports(); len(rs) != 0 {
		t.Fatalf("a host that never answered must not report a block, got %+v", rs)
	}
	if w.Blocked("cold.acme.example") {
		t.Fatal("cold host should not be considered blocked")
	}
}

// Seen healthy, then refused: that is a block, and the evidence says so.
func TestHealthyThenRefusedIsABlock(t *testing.T) {
	w := New()
	w.Observe("www.acme.example", "", 200) // baseline
	w.Observe("www.acme.example", "AWS WAF", 403)
	rs := w.Reports()
	r, ok := reportFor(rs, "www.acme.example")
	if !ok {
		t.Fatalf("expected a block report, got %+v", rs)
	}
	if r.Cleared {
		t.Fatal("a new block must not be a clear")
	}
	if r.Waf != "AWS WAF" || r.Status != 403 {
		t.Fatalf("waf/status not carried: %+v", r)
	}
	if r.Evidence == "" {
		t.Fatal("a block should carry one line of evidence")
	}
	// Drained: a second drain with no new signal says nothing.
	if rs := w.Reports(); len(rs) != 0 {
		t.Fatalf("reports should drain, got %+v", rs)
	}
}

// Refused, then answers again: the block clears.
func TestRecoveryClearsTheBlock(t *testing.T) {
	w := New()
	w.Observe("api.acme.example", "", 200)
	w.Observe("api.acme.example", "Cloudflare", 429)
	_ = w.Reports() // drain the block
	w.Observe("api.acme.example", "", 200)
	r, ok := reportFor(w.Reports(), "api.acme.example")
	if !ok || !r.Cleared {
		t.Fatalf("recovery should report a clear, got %+v", r)
	}
	if w.Blocked("api.acme.example") {
		t.Fatal("host should no longer be blocked after recovery")
	}
}

// A dropped heartbeat does not lose the block: a later refusal re-dirties.
func TestBlockReArmsAfterADroppedReport(t *testing.T) {
	w := New()
	w.Observe("shop.acme.example", "", 200)
	w.Observe("shop.acme.example", "Akamai", 403)
	_ = w.Reports() // pretend this heartbeat was lost
	w.Observe("shop.acme.example", "Akamai", 403)
	if _, ok := reportFor(w.Reports(), "shop.acme.example"); !ok {
		t.Fatal("a continuing block must re-report after a lost beat")
	}
}

// After an IP cycle, open blocks are lifted so the host is retried from
// the new address.
func TestRebaselineLiftsOpenBlocks(t *testing.T) {
	w := New()
	w.Observe("portal.acme.example", "", 200)
	w.Observe("portal.acme.example", "Fastly (Signal Sciences)", 406)
	_ = w.Reports()
	lifted := w.Rebaseline()
	if len(lifted) != 1 || lifted[0] != "portal.acme.example" {
		t.Fatalf("rebaseline should lift the open block, got %+v", lifted)
	}
	r, ok := reportFor(w.Reports(), "portal.acme.example")
	if !ok || !r.Cleared {
		t.Fatalf("rebaseline should emit a clear, got %+v", r)
	}
	// The baseline survives a cycle: one refusal reopens it immediately,
	// without needing to see 200 again.
	w.Observe("portal.acme.example", "Fastly (Signal Sciences)", 406)
	if r, ok := reportFor(w.Reports(), "portal.acme.example"); !ok || r.Cleared {
		t.Fatal("baseline should survive a cycle so a fresh refusal reopens")
	}
}
