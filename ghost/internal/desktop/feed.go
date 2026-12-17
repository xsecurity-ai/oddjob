//go:build linux

package desktop

import (
	"context"
	"time"
)

func (s *Session) SayError(detail string) {
	s.deliver(map[string]any{"t": "error", "detail": detail})
}

// Finish reads the current document and jar, then queues the result after
// all trace lines already accepted by the feed. HTTP body reads get a bounded
// grace period. Recording facts are evidence, never a positive control.
func (s *Session) Finish() {
	s.finishOnce.Do(func() {
		ctx, cancel := context.WithTimeout(s.tab, 4*time.Second)
		defer cancel()
		page := s.tracer.snapshot(ctx)
		jar, err := originCookies(ctx, s.origin)
		deadline := time.Now().Add(maxSettle)
		for time.Now().Before(deadline) {
			s.mu.Lock()
			busy := s.busyBodies
			s.mu.Unlock()
			if busy == 0 || ctx.Err() != nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		facts := s.tracer.facts(page)
		facts.Cookies = len(jar)
		facts.SessionCookie = len(jar) > 0
		if err != nil && facts.Error == "" {
			facts.Error = "could not read the browser cookie jar"
		}
		s.deliver(map[string]any{"t": "trace_end", "facts": facts, "cookies": jar})
	})
}
