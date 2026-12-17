//go:build linux

package desktop

import (
	"encoding/json"
	"sync"
)

const maxQueuedBytes = 8 << 20

// CDP listeners cannot block on the viewer. Queue complete lines in order and
// end the session on overflow: dropping part of RFB would corrupt the stream.
type orderedFeed struct {
	mu    sync.Mutex
	queue [][]byte
	size  int
	wake  chan struct{}
	ended bool
}

func newOrderedFeed() *orderedFeed {
	return &orderedFeed{wake: make(chan struct{}, 1)}
}

func (f *orderedFeed) append(v map[string]any) bool {
	b, err := json.Marshal(v)
	if err != nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ended {
		return true
	}
	if f.size+len(b) > maxQueuedBytes {
		return false
	}
	f.queue = append(f.queue, b)
	f.size += len(b)
	f.ended = v["t"] == "trace_end"
	f.signal()
	return true
}

func (f *orderedFeed) signal() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

func (s *Session) pumpFeed() {
	defer close(s.line)
	// This goroutine starts only after startup succeeds. Earlier trace lines
	// can already be queued, but the desktop announcement always goes first.
	select {
	case s.line <- []byte(`{"t":"desktop_ready"}`):
	case <-s.done:
		return
	}
	for {
		s.feed.mu.Lock()
		if len(s.feed.queue) == 0 {
			s.feed.mu.Unlock()
			select {
			case <-s.feed.wake:
				continue
			case <-s.done:
				return
			}
		}
		b := s.feed.queue[0]
		s.feed.queue[0] = nil
		s.feed.queue = s.feed.queue[1:]
		s.feed.size -= len(b)
		s.feed.mu.Unlock()
		select {
		case s.line <- b:
		case <-s.done:
			return
		}
	}
}
