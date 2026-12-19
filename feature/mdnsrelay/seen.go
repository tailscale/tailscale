// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"slices"
	"time"

	"tailscale.com/syncs"
)

// seenSet is a bounded set of packet hashes that remembers each entry for a
// fixed duration. It is used to break forwarding loops (ignore the packets we
// injected ourselves when we hear them back on the LAN) and to detect that two
// nodes share a LAN (a packet a peer forwards to us is one we already captured
// locally).
//
// Expiry is lazy: there is no background goroutine.
type seenSet struct {
	ttl time.Duration
	max int
	now func() time.Time

	mu syncs.Mutex
	m  map[uint64]seenEntry
}

// seenEntry is what a seenSet remembers about one hash.
type seenEntry struct {
	t    time.Time // when it was last added
	tags []string  // what the callers attached to it, if anything
}

func newSeenSet(ttl time.Duration, max int, now func() time.Time) *seenSet {
	return &seenSet{ttl: ttl, max: max, now: now, m: make(map[uint64]seenEntry)}
}

// has reports whether h was added within the last ttl.
func (s *seenSet) has(h uint64) bool {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[h]
	return ok && now.Sub(e.t) < s.ttl
}

// tags returns what was attached to h by the adds within the last ttl, and
// whether h was added within it.
func (s *seenSet) tags(h uint64) ([]string, bool) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[h]
	if !ok || now.Sub(e.t) >= s.ttl {
		return nil, false
	}
	return slices.Clone(e.tags), true
}

// add records h as seen now.
func (s *seenSet) add(h uint64) { s.addTag(h, "") }

// addTag records h as seen now, with tag attached to it, in addition to what
// is attached to it already (the same datagram can be heard on several
// interfaces, each of which has to be remembered).
func (s *seenSet) addTag(h uint64, tag string) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addLocked(h, now, tag)
}

// claim records h as seen now, and reports whether the caller is the first to
// do so within the last ttl. Unlike a has followed by an add, it is atomic, so
// when several goroutines race to handle the same packet exactly one wins.
func (s *seenSet) claim(h uint64) bool {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.m[h]; ok && now.Sub(e.t) < s.ttl {
		return false
	}
	s.addLocked(h, now, "")
	return true
}

func (s *seenSet) addLocked(h uint64, now time.Time, tag string) {
	var tags []string
	if e, ok := s.m[h]; ok && now.Sub(e.t) < s.ttl {
		tags = e.tags
	}
	if tag != "" && !slices.Contains(tags, tag) {
		tags = append(slices.Clone(tags), tag)
	}
	if len(s.m) >= s.max {
		for k, e := range s.m {
			if now.Sub(e.t) >= s.ttl {
				delete(s.m, k)
			}
		}
		if len(s.m) >= s.max {
			// A burst of unique packets inside one ttl window. Forget
			// everything rather than grow without bound; the cost is one
			// round of redundant forwarding.
			clear(s.m)
		}
	}
	s.m[h] = seenEntry{now, tags}
}
