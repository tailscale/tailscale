// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSeenSet(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newSeenSet(2*time.Second, 4, func() time.Time { return now })

	if s.has(1) {
		t.Error("empty set has 1")
	}
	s.add(1)
	if !s.has(1) {
		t.Error("set lost 1")
	}

	now = now.Add(time.Second)
	if !s.has(1) {
		t.Error("1 expired early")
	}
	s.add(2)

	now = now.Add(1500 * time.Millisecond) // 1 is now 2.5s old, 2 is 1.5s old
	if s.has(1) {
		t.Error("1 did not expire")
	}
	if !s.has(2) {
		t.Error("2 expired early")
	}

	// Re-adding refreshes the entry.
	s.add(2)
	now = now.Add(1500 * time.Millisecond)
	if !s.has(2) {
		t.Error("refreshed 2 expired")
	}
}

func TestSeenSetBounded(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newSeenSet(time.Hour, 4, func() time.Time { return now })
	for i := uint64(0); i < 1000; i++ {
		s.add(i)
	}
	s.mu.Lock()
	n := len(s.m)
	s.mu.Unlock()
	if n > 4 {
		t.Errorf("set grew to %d entries; max is 4", n)
	}
	// The most recent entry always survives.
	if !s.has(999) {
		t.Error("most recent entry was dropped")
	}
}

func TestSeenSetClaim(t *testing.T) {
	now := time.Unix(1000, 0)
	s := newSeenSet(2*time.Second, 4, func() time.Time { return now })
	if !s.claim(1) {
		t.Error("first claim lost")
	}
	if s.claim(1) {
		t.Error("second claim won")
	}
	if !s.has(1) {
		t.Error("claimed entry not visible to has")
	}
	now = now.Add(3 * time.Second)
	if !s.claim(1) {
		t.Error("claim after expiry lost")
	}
}

func TestSeenSetClaimConcurrent(t *testing.T) {
	s := newSeenSet(time.Hour, 1000, time.Now)
	var wg sync.WaitGroup
	var winners atomic.Int64
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.claim(42) {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Errorf("%d goroutines claimed the same hash; want 1", got)
	}
}
