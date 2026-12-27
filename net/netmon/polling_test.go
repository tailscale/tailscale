// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows && !darwin

package netmon

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// TestPollPaused counts the polls of the polling monitor.
func TestPollPaused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		om, err := newPollingMon(t.Logf, nil)
		if err != nil {
			t.Fatal(err)
		}
		pm := om.(*pollingMon)
		interval := pm.interval() // depends on the platform
		var polls atomic.Int32
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				if _, err := om.Receive(); err != nil {
					return
				}
				polls.Add(1)
			}
		}()
		defer func() {
			om.Close()
			<-done
		}()
		pollsIn := func(d time.Duration) int {
			synctest.Wait()
			before := polls.Load()
			time.Sleep(d)
			synctest.Wait()
			return int(polls.Load() - before)
		}

		if got := pollsIn(10 * interval); got != 10 {
			t.Errorf("%d polls in 10 intervals, want 10", got)
		}
		pm.setPaused(true)
		if got := pollsIn(100 * interval); got != 0 {
			t.Errorf("paused: %d polls in 100 intervals, want 0", got)
		}
		pm.setPaused(false)
		if got := pollsIn(interval / 2); got != 0 {
			t.Errorf("resumed: %d polls at once, want 0", got)
		}
		if got := pollsIn(10 * interval); got != 10 {
			t.Errorf("resumed: %d polls in 10 intervals, want 10", got)
		}

		// The last of several quick changes counts.
		for range 3 {
			pm.setPaused(true)
			pm.setPaused(false)
			pm.setPaused(true)
		}
		if got := pollsIn(10 * interval); got != 0 {
			t.Errorf("paused again: %d polls, want 0", got)
		}
	})
}
