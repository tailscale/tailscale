// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package health

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/util/eventbus/eventbustest"
)

// TestNoSelfCheckWhileStopped counts the periodic self checks in each state.
func TestNoSelfCheckWhileStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ht := NewTracker(eventbustest.NewBus(t))
		var checks atomic.Int32
		ht.SetIPForwardingCheck(func() bool { checks.Add(1); return false }) // runs on each self check
		checksIn := func(d time.Duration) int {
			synctest.Wait()
			before := checks.Load()
			time.Sleep(d)
			synctest.Wait()
			return int(checks.Load() - before)
		}
		setState := func(state string, wantRunning bool) {
			t.Helper()
			before := checks.Load()
			ht.SetIPNState(state, wantRunning)
			if checks.Load() == before {
				t.Errorf("no self check on the change to %q", state)
			}
		}

		setState("Running", true)
		if got := checksIn(time.Hour + time.Second); got != 60 {
			t.Errorf("Running: %d self checks per hour, want 60", got)
		}

		setState("Stopped", false)
		if got := checksIn(10 * time.Hour); got != 0 {
			t.Errorf("Stopped: %d self checks in 10 hours, want 0", got)
		}
		if _, ok := ht.CurrentState().Warnings[IPNStateWarnable.Code]; !ok {
			t.Error("Stopped: the warning for it is missing")
		}
		// Events still update the warnings.
		ht.SetAnyInterfaceUp(false)
		if ws := ht.warnableVal[NetworkStatusWarnable]; ws == nil {
			t.Error("Stopped: no warning for the lost network")
		}
		ht.SetAnyInterfaceUp(true)

		// Repeated reports of the state must not restart the timer.
		ht.SetIPNState("Stopped", false)
		if got := checksIn(time.Hour); got != 0 {
			t.Errorf("still Stopped: %d self checks per hour, want 0", got)
		}

		setState("Starting", true)
		checksIn(10 * time.Second) // the check when the warming-up period ends
		if got := checksIn(time.Hour); got != 60 {
			t.Errorf("resumed: %d self checks per hour, want 60", got)
		}

		// Waiting for a login is not the paused state.
		setState("NeedsLogin", false)
		if got := checksIn(time.Hour); got != 60 {
			t.Errorf("NeedsLogin: %d self checks per hour, want 60", got)
		}
	})
}
