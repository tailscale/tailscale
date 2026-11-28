// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package captiveportal

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/health"
	"tailscale.com/util/eventbus/eventbustest"
)

func TestIsConnectivityImpacted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ht := health.NewTracker(eventbustest.NewBus(t))
		check := func(want bool) {
			t.Helper()
			if got := isConnectivityImpacted(ht.CurrentState()); got != want {
				t.Errorf("got %v; want %v", got, want)
			}
		}

		// The node was restarted and hasn't received a netmap yet.
		ht.SetIPNState("NoState", true)
		time.Sleep(time.Minute)
		check(false)

		ht.SetAuthRoutineInError(errors.New("x509: certificate is valid for portal.example.com, not controlplane.tailscale.com"))
		check(true)

		ht.SetAuthRoutineInError(context.Canceled)
		check(false)

		ht.SetAuthRoutineInError(nil)
		check(false)

		ht.SetUnhealthy(captivePortalWarnable, nil)
		check(false)

		ht.SetAnyInterfaceUp(false)
		time.Sleep(health.NetworkStatusWarnable.TimeToVisible)
		check(true)
	})
}
