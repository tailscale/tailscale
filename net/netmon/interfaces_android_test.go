// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netmon

import "testing"

func TestAndroidExplicitOffline(t *testing.T) {
	old := lastKnownDefaultRouteIfName.Swap(nil)
	t.Cleanup(func() { lastKnownDefaultRouteIfName.Store(old) })
	if dr, _ := defaultRoute(); dr.Unavailable {
		t.Fatal("startup without a platform snapshot must not force offline")
	}
	UpdateLastKnownDefaultRouteInterface("")
	s, err := getState("")
	if err != nil {
		t.Fatal(err)
	}
	if s.AnyInterfaceUp() {
		t.Fatal("explicit offline snapshot retained a virtual or non-Internet interface")
	}
	mon := &Monitor{ifState: s, change: make(chan bool, 1), urgent: make(chan struct{}, 1)}
	UpdateLastKnownDefaultRouteInterface("rmnet_test")
	mon.InjectEvent()
	select {
	case <-mon.urgent:
	default:
		t.Fatal("replacement underlying network did not interrupt the cooldown")
	}
	mon.ifState = &State{DefaultRouteInterface: "rmnet_test", HaveV4: true}
	mon.InjectEvent()
	select {
	case <-mon.urgent:
		t.Fatal("unchanged default network bypassed ordinary coalescing")
	default:
	}
}
