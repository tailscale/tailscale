// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package routemanager

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestReservedMutationMatchesUnreserved(t *testing.T) {
	reserved, ordinary := New(t.Logf), New(t.Logf)
	apply := func(rm *RouteManager, reserve bool) Result {
		m := rm.Begin()
		m.upsertPeer(peer1()) // Reserve must also preserve already-staged work.
		if reserve {
			m.Reserve(6)
		}
		m.upsertPeer(peer2())
		m.RemovePeer(1)
		changed := peer1()
		changed.Jailed = true
		changed.Routes = []netip.Prefix{pfx("192.168.0.0/16")}
		m.upsertPeer(changed)
		m.SetPrefs(Prefs{RouteAll: true})
		m.SetTailnetConfig(TailnetConfig{OneCGNAT: true})
		return m.Commit()
	}
	got, want := apply(reserved, true), apply(ordinary, false)
	if !reflect.DeepEqual(routesByPrefix(reserved.Outbound()), routesByPrefix(ordinary.Outbound())) || !reserved.OSRoutes().Equal(ordinary.OSRoutes()) {
		t.Fatal("reservation changed routing results")
	}
	got.Outbound, want.Outbound = nil, nil
	got.OSRoutes, want.OSRoutes = nil, nil
	if !reflect.DeepEqual(got, want) {
		t.Fatal("reservation changed commit result")
	}
	wantOutbound(t, reserved, "192.168.1.1", k1, true)
	wantOutbound(t, reserved, "100.64.0.2", k2, true)
}

func TestReserveFinishedMutationPanics(t *testing.T) {
	m := New(t.Logf).Begin()
	m.Commit()
	defer func() {
		if recover() == nil {
			t.Error("Reserve on finished mutation did not panic")
		}
	}()
	m.Reserve(1)
}
