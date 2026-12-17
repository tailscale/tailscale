// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package routemanager

import (
	"math/rand/v2"
	"net/netip"
	"reflect"
	"testing"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestPrefixContributorsAgainstMap(t *testing.T) {
	rm := New(t.Logf)
	prefix := pfx("192.168.0.0/24")
	ref := make(map[tailcfg.NodeID]contribKind)
	check := func() {
		t.Helper()
		c, exists := rm.byPrefix[prefix]
		if exists != (len(ref) != 0) {
			t.Fatal("incorrect prefix presence")
		}
		got := make(map[tailcfg.NodeID]contribKind)
		for id, kind := range c.all {
			got[id] = kind
		}
		if exists && (c.many == nil) != (len(ref) == 1) {
			t.Fatal("incorrect compact representation")
		}
		if !reflect.DeepEqual(got, ref) {
			t.Fatalf("got %v, want %v", got, ref)
		}
	}
	add := func(id tailcfg.NodeID, kind contribKind) {
		rm.addContrib(id, prefix, kind)
		ref[id] = kind
		check()
	}
	drop := func(id tailcfg.NodeID) {
		rm.dropContrib(id, prefix)
		delete(ref, id)
		check()
	}
	for range 3 {
		add(0, kindSelf)
		add(0, kindSelf|kindExtra)
		drop(99)
		add(-1, kindRoute)
		add(2, kindExtra)
		add(-1, kindSelf|kindRoute)
		drop(0)
		drop(-1)
		drop(2)
		drop(2)
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 1000 {
		id := tailcfg.NodeID(rng.IntN(7) - 1)
		if rng.IntN(2) == 0 {
			drop(id)
		} else {
			add(id, contribKind(1+rng.IntN(7)))
		}
	}
}

func TestCompactContributorsRouteTransitions(t *testing.T) {
	rm := New(t.Logf)
	prefix := pfx("192.168.0.0/24")
	p1, p2 := peer1(), peer2()
	p1.Routes = []netip.Prefix{prefix}
	p2.Routes = []netip.Prefix{prefix}
	commit(rm, func(m *Mutation) { m.SetPrefs(Prefs{RouteAll: true}); m.upsertPeer(p1) })
	wantOutbound(t, rm, "192.168.0.1", k1, true)
	old := rm.Outbound()
	oldValues := routesByPrefix(old)
	commit(rm, func(m *Mutation) { m.upsertPeer(p2) })
	wantOutbound(t, rm, "192.168.0.1", k1, true) // deterministic tie-break
	commit(rm, func(m *Mutation) { m.SetScore(2, prefix, 100) })
	wantOutbound(t, rm, "192.168.0.1", k2, true)
	commit(rm, func(m *Mutation) { m.RemovePeer(2) })
	wantOutbound(t, rm, "192.168.0.1", k1, true)
	if rm.byPrefix[prefix].many != nil {
		t.Fatal("single remaining owner retains a map")
	}
	commit(rm, func(m *Mutation) { m.upsertPeer(p2) })
	wantOutbound(t, rm, "192.168.0.1", k1, true) // removal cleared old score
	commit(rm, func(m *Mutation) { m.RemovePeer(1); m.RemovePeer(2) })
	if _, ok := rm.byPrefix[prefix]; ok {
		t.Fatal("removed route retains contributors")
	}
	wantOutbound(t, rm, "192.168.0.1", key.NodePublic{}, false)
	if !reflect.DeepEqual(routesByPrefix(old), oldValues) {
		t.Fatal("working state mutated published snapshot")
	}
}
