// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package routemanager

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/gaissmai/bart"
	"tailscale.com/types/key"
)

func initialBuildSnapshotValues(table *bart.Table[*PeerRoute]) map[netip.Prefix]PeerRoute {
	out := make(map[netip.Prefix]PeerRoute)
	for prefix, route := range table.All() {
		out[prefix] = *route
	}
	return out
}

// Compare the initial bulk path with the existing incremental algorithm.
// A route-less sentinel keeps the reference manager nonempty until the batch,
// then is removed in that batch. It contributes no routes to either snapshot.
func TestInitialBuildMatchesIncremental(t *testing.T) {
	for _, tc := range []struct {
		name  string
		prefs Prefs
		cfg   TailnetConfig
	}{
		{name: "default"},
		{name: "subnets", prefs: Prefs{RouteAll: true}},
		{name: "coarse", prefs: Prefs{RouteAll: true}, cfg: TailnetConfig{OneCGNAT: true}},
		{name: "ipv6-only", prefs: Prefs{RouteAll: true}, cfg: TailnetConfig{DisableIPv4: true}},
		{name: "exit", prefs: Prefs{RouteAll: true, ExitNodeSelected: true, ExitNodeID: 1}},
		{name: "unresolved-exit", prefs: Prefs{RouteAll: true, ExitNodeSelected: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bulk, incremental := New(t.Logf), New(t.Logf)
			for _, rm := range []*RouteManager{bulk, incremental} {
				commit(rm, func(m *Mutation) { m.SetPrefs(tc.prefs); m.SetTailnetConfig(tc.cfg) })
			}
			commit(incremental, func(m *Mutation) { m.upsertPeer(peerView{ID: -1, Key: key.NewNode().Public()}) })
			p1, p2 := peer1(), peer2()
			p1.Routes = []netip.Prefix{pfx("192.168.0.0/16"), pfx("0.0.0.0/0"), pfx("::/0"), pfx("100.64.0.0/10"), pfx("fd7a:115c:a1e0::/48")}
			p2.Routes = []netip.Prefix{pfx("192.168.0.0/16"), pfx("192.168.1.0/24")}
			p2.Jailed = true
			p2.MasqAddr4 = addr("100.64.0.99")
			oldOut, oldOS := bulk.Outbound(), bulk.OSRoutes()
			oldValues, oldOSCopy := initialBuildSnapshotValues(oldOut), oldOS.Clone()
			got := commit(bulk, func(m *Mutation) { m.upsertPeer(p1); m.upsertPeer(p2) })
			want := commit(incremental, func(m *Mutation) { m.RemovePeer(-1); m.upsertPeer(p1); m.upsertPeer(p2) })
			want.PeersRemoved-- // Exclude the reference-only sentinel.
			if !reflect.DeepEqual(initialBuildSnapshotValues(bulk.Outbound()), initialBuildSnapshotValues(incremental.Outbound())) || !bulk.OSRoutes().Equal(incremental.OSRoutes()) {
				t.Fatal("bulk routing snapshots differ from incremental results")
			}
			got.Outbound, want.Outbound = nil, nil
			got.OSRoutes, want.OSRoutes = nil, nil
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("commit results differ: got %+v, want %+v", got, want)
			}
			if !reflect.DeepEqual(initialBuildSnapshotValues(oldOut), oldValues) || !oldOS.Equal(oldOSCopy) {
				t.Fatal("initial build mutated an existing snapshot")
			}

			// A later update must preserve the bulk-built snapshots and match
			// the reference, including peer removal and data-plane attributes.
			publishedOut, publishedOS := bulk.Outbound(), bulk.OSRoutes()
			publishedValues, publishedOSCopy := initialBuildSnapshotValues(publishedOut), publishedOS.Clone()
			p2.Jailed = false
			p2.Routes = []netip.Prefix{pfx("192.168.2.0/24")}
			for _, rm := range []*RouteManager{bulk, incremental} {
				commit(rm, func(m *Mutation) { m.RemovePeer(1); m.upsertPeer(p2) })
			}
			if !reflect.DeepEqual(initialBuildSnapshotValues(bulk.Outbound()), initialBuildSnapshotValues(incremental.Outbound())) || !bulk.OSRoutes().Equal(incremental.OSRoutes()) {
				t.Fatal("subsequent delta differs")
			}
			if !reflect.DeepEqual(initialBuildSnapshotValues(publishedOut), publishedValues) || !publishedOS.Equal(publishedOSCopy) {
				t.Fatal("delta mutated the published bulk snapshot")
			}
		})
	}
}
