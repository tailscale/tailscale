// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"maps"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/routecheck/peernode"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tstest"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/mak"
	"tailscale.com/util/set"
)

func TestNodeBackendReadiness(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())

	// The node backend is not ready until [nodeBackend.ready] is called,
	// and [nodeBackend.Wait] should fail with [context.DeadlineExceeded].
	ctx, cancelCtx := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelCtx()
	if err := nb.Wait(ctx); err != ctx.Err() {
		t.Fatalf("Wait: got %v; want %v", err, ctx.Err())
	}

	// Start a goroutine to wait for the node backend to become ready.
	waitDone := make(chan struct{})
	go func() {
		if err := nb.Wait(context.Background()); err != nil {
			t.Errorf("Wait: got %v; want nil", err)
		}
		close(waitDone)
	}()

	// Call [nodeBackend.ready] to indicate that the node backend is now ready.
	go nb.ready()

	// Once the backend is called, [nodeBackend.Wait] should return immediately without error.
	if err := nb.Wait(context.Background()); err != nil {
		t.Fatalf("Wait: got %v; want nil", err)
	}
	// And any pending waiters should also be unblocked.
	<-waitDone
}

func TestNodeBackendShutdown(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())

	shutdownCause := errors.New("test shutdown")

	// Start a goroutine to wait for the node backend to become ready.
	// This test expects it to block until the node backend shuts down
	// and then return the specified shutdown cause.
	waitDone := make(chan struct{})
	go func() {
		if err := nb.Wait(context.Background()); err != shutdownCause {
			t.Errorf("Wait: got %v; want %v", err, shutdownCause)
		}
		close(waitDone)
	}()

	// Call [nodeBackend.shutdown] to indicate that the node backend is shutting down.
	nb.shutdown(shutdownCause)

	// Calling it again is fine, but should not change the shutdown cause.
	nb.shutdown(errors.New("test shutdown again"))

	// After shutdown, [nodeBackend.Wait] should return with the specified shutdown cause.
	if err := nb.Wait(context.Background()); err != shutdownCause {
		t.Fatalf("Wait: got %v; want %v", err, shutdownCause)
	}
	// The context associated with the node backend should also be cancelled
	// and its cancellation cause should match the shutdown cause.
	if err := nb.Context().Err(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Context.Err: got %v; want %v", err, context.Canceled)
	}
	if cause := context.Cause(nb.Context()); cause != shutdownCause {
		t.Fatalf("Cause: got %v; want %v", cause, shutdownCause)
	}
	// And any pending waiters should also be unblocked.
	<-waitDone
}

func TestNodeBackendReadyAfterShutdown(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())

	shutdownCause := errors.New("test shutdown")
	nb.shutdown(shutdownCause)
	nb.ready() // Calling ready after shutdown is a no-op, but should not panic, etc.
	if err := nb.Wait(context.Background()); err != shutdownCause {
		t.Fatalf("Wait: got %v; want %v", err, shutdownCause)
	}
}

func TestNodeBackendParentContextCancellation(t *testing.T) {
	ctx, cancelCtx := context.WithCancel(context.Background())
	nb := newNodeBackend(ctx, tstest.WhileTestRunningLogger(t), eventbus.New())

	cancelCtx()

	// Cancelling the parent context should cause [nodeBackend.Wait]
	// to return with [context.Canceled].
	if err := nb.Wait(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait: got %v; want %v", err, context.Canceled)
	}

	// And the node backend's context should also be cancelled.
	if err := nb.Context().Err(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Context.Err: got %v; want %v", err, context.Canceled)
	}
}

func TestNodeBackendConcurrentReadyAndShutdown(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())

	// Calling [nodeBackend.ready] and [nodeBackend.shutdown] concurrently
	// should not cause issues, and [nodeBackend.Wait] should unblock,
	// but the result of [nodeBackend.Wait] is intentionally undefined.
	go nb.ready()
	go nb.shutdown(errors.New("test shutdown"))

	nb.Wait(context.Background())
}

func TestNodeBackendReachability(t *testing.T) {
	for _, tc := range []struct {
		name string

		// Cap sets [tailcfg.NodeAttrClientSideReachability] on the self
		// node.
		//
		// When disabled, the client relies on the control plane sending
		// an accurate peer.Online flag. When enabled, the client
		// ignores peer.Online and is forced to return true.
		cap bool
		// rchk sets [tailcfg.NodeAttrClientSideReachabilityRouteCheck]
		// on the self node.
		//
		// When enabled with [tailcfg.NodeAttrClientSideReachability]
		// above, the client ignores peer.Online and determines whether
		// it can reach the peer node using [routecheck] reports.
		rchk bool

		online bool
		pong   peernode.Reachability
		want   bool
	}{
		{
			name:   "disabled/offline",
			cap:    false,
			online: false,
			want:   false,
		},
		{
			name:   "disabled/online",
			cap:    false,
			online: true,
			want:   true,
		},
		{
			name:   "forced/offline",
			cap:    true,
			rchk:   false,
			online: false,
			want:   true,
		},
		{
			name:   "forced/online",
			cap:    true,
			rchk:   false,
			online: true,
			want:   true,
		},
		{
			name:   "routecheck/offline/needs-probe",
			cap:    true,
			rchk:   true,
			online: false,
			pong:   peernode.Unknown,
			want:   false,
		},
		{
			name:   "routecheck/offline/unreachable",
			cap:    true,
			rchk:   true,
			online: false,
			pong:   peernode.Unreachable,
			want:   false,
		},
		{
			name:   "routecheck/offline/reachable",
			cap:    true,
			rchk:   true,
			online: false,
			pong:   peernode.Reachable,
			want:   true,
		},
		{
			name:   "routecheck/online/needs-probe",
			cap:    true,
			rchk:   true,
			online: true,
			pong:   peernode.Unknown,
			want:   true,
		},
		{
			name:   "routecheck/online/unreachable",
			cap:    true,
			rchk:   true,
			online: true,
			pong:   peernode.Unreachable,
			want:   false,
		},
		{
			name:   "routecheck/online/reachable",
			cap:    true,
			rchk:   true,
			online: true,
			pong:   peernode.Reachable,
			want:   true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			self := &tailcfg.Node{
				ID:       1,
				StableID: "stable1",
				Name:     "self",
			}
			if tc.cap {
				mak.Set(&self.CapMap, nodecap.ClientSideReachability, nil)
			}
			if tc.rchk {
				mak.Set(&self.CapMap, nodecap.ClientSideReachabilityRouteCheck, nil)
			}

			peer := &tailcfg.Node{
				ID:       2,
				StableID: "stable2",
				Name:     "peer",
				Online:   &tc.online,
			}

			nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())
			nb.netMap = &netmap.NetworkMap{
				SelfNode: self.View(),
				Peers:    []tailcfg.NodeView{peer.View()},
				// HACK: AllCaps is usually populated by Control
				AllCaps: set.SetOf(slices.Collect(maps.Keys(self.CapMap))),
			}

			got := nb.PeerIsReachable(routecheckReport(tc.pong), peer.View())
			if got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

type routecheckReport peernode.Reachability

var _ RouteCheckReport = *new(routecheckReport)

func (rp routecheckReport) IsReachable(_ tailcfg.NodeID) peernode.Reachability {
	return peernode.Reachability(rp)
}

func TestNodeBackendRouteManager(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())

	mkPeer := func(id tailcfg.NodeID, stableID tailcfg.StableNodeID, addr4 string, extra ...string) tailcfg.NodeView {
		n := &tailcfg.Node{
			ID:       id,
			StableID: stableID,
			Key:      key.NewNode().Public(),
			HomeDERP: 1, // required by the route manager's reachability filter
			Addresses: []netip.Prefix{
				netip.MustParsePrefix(addr4),
			},
		}
		n.AllowedIPs = append(n.AllowedIPs, n.Addresses...)
		for _, s := range extra {
			n.AllowedIPs = append(n.AllowedIPs, netip.MustParsePrefix(s))
		}
		return n.View()
	}
	wantPeerFor := func(ip string, want tailcfg.NodeView) {
		t.Helper()
		got, ok := nb.routeMgr.Outbound().Lookup(netip.MustParseAddr(ip))
		if !want.Valid() {
			if ok {
				t.Errorf("Outbound lookup %s = %v; want no match", ip, got)
			}
			return
		}
		if !ok || got.Key != want.Key() {
			t.Errorf("Outbound lookup %s = %v, %v; want %v", ip, got, ok, want.Key())
		}
	}

	p1 := mkPeer(1, "stable1", "100.64.0.1/32")
	p2 := mkPeer(2, "stable2", "100.64.0.2/32", "0.0.0.0/0", "::/0")

	// A full netmap populates the route manager.
	nb.SetNetMap(&netmap.NetworkMap{Peers: []tailcfg.NodeView{p1, p2}})
	wantPeerFor("100.64.0.1", p1)
	wantPeerFor("100.64.0.2", p2)
	wantPeerFor("8.8.8.8", tailcfg.NodeView{}) // exit node not selected

	// Selecting peer 2 as the exit node resolves its stable ID and
	// installs its /0 routes. The commit reports peer 2's allowed
	// prefixes as changed.
	if changed := nb.updateRouteManagerPrefs(routePrefs{ExitNodeID: "stable2", ExitNodeSelected: true}); len(changed) != 1 || changed[p2.Key()] == nil {
		t.Errorf("updateRouteManagerPrefs(exit=stable2) changed = %v; want just %v", changed, p2.Key())
	}
	wantPeerFor("8.8.8.8", p2)

	// A selected exit node that resolves to no current peer must
	// blackhole internet traffic, not fall back to "no exit node":
	// the default routes stay in the OS route set with no outbound
	// peer to carry them. Peer 2's allowed prefixes lose the /0s,
	// which the commit reports.
	if changed := nb.updateRouteManagerPrefs(routePrefs{ExitNodeID: "no-such-node", ExitNodeSelected: true}); len(changed) != 1 || changed[p2.Key()] == nil {
		t.Errorf("updateRouteManagerPrefs(exit=unresolved) changed = %v; want just %v", changed, p2.Key())
	}
	wantPeerFor("8.8.8.8", tailcfg.NodeView{})
	if !nb.routeMgr.OSRoutes().Get(netip.MustParsePrefix("0.0.0.0/0")) {
		t.Error("unresolved exit node: OSRoutes missing 0.0.0.0/0 blackhole route")
	}

	nb.updateRouteManagerPrefs(routePrefs{})
	wantPeerFor("8.8.8.8", tailcfg.NodeView{})
	if nb.routeMgr.OSRoutes().Get(netip.MustParsePrefix("0.0.0.0/0")) {
		t.Error("no exit node: OSRoutes unexpectedly contains 0.0.0.0/0")
	}

	// Incremental deltas: add peer 3, remove peer 1.
	p3 := mkPeer(3, "stable3", "100.64.0.3/32")
	deltaRes, handled := nb.UpdateNetmapDelta([]netmap.NodeMutation{
		netmap.NodeMutationUpsert{Node: p3},
		netmap.MakeNodeMutationRemove(1),
	})
	if !handled {
		t.Fatal("UpdateNetmapDelta not handled")
	}
	if changed := deltaRes.ChangedAllowedIPs; len(changed) != 2 || changed[p3.Key()] == nil {
		t.Errorf("UpdateNetmapDelta changed = %v; want entries for %v and %v", changed, p3.Key(), p1.Key())
	}
	if v, ok := deltaRes.ChangedAllowedIPs[p1.Key()]; !ok || v != nil {
		t.Errorf("UpdateNetmapDelta changed[%v] = %v, %v; want nil, true for removed peer", p1.Key(), v, ok)
	}
	wantPeerFor("100.64.0.3", p3)
	wantPeerFor("100.64.0.1", tailcfg.NodeView{})

	// A full netmap that drops a peer removes it from the route manager.
	nb.SetNetMap(&netmap.NetworkMap{Peers: []tailcfg.NodeView{p2}})
	wantPeerFor("100.64.0.3", tailcfg.NodeView{})
	wantPeerFor("100.64.0.2", p2)
}

// TestNodeBackendDiscoChanged exercises the full-netmap disco change
// detection: a peer whose disco key changes has restarted and needs its
// WireGuard session to send an opportunistic handshake.
func TestNodeBackendDiscoChanged(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())

	nk := key.NewNode().Public()
	mkNetMap := func(disco key.DiscoPublic) *netmap.NetworkMap {
		n := &tailcfg.Node{
			ID:       1,
			Key:      nk,
			DiscoKey: disco,
			HomeDERP: 1,
		}
		return &netmap.NetworkMap{Peers: []tailcfg.NodeView{n.View()}}
	}
	newDisco := func() key.DiscoPublic { return key.NewDisco().Public() }

	// A brand-new peer is not a disco change.
	d1 := newDisco()
	if got := nb.SetNetMap(mkNetMap(d1)); len(got.DiscoChanged) != 0 {
		t.Errorf("SetNetMap(new peer) discoChanged = %v; want none", got.DiscoChanged)
	}

	// A changed disco key requires a session reset.
	d2 := newDisco()
	if got := nb.SetNetMap(mkNetMap(d2)); !got.DiscoChanged.Contains(nk) {
		t.Errorf("SetNetMap(changed disco) discoChanged = %v; want %v", got.DiscoChanged, nk)
	}

	// An unchanged disco key does not.
	if got := nb.SetNetMap(mkNetMap(d2)); len(got.DiscoChanged) != 0 {
		t.Errorf("SetNetMap(same disco) discoChanged = %v; want none", got.DiscoChanged)
	}

	// Transitions to or from a zero disco key never reset.
	if got := nb.SetNetMap(mkNetMap(key.DiscoPublic{})); len(got.DiscoChanged) != 0 {
		t.Errorf("SetNetMap(to zero disco) discoChanged = %v; want none", got.DiscoChanged)
	}
	if got := nb.SetNetMap(mkNetMap(d1)); len(got.DiscoChanged) != 0 {
		t.Errorf("SetNetMap(from zero disco) discoChanged = %v; want none", got.DiscoChanged)
	}
}

// TestNodeBackendDiscoChangedDelta is like TestNodeBackendDiscoChanged
// but for the incremental path: disco changes arriving as
// [netmap.NodeMutationUpsert] deltas.
func TestNodeBackendDiscoChangedDelta(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())

	mkNode := func(k key.NodePublic, disco key.DiscoPublic) tailcfg.NodeView {
		return (&tailcfg.Node{ID: 1, Key: k, DiscoKey: disco, HomeDERP: 1}).View()
	}
	newDisco := func() key.DiscoPublic { return key.NewDisco().Public() }
	apply := func(muts ...netmap.NodeMutation) set.Set[key.NodePublic] {
		t.Helper()
		deltaRes, handled := nb.UpdateNetmapDelta(muts)
		if !handled {
			t.Fatal("UpdateNetmapDelta not handled")
		}
		return deltaRes.DiscoChanged
	}

	nk := key.NewNode().Public()
	d1 := newDisco()
	nb.SetNetMap(&netmap.NetworkMap{Peers: []tailcfg.NodeView{mkNode(nk, d1)}})

	// An upserted peer with a changed disco key needs a session reset.
	d2 := newDisco()
	if got := apply(netmap.NodeMutationUpsert{Node: mkNode(nk, d2)}); !got.Contains(nk) {
		t.Errorf("upsert(changed disco) discoChanged = %v; want %v", got, nk)
	}

	// An unchanged disco key does not.
	if got := apply(netmap.NodeMutationUpsert{Node: mkNode(nk, d2)}); len(got) != 0 {
		t.Errorf("upsert(same disco) discoChanged = %v; want none", got)
	}

	// A node key rotation replaces the WireGuard peer outright, so no
	// disco-based reset is reported.
	nk2 := key.NewNode().Public()
	if got := apply(netmap.NodeMutationUpsert{Node: mkNode(nk2, newDisco())}); len(got) != 0 {
		t.Errorf("upsert(rotated node key) discoChanged = %v; want none", got)
	}
}

// Tests that a per-field patch for a peer missing from nodeBackend (such as
// one filtered out by tailnet lock) doesn't stop the rest of the batch from
// being applied.
func TestNodeBackendDeltaUnknownPeer(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())
	mkNode := func(id tailcfg.NodeID) tailcfg.NodeView {
		return (&tailcfg.Node{ID: id, Key: key.NewNode().Public(), HomeDERP: 1}).View()
	}
	nb.SetNetMap(&netmap.NetworkMap{Peers: []tailcfg.NodeView{mkNode(1), mkNode(3)}})

	muts, ok := netmap.MutationsFromMapResponse(&tailcfg.MapResponse{
		PeersChangedPatch: []*tailcfg.PeerChange{
			{NodeID: 1, DERPRegion: 2},
			{NodeID: 2, DERPRegion: 2},
			{NodeID: 3, DERPRegion: 2},
		},
	}, time.Now())
	if !ok {
		t.Fatal("MutationsFromMapResponse failed")
	}
	if _, handled := nb.UpdateNetmapDelta(muts); !handled {
		t.Fatal("UpdateNetmapDelta not handled")
	}
	for _, id := range []tailcfg.NodeID{1, 3} {
		n, ok := nb.NodeByID(id)
		if !ok {
			t.Fatalf("peer %d missing", id)
		}
		if got := n.HomeDERP(); got != 2 {
			t.Errorf("peer %d HomeDERP = %d; want 2", id, got)
		}
	}
	if _, ok := nb.NodeByID(2); ok {
		t.Error("patch for unknown peer 2 added it")
	}
}

func TestNodeBackendHandshakeChanged(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())

	nk := key.NewNode().Public()
	dk := key.NewDisco().Public()
	mkNetMap := func(hybrid bool, remoteDisabled bool) *netmap.NetworkMap {
		cap := 100
		if hybrid {
			cap = 152 // first capver to support hybrid handshakes
		}
		var disable tailcfg.NodeCapMap
		if remoteDisabled {
			disable = tailcfg.NodeCapMap{
				nodecap.DisableHybridHandshakes: nil,
			}
		}

		n := &tailcfg.Node{
			ID:       1,
			Key:      nk,
			DiscoKey: dk,
			HomeDERP: 1,
			Cap:      tailcfg.CapabilityVersion(cap),
			CapMap:   disable,
		}
		return &netmap.NetworkMap{Peers: []tailcfg.NodeView{n.View()}}
	}
	empty := &netmap.NetworkMap{}

	tests := []struct {
		name       string
		before     *netmap.NetworkMap
		after      *netmap.NetworkMap
		wantChange bool
	}{
		{"add classical peer", empty, mkNetMap(false, false), false},
		{"delete classical peer", mkNetMap(false, false), empty, false},
		{"add hybrid peer", empty, mkNetMap(true, false), false},
		{"delete hybrid peer", mkNetMap(true, false), empty, false},
		{"classical to hybrid", mkNetMap(false, false), mkNetMap(true, false), true},
		{"hybrid to classical", mkNetMap(true, false), mkNetMap(false, false), true},
		{"disable classical peer", mkNetMap(false, false), mkNetMap(false, true), false},
		{"enable classical peer", mkNetMap(false, true), mkNetMap(false, false), false},
		{"disable hybrid peer", mkNetMap(true, false), mkNetMap(true, true), true},
		{"enable hybrid peer", mkNetMap(true, true), mkNetMap(true, false), true},
		{"classical to disabled hybrid", mkNetMap(false, false), mkNetMap(true, true), false},
		{"disabled hybrid to classical", mkNetMap(true, true), mkNetMap(false, false), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nb.SetNetMap(tt.before)
			got := nb.SetNetMap(tt.after)
			if tt.wantChange {
				if len(got.HandshakeTypeChanged) != 1 || !got.HandshakeTypeChanged.Contains(nk) {
					t.Errorf("SetNetMap(%v) HandshakeTypeChanged = %v, want %v", tt.name, got.HandshakeTypeChanged, nk)
				}
			} else {
				if len(got.HandshakeTypeChanged) != 0 {
					t.Errorf("SetNetMap(%v) HandshakeTypeChanged = %v, want none", tt.name, got.HandshakeTypeChanged)
				}
			}
		})
	}
}

func TestNodeBackendHandshakeChangedDelta(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())

	nk := key.NewNode().Public()
	dk := key.NewDisco().Public()
	mkNode := func(hybrid bool, remoteDisabled bool) tailcfg.NodeView {
		cap := 100
		if hybrid {
			cap = 152 // first capver to support hybrid handshakes
		}
		var disable tailcfg.NodeCapMap
		if remoteDisabled {
			disable = tailcfg.NodeCapMap{
				nodecap.DisableHybridHandshakes: nil,
			}
		}

		return (&tailcfg.Node{
			ID:       1,
			Key:      nk,
			DiscoKey: dk,
			HomeDERP: 1,
			Cap:      tailcfg.CapabilityVersion(cap),
			CapMap:   disable,
		}).View()
	}
	upsert := func(hybrid bool, remoteDisabled bool) netmap.NodeMutationUpsert {
		return netmap.NodeMutationUpsert{Node: mkNode(hybrid, remoteDisabled)}
	}
	rm := netmap.MakeNodeMutationRemove(1)

	mkNetmap := func(hybrid bool, remoteDisabled bool) *netmap.NetworkMap {
		return &netmap.NetworkMap{Peers: []tailcfg.NodeView{mkNode(hybrid, remoteDisabled)}}
	}
	empty := &netmap.NetworkMap{}

	tests := []struct {
		name       string
		before     *netmap.NetworkMap
		after      netmap.NodeMutation
		wantChange bool
	}{
		{"add classical peer", empty, upsert(false, false), false},
		{"add hybrid peer", empty, upsert(true, false), false},
		{"delete classical peer", mkNetmap(false, false), rm, false},
		{"delete hybrid peer", mkNetmap(true, false), rm, false},
		{"classical to hybrid", mkNetmap(false, false), upsert(true, false), true},
		{"hybrid to classical", mkNetmap(true, false), upsert(false, false), true},
		{"disable classical", mkNetmap(false, false), upsert(false, true), false},
		{"enable classical", mkNetmap(false, true), upsert(false, false), false},
		{"disable hybrid", mkNetmap(true, false), upsert(true, true), true},
		{"enable hybrid", mkNetmap(true, true), upsert(true, false), true},
		{"classical to disabled hybrid", mkNetmap(false, false), upsert(true, true), false},
		{"disabled hybrid to classical", mkNetmap(true, true), upsert(false, false), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nb.SetNetMap(tt.before)
			got, handled := nb.UpdateNetmapDelta([]netmap.NodeMutation{tt.after})
			if !handled {
				t.Fatal("UpdateNetmapDelta not handled")
			}
			if tt.wantChange {
				if len(got.HandshakeTypeChanged) != 1 || !got.HandshakeTypeChanged.Contains(nk) {
					t.Errorf("UpdateNetmapDelta(%v) HandshakeTypeChanged = %v, want %v", tt.name, got.HandshakeTypeChanged, nk)
				}
			} else {
				if len(got.HandshakeTypeChanged) != 0 {
					t.Errorf("UpdateNetmapDelta(%v) HandshakeTypeChanged = %v, want none", tt.name, got.HandshakeTypeChanged)
				}
			}
		})
	}
}

func TestNodeBackendRouteManagerExtras(t *testing.T) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())

	n := &tailcfg.Node{
		ID:       1,
		Key:      key.NewNode().Public(),
		HomeDERP: 1,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.1/32"),
		},
	}
	n.AllowedIPs = n.Addresses
	p1 := n.View()
	n2 := &tailcfg.Node{
		ID:       2,
		Key:      key.NewNode().Public(),
		HomeDERP: 1,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.2/32"),
		},
		UnsignedPeerAPIOnly: true,
	}
	n2.AllowedIPs = n2.Addresses
	p2 := n2.View()

	nb.SetNetMap(&netmap.NetworkMap{Peers: []tailcfg.NodeView{p1, p2}})

	transitIPForNode := func(id tailcfg.NodeID) netip.Prefix {
		return netip.MustParsePrefix(fmt.Sprintf("fe80::%x/128", uint16(id)))
	}

	extrasFor := func(forIDs ...tailcfg.NodeID) func(iter.Seq[tailcfg.NodeID]) map[tailcfg.NodeID][]netip.Prefix {
		return func(peers iter.Seq[tailcfg.NodeID]) map[tailcfg.NodeID][]netip.Prefix {
			var extras map[tailcfg.NodeID][]netip.Prefix
			for id := range peers {
				if slices.Contains(forIDs, id) {
					mak.Set(&extras, id, []netip.Prefix{transitIPForNode(id)})
				}
			}
			return extras
		}
	}

	p1Transit := transitIPForNode(p1.ID())
	p2Transit := transitIPForNode(p2.ID())

	// Installing extras reports the peer's allowed prefixes as
	// changed and adds the transit IP to the outbound table.
	changed := nb.updateRouteManagerExtras(extrasFor(p1.ID()))
	if len(changed) != 1 || !slices.Contains(changed[p1.Key()], p1Transit) {
		t.Errorf("updateRouteManagerExtras changed = %v; want %v including %v", changed, p1.Key(), p1Transit)
	}
	if pr, ok := nb.routeMgr.Outbound().Lookup(p1Transit.Addr()); !ok || pr.Key != p1.Key() {
		t.Errorf("Outbound lookup %v = %v, %v; want %v", p1Transit.Addr(), pr, ok, p1.Key())
	}
	if nb.routeMgr.OSRoutes().Get(p1Transit) {
		t.Errorf("OSRoutes contains %v; extras must not reach the OS route set", p1Transit)
	}

	// An unchanged hook result is a no-op.
	if changed := nb.updateRouteManagerExtras(extrasFor(p1.ID())); changed != nil {
		t.Errorf("unchanged extras reported changes: %v", changed)
	}

	// If a hook no longer returns extra allowed IPs for a node, then those
	// extra IPs are removed.
	changed = nb.updateRouteManagerExtras(extrasFor())
	if len(changed) != 1 {
		t.Errorf("clearing extras changed = %v; want just %v", changed, p1.Key())
	}
	if _, ok := nb.routeMgr.Outbound().Lookup(p1Transit.Addr()); ok {
		t.Errorf("Outbound still routes %v after extras cleared", p1Transit.Addr())
	}

	// If a hook returns extra allowed IPs for a node which isn't approved by
	// TKA, those IPs are dropped, but any IPs for an approved node are kept.
	changed = nb.updateRouteManagerExtras(extrasFor(p1.ID(), p2.ID()))
	if len(changed) != 1 {
		t.Errorf("updateRouteManagerExtras changed = %v; want %v including %v and excluding %v", changed, p1.Key(), p1Transit, p2Transit)
	}
	if _, ok := nb.routeMgr.Outbound().Lookup(p1Transit.Addr()); !ok {
		t.Errorf("Outbound doesn't route %v after it was added", p1Transit.Addr())
	}
	if _, ok := nb.routeMgr.Outbound().Lookup(p2Transit.Addr()); ok {
		t.Errorf("Outbound routes %v even though TKA prohibits it", p2Transit.Addr())
	}
}

// Tests the live MagicDNS lookup methods backing
// [resolver.MagicDNSHosts]: forward, reverse, and subdomain-cap
// lookups must serve from the node indexes and stay correct across
// netmap deltas without any full Hosts map rebuild.
func TestNodeBackendMagicDNSHosts(t *testing.T) {
	t.Run("MagicDNS-enabled", func(t *testing.T) { testNodeBackendMagicDNSHosts(t, true) })
	t.Run("MagicDNS-disabled", func(t *testing.T) { testNodeBackendMagicDNSHosts(t, false) })
}

func testNodeBackendMagicDNSHosts(t *testing.T, magicDNSEnabled bool) {
	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())

	self := &tailcfg.Node{
		ID:        1,
		Name:      "self.example.ts.net.",
		Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
	}
	p1 := &tailcfg.Node{
		ID:   2,
		Key:  key.NewNode().Public(),
		Name: "p1.example.ts.net.",
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.2/32"),
			netip.MustParsePrefix("fd7a:115c:a1e0::2/128"),
		},
		CapMap: tailcfg.NodeCapMap{nodecap.DNSSubdomainResolve: nil},
	}
	nb.SetNetMap(&netmap.NetworkMap{
		SelfNode: self.View(),
		Peers:    []tailcfg.NodeView{p1.View()},
		DNS:      tailcfg.DNSConfig{Proxied: magicDNSEnabled},
	})

	wantHost := func(fqdn dnsname.FQDN, want ...netip.Addr) {
		t.Helper()
		ips, ok := nb.magicDNSHostAddrs(fqdn)
		if len(want) == 0 {
			if ok {
				t.Errorf("magicDNSHostAddrs(%q) = %v; want no match", fqdn, ips)
			}
			return
		}
		if !ok || !slices.Equal(ips, want) {
			t.Errorf("magicDNSHostAddrs(%q) = %v, %v; want %v", fqdn, ips, ok, want)
		}
	}

	// The self node has IPv4, so the peer's IPv6 address is
	// filtered out (issue 1152).
	wantHost("p1.example.ts.net.", netip.MustParseAddr("100.64.0.2"))
	wantHost("self.example.ts.net.", netip.MustParseAddr("100.64.0.1"))
	wantHost("unknown.example.ts.net.")

	// Single-label FQDNs are not tailnet names, whether or not
	// MagicDNS is enabled.
	wantHost("p1.")
	if nb.magicDNSSubdomainHost("p1.") {
		t.Errorf("magicDNSSubdomainHost(%q) = true; want false", "p1.")
	}
	wantHost("self.")
	if nb.magicDNSSubdomainHost("self.") {
		t.Errorf("magicDNSSubdomainHost(%q) = true; want false", "self.")
	}
	// But in-process dials (tsdial's UserDial) still resolve short names.
	if nid, ok := nb.NodeByName("p1"); !ok || nid != p1.ID {
		t.Errorf("NodeByName(%q) = %v, %v; want %v", "p1", nid, ok, p1.ID)
	}

	if fqdn, ok := nb.magicDNSPTR(netip.MustParseAddr("100.64.0.2")); !ok || fqdn != "p1.example.ts.net." {
		t.Errorf("magicDNSPTR(100.64.0.2) = %q, %v; want p1's name", fqdn, ok)
	}
	if got, want := nb.magicDNSSubdomainHost("p1.example.ts.net."), true; got != want {
		t.Errorf("magicDNSSubdomainHost(p1) = %v; want %v", got, want)
	}
	if got, want := nb.magicDNSSubdomainHost("self.example.ts.net."), false; got != want {
		t.Errorf("magicDNSSubdomainHost(self) = %v; want %v", got, want)
	}

	// Removing the peer via a delta drops its records.
	if _, handled := nb.UpdateNetmapDelta([]netmap.NodeMutation{netmap.MakeNodeMutationRemove(2)}); !handled {
		t.Fatal("UpdateNetmapDelta not handled")
	}
	wantHost("p1.example.ts.net.")
	if fqdn, ok := nb.magicDNSPTR(netip.MustParseAddr("100.64.0.2")); ok {
		t.Errorf("magicDNSPTR(100.64.0.2) after removal = %q; want no match", fqdn)
	}

	// Adding a peer via a delta serves it immediately.
	p3 := &tailcfg.Node{
		ID:        3,
		Key:       key.NewNode().Public(),
		Name:      "p3.example.ts.net.",
		Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.3/32")},
	}
	if _, handled := nb.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: p3.View()}}); !handled {
		t.Fatal("UpdateNetmapDelta not handled")
	}
	wantHost("p3.example.ts.net.", netip.MustParseAddr("100.64.0.3"))

	// Renaming a peer arrives as an upsert of the full node with a
	// new Name. The old name must stop resolving and the new one
	// must start (tailscale/corp#45631).
	p3renamed := p3.Clone()
	p3renamed.Name = "p3-renamed.example.ts.net."
	if _, handled := nb.UpdateNetmapDelta([]netmap.NodeMutation{netmap.NodeMutationUpsert{Node: p3renamed.View()}}); !handled {
		t.Fatal("UpdateNetmapDelta not handled")
	}
	wantHost("p3-renamed.example.ts.net.", netip.MustParseAddr("100.64.0.3"))
	wantHost("p3.example.ts.net.")
	if fqdn, ok := nb.magicDNSPTR(netip.MustParseAddr("100.64.0.3")); !ok || fqdn != "p3-renamed.example.ts.net." {
		t.Errorf("magicDNSPTR(100.64.0.3) after rename = %q, %v; want p3's new name", fqdn, ok)
	}
}

// TestNodeBackendIndexReuseEviction exercises netmap delta orderings in
// which one peer's address, name, or key index entry is claimed by a
// second peer before the first peer's entries are evicted. The eviction
// must keep the second peer's entries, or lookups by IP (WhoIs, and thus
// PeerAPI and App Connector DNS) would fail until the next full netmap,
// even though the peers map and the WireGuard config remain correct.
func TestNodeBackendIndexReuseEviction(t *testing.T) {
	addr := netip.MustParseAddr("100.64.0.1")
	mkPeer := func(id tailcfg.NodeID, a netip.Addr) tailcfg.NodeView {
		return (&tailcfg.Node{
			ID:        id,
			StableID:  tailcfg.StableNodeID(fmt.Sprintf("stable%d", id)),
			Key:       makeNodeKeyFromID(id),
			Name:      "runner.example.ts.net.",
			HomeDERP:  1,
			Addresses: []netip.Prefix{netip.PrefixFrom(a, a.BitLen())},
		}).View()
	}
	newBackend := func(t *testing.T, initial ...tailcfg.NodeView) *nodeBackend {
		nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), eventbus.New())
		nb.SetNetMap(&netmap.NetworkMap{Peers: initial})
		return nb
	}
	apply := func(t *testing.T, nb *nodeBackend, muts ...netmap.NodeMutation) {
		t.Helper()
		if _, handled := nb.UpdateNetmapDelta(muts); !handled {
			t.Fatal("UpdateNetmapDelta not handled")
		}
	}
	wantAddr := func(t *testing.T, nb *nodeBackend, a netip.Addr, want tailcfg.NodeID) {
		t.Helper()
		got, ok := nb.NodeByAddr(a)
		if want == 0 {
			if ok {
				t.Errorf("NodeByAddr(%v) = %v; want no match", a, got)
			}
			return
		}
		if !ok || got != want {
			t.Errorf("NodeByAddr(%v) = %v, %v; want %v", a, got, ok, want)
		}
	}

	t.Run("remove-after-reuse", func(t *testing.T) {
		// Peer 1 owns the address. Control reassigns it (and the
		// MagicDNS name) to new peer 2 in one delta batch and removes
		// peer 1 in a later batch, as happens with churning ephemeral
		// peers. The removal of peer 1 must not evict peer 2's claims.
		nb := newBackend(t, mkPeer(1, addr))
		apply(t, nb, netmap.NodeMutationUpsert{Node: mkPeer(2, addr)})
		apply(t, nb, netmap.MakeNodeMutationRemove(1))
		wantAddr(t, nb, addr, 2)
		if nid, ok := nb.NodeByName("runner.example.ts.net"); !ok || nid != 2 {
			t.Errorf("NodeByName = %v, %v; want 2", nid, ok)
		}
		if nid, ok := nb.NodeByKey(makeNodeKeyFromID(2)); !ok || nid != 2 {
			t.Errorf("NodeByKey(peer 2) = %v, %v; want 2", nid, ok)
		}
		if nid, ok := nb.NodeByKey(makeNodeKeyFromID(1)); ok {
			t.Errorf("NodeByKey(peer 1) = %v; want no match after removal", nid)
		}
		// Removing the current owner still evicts.
		apply(t, nb, netmap.MakeNodeMutationRemove(2))
		wantAddr(t, nb, addr, 0)
	})

	t.Run("single-response-sort-order", func(t *testing.T) {
		// Within one MapResponse, MutationsFromMapResponse sorts by
		// NodeID, which can order the upsert of the address's new
		// owner before the removal of its old owner.
		nb := newBackend(t, mkPeer(10, addr))
		muts, ok := netmap.MutationsFromMapResponse(&tailcfg.MapResponse{
			PeersRemoved: []tailcfg.NodeID{10},
			PeersChanged: []*tailcfg.Node{mkPeer(2, addr).AsStruct()},
		}, time.Unix(123, 0))
		if !ok {
			t.Fatal("MutationsFromMapResponse failed")
		}
		apply(t, nb, muts...)
		wantAddr(t, nb, addr, 2)
	})

	t.Run("upsert-eviction", func(t *testing.T) {
		// Peer 2 claims peer 1's address. A later upsert of peer 1
		// with a new address evicts entries derived from peer 1's old
		// value, which must not include peer 2's claim.
		nb := newBackend(t, mkPeer(1, addr))
		apply(t, nb, netmap.NodeMutationUpsert{Node: mkPeer(2, addr)})
		addr2 := netip.MustParseAddr("100.64.0.9")
		apply(t, nb, netmap.NodeMutationUpsert{Node: mkPeer(1, addr2)})
		wantAddr(t, nb, addr, 2)
		wantAddr(t, nb, addr2, 1)
	})
}

func TestNodeBackendPublishesCollectServices(t *testing.T) {
	bus := eventbus.New()
	t.Cleanup(bus.Close)
	sub := eventbus.Subscribe[CollectServicesChanged](bus.Client("collectservicestest"))
	t.Cleanup(sub.Close)

	nb := newNodeBackend(t.Context(), tstest.WhileTestRunningLogger(t), bus)

	// want asserts that applying nm signals subscribers, and that the value
	// they will then read back is wantCollect. The signal carries no value, so
	// the pair is what matters: a signal without the state behind it would let
	// a subscriber read a value the netmap never set.
	want := func(t *testing.T, what string, nm *netmap.NetworkMap, wantCollect bool) {
		t.Helper()
		nb.SetNetMap(nm)
		select {
		case <-sub.Events():
		case <-time.After(10 * time.Second):
			t.Fatalf("timeout waiting for CollectServicesChanged after %s", what)
		}
		if got := nb.CollectServices(); got != wantCollect {
			t.Errorf("CollectServices() after %s = %v; want %v", what, got, wantCollect)
		}
	}

	want(t, "a netmap that collects services", &netmap.NetworkMap{CollectServices: true}, true)
	// Signalled for every netmap, including one that changed nothing, since a
	// subscriber has no payload to compare against.
	want(t, "an unchanged netmap", &netmap.NetworkMap{CollectServices: true}, true)
	want(t, "a netmap that stopped collecting", &netmap.NetworkMap{CollectServices: false}, false)
	// Clearing the netmap signals too, so a subscriber re-reads and stops
	// reporting services rather than keeping the logged-out node's answer.
	want(t, "a nil netmap", nil, false)
}

// TestShouldUploadServicesHookMayReadNodeBackend exercises the lock claim
// feature/portlist's ShouldUploadServices hook rests on: the hook is consulted
// by hostInfoWithServicesLocked with b.mu held and reads the node backend from
// there, which must not re-enter that lock.
//
// No test in feature/portlist can reach this; the hook only runs inside
// LocalBackend.
func TestShouldUploadServicesHookMayReadNodeBackend(t *testing.T) {
	b := newTestLocalBackend(t)

	var calls atomic.Int64
	b.extHost.Hooks().ShouldUploadServices.Set(func() bool {
		calls.Add(1)
		// Exactly what feature/portlist's hook does.
		return b.NodeBackend().CollectServices()
	})

	svc := []tailcfg.Service{{Proto: tailcfg.TCP, Port: 3300}}

	// hostInfoWithServices runs the b.mu-held path in a goroutine so that a
	// re-entrant hook shows up as a timeout rather than hanging the suite.
	hostInfoWithServices := func(t *testing.T) *tailcfg.Hostinfo {
		t.Helper()
		type result struct{ hi *tailcfg.Hostinfo }
		ch := make(chan result, 1)
		go func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.hostinfo = &tailcfg.Hostinfo{Services: slices.Clone(svc)}
			ch <- result{b.hostInfoWithServicesLocked()}
		}()
		select {
		case r := <-ch:
			return r.hi
		case <-time.After(30 * time.Second):
			t.Fatal("hostInfoWithServicesLocked did not return: the ShouldUploadServices hook re-entered b.mu")
			return nil
		}
	}

	// advertises reports whether the port this test advertises survived into
	// hi. It is not a length check: hostInfoWithServicesLocked strips the
	// portlist-sourced services and then appends the peerAPI meta-services, so
	// Services is non-empty even when nothing is being advertised.
	advertises := func(hi *tailcfg.Hostinfo) bool {
		return slices.ContainsFunc(hi.Services, func(s tailcfg.Service) bool {
			return s.Port == svc[0].Port && s.Proto == svc[0].Proto
		})
	}

	// With collection enabled the advertised port survives, which also proves
	// the hook was reached rather than skipped.
	b.currentNode().SetNetMap(&netmap.NetworkMap{CollectServices: true})
	before := calls.Load()
	if hi := hostInfoWithServices(t); !advertises(hi) {
		t.Errorf("Hostinfo.Services = %v with collection enabled; want it to carry port %d", hi.Services, svc[0].Port)
	}
	if got := calls.Load() - before; got == 0 {
		t.Fatal("the ShouldUploadServices hook was never called; the test did not reach its subject")
	}

	// With it disabled the advertised port is stripped, reading the live netmap
	// through the same b.mu-held path.
	b.currentNode().SetNetMap(&netmap.NetworkMap{CollectServices: false})
	if hi := hostInfoWithServices(t); advertises(hi) {
		t.Errorf("Hostinfo.Services = %v with collection disabled; want port %d gone", hi.Services, svc[0].Port)
	}
}
