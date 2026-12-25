// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	"tailscale.com/ipn/ipnlocal"
)

func TestHostRoutingSnapshotPublication(t *testing.T) {
	ip := netip.MustParsePrefix("100.64.0.1/32")
	first, second := &Network{}, &Network{}
	h := &hostNetwork{addresses: map[string]map[netip.Prefix]bool{"cached": {ip: true}}, addressLinks: map[string]int{"cached": 99}}
	input := hostRouteInput{network: first}
	finish := h.beginRoutingUpdate(input)
	if h.routeEpoch.Load()%2 == 0 {
		t.Fatal("ownership mutation was not marked in progress")
	}
	finish(true)
	published := h.routing.Load()
	if !h.routingStable(published, first) {
		t.Fatal("completed snapshot not published")
	}
	delete(h.addresses["cached"], ip)
	h.addressLinks["cached"] = 100
	if !published.addresses["cached"][ip] || published.links["cached"] != 99 {
		t.Fatal("published ownership aliases the mutable kernel ledger")
	}
	// Failure while repairing an identical ownership does not invalidate the
	// previous generation. Each DNS address still checks the actual kernel.
	h.beginRoutingUpdate(input)(false)
	if !h.routingStable(published, first) {
		t.Fatal("unchanged repair invalidated known ownership")
	}
	next := hostRouteInput{network: second}
	finish = h.beginRoutingUpdate(next)
	if h.routingStable(published, first) {
		t.Fatal("old ownership validated during mutation")
	}
	finish(false)
	if h.routingStable(published, first) {
		t.Fatal("partial ownership update revalidated stale data")
	}
	h.beginRoutingUpdate(next)(true)
	if !h.routingStable(h.routing.Load(), second) || h.routingStable(published, first) {
		t.Fatal("replacement generation not isolated from old readers")
	}
}

func TestHostRoutingRepairRequestsCoalesce(t *testing.T) {
	n := &Network{}
	h := &hostNetwork{routeWake: make(chan struct{}, 128)}
	requestMany := func() {
		var workers sync.WaitGroup
		for range 64 {
			workers.Go(func() { h.requestDNSRouting(n) })
		}
		workers.Wait()
	}
	requestMany()
	if len(h.routeWake) != 1 {
		t.Fatal("one generation requested multiple repairs", len(h.routeWake))
	}
	<-h.routeWake
	requestMany()
	if len(h.routeWake) != 0 {
		t.Fatal("failed generation requested another repair")
	}
	// A completed installation or a new preference permits another request.
	h.routing.Store(&hostRoutingState{})
	requestMany()
	if len(h.routeWake) != 1 {
		t.Fatal("new installed generation did not request one repair")
	}
	<-h.routeWake
	n.preferred.Store(&Server{})
	requestMany()
	if len(h.routeWake) != 1 {
		t.Fatal("changed preference did not request one repair")
	}
}

func TestHostRoutingPrimaryContinuity(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	control, _ := startControl(t)
	primary, _, _ := startServer(t, ctx, control, "home")
	n, err := NewNetwork(primary)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.42")
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	claim := networkPendingClaim{claim: ipnlocal.ProfileNetworkClaim{Routes: []netip.Prefix{prefix}}}
	for _, tt := range []struct {
		name                      string
		oldPending, newPending    []networkPendingClaim
		oldRoutes                 []netip.Prefix
		differentPrimary, writing bool
		want                      bool
	}{
		{name: "same-held-primary", want: true},
		{name: "old-active-claim", oldRoutes: []netip.Prefix{prefix}},
		{name: "old-pending-claim", oldPending: []networkPendingClaim{claim}},
		{name: "current-pending-claim", newPending: []networkPendingClaim{claim}},
		{name: "old-unknown", oldPending: []networkPendingClaim{{unknown: true}}},
		{name: "current-unknown", newPending: []networkPendingClaim{{unknown: true}}},
		{name: "different-primary", differentPrimary: true},
		{name: "write-in-progress", writing: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			old := &Network{members: n.members, pending: tt.oldPending}
			current := &Network{members: n.members, pending: tt.newPending}
			if tt.differentPrimary {
				old.members = []*networkMember{{server: &Server{}}}
			}
			state := &hostRoutingState{input: hostRouteInput{network: old, snapshots: []*ipnlocal.NetworkSnapshot{{Routes: tt.oldRoutes}}}}
			h := &hostNetwork{}
			if tt.writing {
				h.routeEpoch.Store(1)
			}
			if got := h.dnsRoutingStateValid(state, current, ip, 0); got != tt.want {
				t.Fatalf("valid=%v, want %v", got, tt.want)
			}
		})
	}
}

// Loading the manager from the saved selection must precede any manual connect,
// including a no-op connect of the primary during initial restoration.
func TestHostProfileConnectPreservesPendingSelection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, _ := startControl(t)
	primary, homeID, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.persistClaims(); err != nil {
		t.Fatal(err)
	}
	p.Close()
	before, err := primary.lb.ProfileNetworkConfig()
	if err != nil {
		t.Fatal(err)
	}
	h := &hostNetwork{primary: primary}
	h.network.store(mustHostNetwork(nil, primary))
	if err := h.connectProfile(ctx, homeID); err != nil {
		t.Fatal(err)
	}
	defer h.profiles.Close()
	after, err := primary.lb.ProfileNetworkConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) || !h.profiles.pending[workID] || len(h.network.load().pending) != 1 {
		t.Fatalf("manual connect replaced saved selection or claims: before=%+v after=%+v", before, after)
	}
}
