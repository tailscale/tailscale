// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"fmt"
	"net/netip"
	"testing"

	"tailscale.com/derp/derphttp"
	"tailscale.com/health"
	"tailscale.com/net/netcheck"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/eventbus/eventbustest"
)

func CheckDERPHeuristicTimes(t *testing.T) {
	if netcheck.PreferredDERPFrameTime <= frameReceiveRecordRate {
		t.Errorf("PreferredDERPFrameTime too low; should be at least frameReceiveRecordRate")
	}
}

func TestCloseOrReconnectDERPIfCurrentLocked(t *testing.T) {
	const regionID tailcfg.DERPRegionID = 1
	tests := []struct {
		name        string
		pingCurrent bool
		wantClosed  bool
	}{
		{name: "stale-client"},
		{name: "current-client", pingCurrent: true, wantClosed: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn(t.Logf)
			staleClient := new(derphttp.Client)
			currentClient := new(derphttp.Client)
			cancelCalled := false
			c.activeDerp = map[tailcfg.DERPRegionID]activeDerp{
				regionID: {
					c: currentClient,
					cancel: func() {
						cancelCalled = true
					},
				},
			}
			c.activeDerpCount.Store(1)
			pingClient := staleClient
			if tt.pingCurrent {
				pingClient = currentClient
			}

			c.mu.Lock()
			c.closeOrReconnectDERPIfCurrentLocked(regionID, pingClient, "test-ping-failure")
			ad, ok := c.activeDerp[regionID]
			c.mu.Unlock()

			if gotClosed := !ok; gotClosed != tt.wantClosed {
				t.Errorf("DERP connection closed = %v, want %v", gotClosed, tt.wantClosed)
			}
			if cancelCalled != tt.wantClosed {
				t.Errorf("cancel called = %v, want %v", cancelCalled, tt.wantClosed)
			}
			if ok && ad.c != currentClient {
				t.Errorf("active DERP client = %p, want %p", ad.c, currentClient)
			}
			wantDERPs := 1
			if tt.wantClosed {
				wantDERPs = 0
			}
			if got := c.DERPs(); got != wantDERPs {
				t.Errorf("DERPs() = %d, want %d", got, wantDERPs)
			}
		})
	}
}

func TestForceSetNearestDERP(t *testing.T) {
	derpMap := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			7: {
				RegionID:   7,
				RegionCode: "test",
				Nodes: []*tailcfg.DERPNode{
					{
						Name:     "7a",
						RegionID: 7,
						HostName: "derp7.test.unused",
						IPv4:     "127.0.0.1",
						IPv6:     "none",
					},
				},
			},
		},
	}

	// Force the real control health check so we can verify force=true bypasses it.
	tstest.Replace(t, &checkControlHealthDuringNearestDERPInTests, true)

	bus := eventbustest.NewBus(t)
	ht := health.NewTracker(bus)
	c := newConn(t.Logf)
	ec := bus.Client("magicsock.Conn.Test")
	c.eventClient = ec
	c.homeDERPChangedPub = eventbus.Publish[HomeDERPChanged](ec)
	c.eventBus = bus
	c.derpMap = derpMap
	c.health = ht

	ht.SetOutOfPollNetMap()

	tw := eventbustest.NewWatcher(t, bus)

	got := c.ForceSetNearestDERP(7)
	if got != 7 {
		t.Fatalf("ForceSetNearestDERP(7) = %d, want 7", got)
	}
	if c.myDerp != 7 {
		t.Errorf("c.myDerp = %d after ForceSetNearestDERP, want 7", c.myDerp)
	}

	if err := eventbustest.Expect(tw, func(e HomeDERPChanged) error {
		if e.Old != 0 || e.New != 7 {
			return fmt.Errorf("got HomeDERPChanged{Old:%d, New:%d}, want {Old:0, New:7}", e.Old, e.New)
		}
		return nil
	}); err != nil {
		t.Errorf("expected HomeDERPChanged event: %v", err)
	}
}

func TestSetDERPMapDoReStun(t *testing.T) {
	derpMap1 := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				RegionID:   1,
				RegionCode: "cph",
				Nodes: []*tailcfg.DERPNode{
					{Name: "1a", RegionID: 1, HostName: "cph.test.unused", IPv4: "127.0.0.1", IPv6: "none"},
				},
			},
		},
	}
	derpMap2 := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			2: {
				RegionID:   2,
				RegionCode: "inc",
				Nodes: []*tailcfg.DERPNode{
					{Name: "2a", RegionID: 2, HostName: "inc.test.unused", IPv4: "127.0.0.1", IPv6: "none"},
				},
			},
		},
	}

	var reSTUNCalls int
	tstest.Replace(t, &reSTUNHookForTests, func(_ string) {
		reSTUNCalls++
	})

	bus := eventbustest.NewBus(t)
	ht := health.NewTracker(bus)
	// Use WhileTestRunningLogger so the goroutine spawned by setDERPMap
	// (which calls ReSTUN, which logs) doesn't race with test cleanup.
	c := newConn(tstest.WhileTestRunningLogger(t))
	ec := bus.Client("magicsock.Conn.Test")
	c.eventClient = ec
	c.homeDERPChangedPub = eventbus.Publish[HomeDERPChanged](ec)
	c.eventBus = bus
	c.health = ht
	// With a zero private key and everHadKey=true, ReSTUN returns early without
	// spawning updateEndpoints.
	c.everHadKey = true

	// SetDERPMapWithoutReSTUN should not trigger a ReSTUN.
	c.SetDERPMapWithoutReSTUN(derpMap1)
	if reSTUNCalls != 0 {
		t.Errorf("SetDERPMapWithoutReSTUN: got %d ReSTUN calls, want 0", reSTUNCalls)
	}

	// SetDERPMap should trigger a ReSTUN.
	c.SetDERPMap(derpMap2)
	if reSTUNCalls != 1 {
		t.Errorf("SetDERPMap: got %d ReSTUN calls, want 1", reSTUNCalls)
	}
}

func TestIsIfAddr(t *testing.T) {
	ifIPs := []netip.Prefix{
		netip.MustParsePrefix("192.168.2.154/24"),
		netip.MustParsePrefix("fe80::494b:e19:45ce:5b07/64"),
	}
	tests := []struct {
		name string
		ip   string
		want bool
	}{
		{"current IPv4 address", "192.168.2.154", true},
		{"old address in the same subnet", "192.168.2.180", false},
		{"current IPv6 address", "fe80::494b:e19:45ce:5b07", true},
		{"other IPv6 address in the prefix", "fe80::1", false},
		{"unrelated address", "10.0.0.1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isIfAddr(ifIPs, netip.MustParseAddr(tt.ip)); got != tt.want {
				t.Errorf("isIfAddr(%v) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}
