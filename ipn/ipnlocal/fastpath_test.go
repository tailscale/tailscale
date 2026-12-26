// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"iter"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/net/fastpath"
	"tailscale.com/net/fastpath/fastpathtest"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/types/persist"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/wgengine"
)

// fastPathCheckEngine reports syncs of peers that happen while the flow is fast.
type fastPathCheckEngine struct {
	wgengine.Engine
	t     *testing.T
	fp    *fastpathtest.Core
	syncs int
}

func (e *fastPathCheckEngine) SyncDevicePeer(k key.NodePublic) {
	if e.fp.Fast("flow") {
		e.t.Error("a peer is synced while a flow of the old policy is still fast")
	}
	e.syncs++
	e.Engine.SyncDevicePeer(k)
}

// TestFastPathBumps checks that no learned flow survives a change of the state
// that LocalBackend's per-packet callbacks read, and that it is gone before the
// first peer is synced.
func TestFastPathBumps(t *testing.T) {
	fp := fastpathtest.New()
	sys := tsd.NewSystemWithBus(eventbustest.NewBus(t))
	eng, err := wgengine.NewUserspaceEngine(logger.Discard, wgengine.Config{
		SetSubsystem:  sys.Set,
		HealthTracker: sys.HealthTracker.Get(),
		Metrics:       sys.UserMetricsRegistry(),
		EventBus:      sys.Bus.Get(),
		FastPath:      fp,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	checkEng := &fastPathCheckEngine{Engine: eng, t: t, fp: fp}
	sys.Set(checkEng)
	b := newTestLocalBackendWithSys(t, sys)
	fp.SetBlock(fastpath.NoKey, false)

	peer := func(id tailcfg.NodeID, addr string, k key.NodePublic) tailcfg.NodeView {
		pfx := netip.MustParsePrefix(addr)
		return (&tailcfg.Node{
			ID:         id,
			StableID:   tailcfg.StableNodeID(addr),
			Key:        k,
			DiscoKey:   key.NewDisco().Public(),
			Addresses:  []netip.Prefix{pfx},
			AllowedIPs: []netip.Prefix{pfx, netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
			HomeDERP:   1,
			Hostinfo:   (&tailcfg.Hostinfo{}).View(),
		}).View()
	}
	key1, key2 := key.NewNode().Public(), key.NewNode().Public()
	selfKey := key.NewNode()
	nm := &netmap.NetworkMap{
		NodeKey: selfKey.Public(),
		SelfNode: (&tailcfg.Node{
			ID:        100,
			Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.100/32")},
		}).View(),
		Peers: []tailcfg.NodeView{peer(1, "100.64.0.1/32", key1)},
	}
	locked := func(f func()) func() {
		return func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			f()
		}
	}
	delta := func(want bool, muts ...netmap.NodeMutation) func() {
		return func() {
			if got := b.UpdateNetmapDelta(muts); got != want {
				t.Errorf("UpdateNetmapDelta = %v, want %v", got, want)
			}
		}
	}

	online, lastSeen := true, time.Unix(1, 0)
	harmless, ok := netmap.NodeMutationsFromPatch(&tailcfg.PeerChange{
		NodeID:     1,
		DERPRegion: 2,
		Endpoints:  []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1")},
		Online:     &online,
		LastSeen:   &lastSeen,
	})
	if !ok || len(harmless) != 4 {
		t.Fatalf("NodeMutationsFromPatch = %v, %v", harmless, ok)
	}

	// The hook runs between the two route manager commits of authReconfig, so this
	// flow must be removed by the bump after the second one.
	learnedInHook := false
	b.extHost.hooks.ExtraWireGuardAllowedIPs.Set(func(iter.Seq[tailcfg.NodeID]) map[tailcfg.NodeID][]netip.Prefix {
		learnedInHook = fp.Learn(fp.Gen(), "flow")
		return map[tailcfg.NodeID][]netip.Prefix{1: {netip.MustParsePrefix("169.254.0.1/32")}}
	})

	tests := []struct {
		name string
		do   func()
		keep bool // the flow stays fast
	}{
		{name: "delta without a netmap", do: delta(false, netmap.NodeMutationUpsert{Node: peer(2, "100.64.0.2/32", key2)})},
		{name: "SetNetMap", do: locked(func() { b.setNetMapLocked(nm) })},
		{name: "delta upsert", do: delta(true, netmap.NodeMutationUpsert{Node: peer(2, "100.64.0.2/32", key2)})},
		{name: "delta move of an address", do: delta(true, netmap.NodeMutationUpsert{Node: peer(2, "100.64.0.3/32", key2)})},
		{name: "harmless delta", do: delta(true, harmless...), keep: true},
		{name: "delta remove after a harmless one", do: delta(true, append(harmless, netmap.MakeNodeMutationRemove(2))...)},
		{name: "authReconfig", do: func() {
			prefs := ipn.NewPrefs()
			prefs.WantRunning = true
			prefs.ExitNodeID = "100.64.0.1/32"
			prefs.Persist = &persist.Persist{PrivateNodeKey: selfKey}
			if err := b.pm.SetPrefs(prefs.View(), ipn.NetworkProfile{}); err != nil {
				t.Fatal(err)
			}
			b.authReconfig()
			if !learnedInHook || fp.Fast("flow") {
				t.Errorf("learned in hook = %v, still fast = %v", learnedInHook, fp.Fast("flow"))
			}
		}},
		{name: "setTCPPortsIntercepted", do: func() { b.setTCPPortsIntercepted([]uint16{80}) }},
		{name: "setAtomicValuesFromPrefsLocked", do: locked(func() {
			b.setAtomicValuesFromPrefsLocked((&ipn.Prefs{AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("fd7a:115c:a1e0:b1a:0:7::/96")}}).View())
		})},
		{name: "setVIPServicesTCPPortsInterceptedLocked", do: locked(func() { b.setVIPServicesTCPPortsInterceptedLocked(nil) })},
		{name: "closePeerAPIListenersLocked", do: locked(b.closePeerAPIListenersLocked)},
		{name: "resetForProfileChangeLocked", do: locked(func() {
			if err := b.resetForProfileChangeLocked(); err != nil {
				t.Error(err)
			}
		})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !fp.Learn(fp.Gen(), "flow") {
				t.Fatal("not learned")
			}
			tt.do()
			if got := fp.Fast("flow"); got != tt.keep {
				t.Errorf("flow is fast = %v, want %v", got, tt.keep)
			}
		})
	}
	if checkEng.syncs == 0 {
		t.Error("no peer was synced, the order was not tested")
	}
}
