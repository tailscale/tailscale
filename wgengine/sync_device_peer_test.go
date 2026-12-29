// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package wgengine

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"tailscale.com/health"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstest/largetailnet"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine/wgcfg"
)

func newSyncPeerTestEngine(t testing.TB) *userspaceEngine {
	t.Helper()
	bus := eventbustest.NewBus(t)
	engine, err := NewFakeUserspaceEngine(logger.Discard, health.NewTracker(bus), new(usermetric.Registry), bus)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	return engine.(*userspaceEngine)
}

func TestSyncDevicePeerLifecycle(t *testing.T) {
	e := newSyncPeerTestEngine(t)
	dev := e.wgdev.(*deviceBackend)
	k := key.NewNode().Public()
	e.SyncDevicePeer(k) // No callback installed yet.
	oldIP := netip.MustParsePrefix("100.64.0.1/32")
	newIP := netip.MustParsePrefix("100.64.0.2/32")
	// The real lookup callback resolves its endpoint through magicsock.
	// Backend startup installs the magicsock peer before syncing WireGuard.
	node := largetailnet.MakePeer(2, largetailnet.SelfUserID)
	node.Key = k
	node.Addresses = []netip.Prefix{oldIP}
	node.AllowedIPs = []netip.Prefix{oldIP}
	e.magicConn.SetNetworkMap(largetailnet.MakePeer(1, largetailnet.SelfUserID).View(), []tailcfg.NodeView{node.View()})
	conf := wgcfg.PeerConfig{AllowedIPs: []netip.Prefix{oldIP}}
	present, calls := true, 0
	e.SetPeerConfigFunc(func(got key.NodePublic) (wgcfg.PeerConfig, bool) {
		if got != k {
			return wgcfg.PeerConfig{}, false
		}
		calls++
		return conf, present
	})
	e.SyncDevicePeer(k)
	if calls != 0 {
		t.Fatalf("inactive sync resolved config %d times", calls)
	}
	if _, ok := dev.LookupActivePeer(k.Raw32()); ok {
		t.Fatal("sync created an inactive peer")
	}
	// A change before lazy creation must be observed by the live callback.
	conf.AllowedIPs = []netip.Prefix{newIP}
	e.SyncDevicePeer(k)
	if dev.LookupPeer(k.Raw32()) == nil {
		t.Fatal("lazy creation failed")
	}
	check := func(wantIP netip.Prefix, rejectIP netip.Prefix, hybrid bool) {
		t.Helper()
		got, err := dev.IpcGet()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(got, "allowed_ip="+wantIP.String()) || strings.Contains(got, "allowed_ip="+rejectIP.String()) {
			t.Fatal("device routes do not match current config")
		}
		if strings.Contains(got, "hybrid=true") != hybrid {
			t.Fatal("device hybrid setting does not match config")
		}
		if !strings.Contains(got, fmt.Sprintf("preshared_key=%x", conf.PresharedKey)) {
			t.Fatal("device preshared key does not match config")
		}
	}
	check(newIP, oldIP, false)
	conf.AllowedIPs = []netip.Prefix{oldIP}
	conf.PresharedKey[0] = 7
	conf.Hybrid = true
	before := calls
	e.SyncDevicePeer(k)
	if calls != before+1 {
		t.Fatal("active sync did not resolve current config exactly once")
	}
	check(oldIP, newIP, true)
	// Unknown/unroutable peers must still be removed and not lazily recreated.
	present = false
	e.SyncDevicePeer(k)
	if _, ok := dev.LookupActivePeer(k.Raw32()); ok {
		t.Fatal("removed peer remains active")
	}
	if dev.LookupPeer(k.Raw32()) != nil {
		t.Fatal("removed peer was lazily recreated")
	}
	before = calls
	e.SyncDevicePeer(k)
	if calls != before {
		t.Fatal("absent peer removal resolved config")
	}
	// A later re-add still uses the live callback, without sync creating peers.
	present = true
	e.SyncDevicePeer(k)
	if dev.LookupPeer(k.Raw32()) == nil {
		t.Fatal("re-added peer could not be created")
	}
	check(oldIP, newIP, true)
}

func TestSyncDevicePeerInactiveNoAllocs(t *testing.T) {
	e := newSyncPeerTestEngine(t)
	k := key.NewNode().Public()
	e.SetPeerConfigFunc(func(key.NodePublic) (wgcfg.PeerConfig, bool) {
		t.Error("config resolved for an inactive peer")
		return wgcfg.PeerConfig{}, false
	})
	if err := tstest.MinAllocsPerRun(t, 0, func() {
		e.SyncDevicePeer(k)
	}); err != nil {
		t.Error(err)
	}
}
