// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package wgengine

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"go4.org/mem"
	"tailscale.com/net/tstun"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/wgcfg"
	"tailscale.com/wgengine/wglog"
)

func TestDeviceBackendIdlePeers(t *testing.T) {
	b := newDeviceBackend(tstun.NewFake(), conn.NewDefaultBind(), logger.Discard, device.NewLogger(device.LogLevelSilent, ""))
	defer b.Close()
	if err := b.Up(); err != nil {
		t.Fatal(err)
	}
	conf := wgcfg.PeerConfig{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}
	lookups := 0
	b.SetPeerConfigFunc(func(key.NodePublic) (wgcfg.PeerConfig, bool) {
		lookups++
		return conf, true
	})
	for i := range 10_000 {
		var raw [32]byte
		binary.LittleEndian.PutUint64(raw[:], uint64(i+1))
		k := key.NodePublicFromRaw32(mem.B(raw[:]))
		b.SyncPeer(k, func(key.NodePublic) (wgcfg.PeerConfig, bool) { return conf, true })
		b.ScheduleHandshakeOnUserSend(k)
		if p, ok := b.PeerByKey(k); ok || p.IsValid() {
			t.Fatal("sync, handshake marking or status lookup activated an idle peer")
		}
	}
	if keys := b.ActivePeerKeys(); len(keys) != 0 {
		t.Fatalf("active peers = %d, want 0", len(keys))
	}
	if lookups != 0 {
		t.Fatalf("config lookups = %d, want 0", lookups)
	}
	b.Close()
	select {
	case <-b.Wait():
	default:
		t.Fatal("Close returned before Wait closed")
	}
}

func TestDeviceBackendSyncActivePeer(t *testing.T) {
	b := newDeviceBackend(tstun.NewFake(), conn.NewDefaultBind(), logger.Discard, device.NewLogger(device.LogLevelSilent, ""))
	defer b.Close()
	k := key.NewNode().Public()
	if _, err := b.Device.NewPeer(k.Raw32()); err != nil {
		t.Fatal(err)
	}
	conf := wgcfg.PeerConfig{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}
	conf.PresharedKey[0] = 42
	b.SyncPeer(k, func(key.NodePublic) (wgcfg.PeerConfig, bool) { return conf, true })
	uapi, err := b.Device.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(uapi, "allowed_ip=100.64.0.1/32\n") || !strings.Contains(uapi, "preshared_key=2a"+strings.Repeat("00", 31)+"\n") {
		t.Fatalf("sync did not apply source policy and PSK:\n%s", uapi)
	}
	if p, ok := b.PeerByKey(k); !ok || !p.IsValid() {
		t.Fatal("missing active peer")
	}
	if keys := b.ActivePeerKeys(); len(keys) != 1 || keys[0] != k {
		t.Fatalf("active peer keys = %v, want [%v]", keys, k)
	}
	conf.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}
	b.SyncPeer(k, func(key.NodePublic) (wgcfg.PeerConfig, bool) { return conf, true })
	uapi, err = b.Device.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(uapi, "allowed_ip=100.64.0.1/32\n") || !strings.Contains(uapi, "allowed_ip=100.64.0.2/32\n") {
		t.Fatalf("sync did not replace source policy:\n%s", uapi)
	}
	b.SyncPeer(k, func(key.NodePublic) (wgcfg.PeerConfig, bool) { return wgcfg.PeerConfig{}, false })
	if _, ok := b.PeerByKey(k); ok || len(b.ActivePeerKeys()) != 0 {
		t.Fatal("removed peer still appears in status")
	}
}

// Embedding the interface makes unexpected calls fail rather than silently
// acting as a device. These tests exercise engine delegation independently of
// the legacy implementation.
type recordingWireGuardBackend struct {
	wireGuardBackend
	configSource func(key.NodePublic) (wgcfg.PeerConfig, bool)
	syncedKey    key.NodePublic
	syncedConfig wgcfg.PeerConfig
	exists       bool
	markedKey    key.NodePublic
}

func (b *recordingWireGuardBackend) SetPeerConfigFunc(fn func(key.NodePublic) (wgcfg.PeerConfig, bool)) {
	b.configSource = fn
}
func (b *recordingWireGuardBackend) SyncPeer(k key.NodePublic, lookup func(key.NodePublic) (wgcfg.PeerConfig, bool)) {
	conf, exists := lookup(k)
	b.syncedKey, b.syncedConfig, b.exists = k, conf, exists
}
func (b *recordingWireGuardBackend) ScheduleHandshakeOnUserSend(k key.NodePublic) {
	b.markedKey = k
}

func TestEngineBackendLivePeerConfig(t *testing.T) {
	b := new(recordingWireGuardBackend)
	e := &userspaceEngine{wgdev: b, wgLogger: wglog.NewLogger(logger.Discard, nil)}
	k := key.NewNode().Public()
	conf := wgcfg.PeerConfig{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}
	exists := true
	e.SetPeerConfigFunc(func(got key.NodePublic) (wgcfg.PeerConfig, bool) {
		if got != k {
			t.Fatalf("lookup key = %v, want %v", got, k)
		}
		return conf, exists
	})
	if b.configSource == nil {
		t.Fatal("backend did not receive live config source")
	}
	e.SyncDevicePeer(k)
	if b.syncedKey != k || !b.exists || b.syncedConfig.AllowedIPs[0] != conf.AllowedIPs[0] {
		t.Fatal("engine did not sync current config")
	}
	conf.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}
	e.SyncDevicePeer(k)
	if b.syncedConfig.AllowedIPs[0] != conf.AllowedIPs[0] {
		t.Fatal("engine synced stale config")
	}
	if got, ok := b.configSource(k); !ok || got.AllowedIPs[0] != conf.AllowedIPs[0] {
		t.Fatal("activation source returned stale config")
	}
	exists = false
	e.SyncDevicePeer(k)
	if b.exists {
		t.Fatal("engine did not tell backend about peer removal")
	}
	e.MarkDevicePeerForHandshake(k)
	if b.markedKey != k {
		t.Fatal("engine did not delegate handshake marking")
	}
}
