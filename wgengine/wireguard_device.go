// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package wgengine

import (
	"net/netip"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun"
	"go4.org/mem"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/wgcfg"
	"tailscale.com/wgengine/wgint"
)

// deviceBackend keeps legacy device-specific configuration and status access
// out of userspaceEngine. Packet I/O still runs directly inside device.Device;
// this adapter adds no per-packet interface dispatch.
type deviceBackend struct {
	*device.Device
	logf logger.Logf
}

var _ wireGuardBackend = (*deviceBackend)(nil)

func newDeviceBackend(tunDev tun.Device, bind conn.Bind, logf logger.Logf, wgLogger *device.Logger) *deviceBackend {
	return &deviceBackend{Device: wgcfg.NewDevice(tunDev, bind, wgLogger), logf: logf}
}

func (b *deviceBackend) SetPrivateKey(k key.NodePrivate) error {
	return b.Device.SetPrivateKey(key.NodePrivateAs[device.NoisePrivateKey](k))
}

func (b *deviceBackend) SetPeerConfigFunc(fn func(key.NodePublic) (wgcfg.PeerConfig, bool)) {
	b.Device.SetPeerLookupFunc(wgcfg.NewPeerLookupFunc(b.Bind(), b.logf, func(pk device.NoisePublicKey) (wgcfg.PeerConfig, bool) {
		return fn(key.NodePublicFromRaw32(mem.B(pk[:])))
	}))
}

func (b *deviceBackend) SyncPeer(k key.NodePublic, lookup func(key.NodePublic) (wgcfg.PeerConfig, bool)) {
	// Inactive peers have no device state to synchronize. Resolving their
	// config builds temporary route maps and allowed-IP slices for nothing.
	// Lazy creation uses the live callback installed by SetPeerConfigFunc.
	if peer, ok := b.LookupActivePeer(k.Raw32()); ok {
		conf, ok := lookup(k)
		if !ok {
			b.RemovePeer(k.Raw32())
			return
		}
		peer.SetPresharedKey(conf.PresharedKey)
		peer.SetAllowedIPs(conf.AllowedIPs)
		peer.SetHybridHandshake(conf.Hybrid)
	}
}

func (b *deviceBackend) ScheduleHandshakeOnUserSend(k key.NodePublic) {
	b.Device.ScheduleHandshakeOnUserSend(k.Raw32())
}

func (b *deviceBackend) SetPeerByIPPacketFunc(fn func(netip.Addr) (key.NodePublic, bool)) {
	if fn == nil {
		b.Device.SetPeerByIPPacketFunc(nil)
		return
	}
	b.Device.SetPeerByIPPacketFunc(func(_, dst netip.Addr, _ []byte) (device.NoisePublicKey, bool) {
		if pk, ok := fn(dst); ok {
			return pk.Raw32(), true
		}
		return device.NoisePublicKey{}, false
	})
}

func (b *deviceBackend) SetSessionStateFunc(fn func(key.NodePublic, device.PeerSessionInfo)) {
	b.Device.SetSessionStateFunc(func(pk device.NoisePublicKey, si device.PeerSessionInfo) {
		if fn != nil {
			fn(key.NodePublicFromRaw32(mem.B(pk[:])), si)
		}
	})
}

func (b *deviceBackend) SetPriorityMessageOnEstablishmentFunc(fn func(key.NodePublic) []byte) {
	if fn == nil {
		b.Device.SetPriorityMessageOnEstablishmentFunc(nil)
		return
	}
	b.Device.SetPriorityMessageOnEstablishmentFunc(func(pk device.NoisePublicKey) []byte {
		return fn(key.NodePublicFromRaw32(mem.B(pk[:])))
	})
}

func (b *deviceBackend) PeerByKey(k key.NodePublic) (wgint.Peer, bool) {
	// Status must not trigger on-demand peer creation. Netmaps can contain
	// thousands of idle peers; LookupPeer would allocate execution resources.
	peer, ok := b.LookupActivePeer(k.Raw32())
	if !ok {
		return wgint.Peer{}, false
	}
	return wgint.PeerOf(peer), true
}

func (b *deviceBackend) ActivePeerKeys() []key.NodePublic {
	// wireguard-go has no read-only iterator. An always-false removal
	// predicate snapshots keys without activating or removing peers. It must
	// not call back into the device while the device's mutex is held.
	var keys []key.NodePublic
	b.RemoveMatchingPeers(func(pk device.NoisePublicKey) bool {
		keys = append(keys, key.NodePublicFromRaw32(mem.B(pk[:])))
		return false
	})
	return keys
}
