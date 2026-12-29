// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package wgengine

import (
	"net/netip"

	"github.com/tailscale/wireguard-go/device"
	core "github.com/tailscale/wireguard-go/peer"
	"tailscale.com/net/tstun"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/magicsock"
	"tailscale.com/wgengine/wgcfg"
	"tailscale.com/wgengine/wgint"
)

type peerBackend struct {
	peer *magicsock.PeerDatapath
	logf logger.Logf
}

var _ wireGuardBackend = (*peerBackend)(nil)

func newPeerBackend(tunDev *tstun.Wrapper, c *magicsock.Conn, logf logger.Logf) (wireGuardBackend, error) {
	live, err := magicsock.NewPeerDatapath(c, tunDev)
	if err != nil {
		return nil, err
	}
	b := &peerBackend{peer: live, logf: logf}
	go func() {
		select {
		case err := <-live.Errors():
			logf("peerguard: fatal datapath error: %v", err)
		case <-live.Wait():
		}
	}()
	logf("peerguard: WireGuard backend selected (shared TX/RX/control)")
	return b, nil
}

func (*peerBackend) Up() error                               { return nil } // Shared I/O already opened at construction.
func (b *peerBackend) Wait() chan struct{}                   { return b.peer.Wait() }
func (b *peerBackend) Close()                                { b.peer.Close() }
func (b *peerBackend) SetPrivateKey(k key.NodePrivate) error { return b.peer.SetPrivateKey(k) }
func (b *peerBackend) check(err error) {
	if err != nil {
		b.logf("peerguard: control operation: %v", err)
	}
}
func peerConfig(k key.NodePublic, c wgcfg.PeerConfig) magicsock.PeerDatapathPeerConfig {
	return magicsock.PeerDatapathPeerConfig{Key: k, AllowedIPs: c.AllowedIPs, PresharedKey: core.PresharedKey(c.PresharedKey), Hybrid: c.Hybrid}
}
func (b *peerBackend) SetPeerConfigFunc(fn func(key.NodePublic) (wgcfg.PeerConfig, bool)) {
	b.check(b.peer.SetPeerConfigFunc(func(k key.NodePublic) (magicsock.PeerDatapathPeerConfig, bool) {
		conf, ok := fn(k)
		return peerConfig(k, conf), ok
	}))
}
func (b *peerBackend) SyncPeer(k key.NodePublic, lookup func(key.NodePublic) (wgcfg.PeerConfig, bool)) {
	b.check(b.peer.SyncPeerLookup(k, func(k key.NodePublic) (magicsock.PeerDatapathPeerConfig, bool) {
		conf, exists := lookup(k)
		return peerConfig(k, conf), exists
	}))
}
func (b *peerBackend) ScheduleHandshakeOnUserSend(k key.NodePublic) {
	b.check(b.peer.MarkForHandshake(k))
}
func (b *peerBackend) SetPeerByIPPacketFunc(fn func(netip.Addr) (key.NodePublic, bool)) {
	b.check(b.peer.SetDestinationFunc(fn))
}
func (b *peerBackend) SetSessionStateFunc(fn func(key.NodePublic, device.PeerSessionInfo)) {
	b.check(b.peer.SetStateFunc(func(k key.NodePublic, state magicsock.PeerDatapathState) {
		if fn == nil {
			return
		}
		switch state.State {
		case magicsock.PeerStateNone:
			fn(k, device.PeerSessionInfo{State: device.PeerSessionNone})
		case magicsock.PeerStateHandshake:
			fn(k, device.PeerSessionInfo{State: device.PeerSessionHandshake})
		case magicsock.PeerStateEstablished:
			fn(k, device.PeerSessionInfo{State: device.PeerSessionEstablished, Hybrid: state.Hybrid})
		case magicsock.PeerStateExpired:
			fn(k, device.PeerSessionInfo{State: device.PeerSessionExpired})
		}
	}))
}
func (b *peerBackend) SetPriorityMessageOnEstablishmentFunc(fn func(key.NodePublic) []byte) {
	b.check(b.peer.SetPriorityFunc(fn))
}
func (b *peerBackend) PeerByKey(k key.NodePublic) (wgint.Peer, bool) {
	for _, s := range b.peer.Status() {
		if s.Key == k {
			return wgint.PeerFromSnapshot(wgint.PeerSnapshot{TxBytes: s.TxBytes, RxBytes: s.RxBytes,
				LastHandshake: s.LastHandshake, HandshakeAttempts: s.HandshakeAttempts}), true
		}
	}
	return wgint.Peer{}, false
}
func (b *peerBackend) ActivePeerKeys() []key.NodePublic {
	status := b.peer.Status()
	keys := make([]key.NodePublic, 0, len(status))
	for _, p := range status {
		keys = append(keys, p.Key)
	}
	return keys
}
