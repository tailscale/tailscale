// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package wgengine

import (
	"net/netip"

	"github.com/tailscale/wireguard-go/device"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/wgcfg"
	"tailscale.com/wgengine/wgint"
)

// wireGuardBackend is the engine's control-plane boundary to its WireGuard
// implementation. It deliberately has no packet read/write methods: a backend
// exclusively owns the wrapped TUN and magicsock Bind, including their lifetime.
// Selecting another backend must not start a second reader on either resource.
//
// Peer configuration and destination lookup callbacks are migration seams, not
// the eventual peer-owned datapath API. SyncPeer must update or retire existing
// execution state without activating an idle configured peer. Status lookups
// must likewise never activate peers. A peer backend must publish status from
// its control owner rather than letting callers inspect mutable crypto state.
// wgint.Peer retains compatibility with Engine.PeerByKey and can carry an
// immutable status snapshot instead of a legacy device pointer.
//
// The engine serializes identity changes and SyncPeer with wgLock. That lock
// does not protect a backend's executors: the backend is responsible for its
// publication, revocation and drain barriers. Close must unblock I/O and drain
// execution before returning. Wait closes when the backend stops.
type wireGuardBackend interface {
	Up() error
	Wait() chan struct{}
	Close()
	SetPrivateKey(key.NodePrivate) error
	SetPeerConfigFunc(func(key.NodePublic) (wgcfg.PeerConfig, bool))
	SyncPeer(key.NodePublic, func(key.NodePublic) (wgcfg.PeerConfig, bool))
	ScheduleHandshakeOnUserSend(key.NodePublic)
	SetPeerByIPPacketFunc(func(netip.Addr) (key.NodePublic, bool))
	SetSessionStateFunc(func(key.NodePublic, device.PeerSessionInfo))
	SetPriorityMessageOnEstablishmentFunc(func(key.NodePublic) []byte)
	PeerByKey(key.NodePublic) (wgint.Peer, bool)
	ActivePeerKeys() []key.NodePublic
}
