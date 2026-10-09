// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"errors"
	"fmt"
	"sync/atomic"

	"tailscale.com/types/key"
)

// PeerHandle identifies one lifetime of a configured magicsock peer. It belongs
// to Conn's existing peerMap, not a separate datapath registry. Configuration
// and path updates preserve the handle; removal/key rotation retires it, and
// re-adding even the same key produces a new handle. Pointer identity is the
// lifetime token; a retained handle is never retargeted to a replacement peer.
//
// A handle owns no socket, goroutine, timer, packet queue or WireGuard core.
// The endpoint reference is migration scaffolding for existing path selection;
// neither a remote address nor a socket is part of the handle's identity.
// Handles must not be copied, and can only be obtained through Conn.PeerHandle.
type PeerHandle struct {
	ep      *endpoint // Immutable. Path/discovery state still belongs to endpoint.
	retired atomic.Bool
}

// NodeKey returns the immutable peer identity, or zero for a nil/zero handle.
func (p *PeerHandle) NodeKey() key.NodePublic {
	if p == nil || p.ep == nil {
		return key.NodePublic{}
	}
	return p.ep.publicKey
}

// IsRetired reports whether the handle is unusable. Retirement is a dispatch
// fence, not a grace-period wait: work which already passed the fence may finish.
// Strong crypto/authorization revocation requires draining the owning executors.
func (p *PeerHandle) IsRetired() bool {
	return p == nil || p.ep == nil || p.retired.Load() || p.ep.c == nil || p.ep.c.closing.Load()
}

var errPeerRetired = errors.New("magicsock: retired peer handle")
var errPeerHandleOwner = errors.New("magicsock: peer handle belongs to another Conn")

// PeerHandle looks up a configured peer without creating crypto or execution
// resources. This is a configuration-time lookup under Conn.mu; datapath users
// should retain the returned handle rather than repeat the lookup per packet.
func (c *Conn) PeerHandle(k key.NodePublic) (*PeerHandle, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, errConnClosed
	}
	if pi := c.peerMap.byNodeKey[k]; pi != nil && !k.IsZero() {
		return &pi.PeerHandle, nil
	}
	return nil, fmt.Errorf("magicsock: unknown peer %s", k.ShortString())
}

// SendToPeer synchronously sends a ciphertext batch through Conn's transport
// multiplexer. It borrows buffs until return, including writable framing
// headroom before offset. It does not retain the borrowed buffers. Handle
// dispatch adds no jobs or peerMap lookups; the existing Send bridge still
// selects UDP/DERP/Geneve paths, including DERP's owned-copy queueing and endpoint
// locking. This is not yet a lock-free send-plan executor.
// Future optional multi-socket lanes belong here, not in PeerHandle or crypto.
func (c *Conn) SendToPeer(p *PeerHandle, buffs [][]byte, offset int) error {
	if p.IsRetired() {
		return errPeerRetired
	}
	if p.ep.c != c {
		return errPeerHandleOwner
	}
	return c.Send(buffs, p.ep, offset)
}
