// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"net/netip"

	"tailscale.com/net/batching"
)

// connectedPeerSocket is the platform abstraction for a per-peer connected UDP
// socket bound to the same local port as the seed socket and connected to one
// remote AddrPort. OS-specific mechanics (SO_REUSEADDR/SO_REUSEPORT, connect,
// sockopts, and batching attachment) live behind openConnectedPeerSocket in
// peer_socket_<os>.go.
type connectedPeerSocket interface {
	// WriteBatch writes WireGuard ciphertext buffers to the connected peer.
	// Each buff has writable headroom before offset. len(buffs) must be <=
	// batching.MaximumWriteBatchSize.
	WriteBatch(buffs [][]byte, offset int) error

	// ReadBatch reads datagrams from the connected socket into slab and
	// populates packets. Returns the number of packets read.
	ReadBatch(slab []byte, packets []batching.ReceivedPacket) (int, error)

	// RemoteAddr returns the connected remote AddrPort.
	RemoteAddr() netip.AddrPort

	// LocalAddr returns the bound local AddrPort.
	LocalAddr() netip.AddrPort

	// Close closes the socket and unblocks any concurrent ReadBatch.
	Close() error
}
