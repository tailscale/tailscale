// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"github.com/tailscale/wireguard-go/conn"
	core "github.com/tailscale/wireguard-go/peer"
)

// These descriptors belong to the shared executor, not to configured peers.
// They never own payload storage and are cleared before returning slab leases.
// TX partitions a flat vector in two passes: no per-peer packet-slice allocation
// and no map of retained inactive crypto lifetimes.
type liveTXEntry struct {
	packet core.Packet
	group  int
}
type liveTXScratch struct {
	groups               map[*livePeer]int
	peers                []*livePeer
	entries              []liveTXEntry
	packets              []core.Packet
	counts, starts, next [datapathLaneBatch * datapathBatchSize]int
}

func newLiveTXScratch() liveTXScratch {
	return liveTXScratch{groups: make(map[*livePeer]int), peers: make([]*livePeer, 0, datapathLaneBatch*datapathBatchSize),
		entries: make([]liveTXEntry, 0, datapathLaneBatch*datapathBatchSize), packets: make([]core.Packet, datapathLaneBatch*datapathBatchSize)}
}
func (s *liveTXScratch) reset() {
	clear(s.groups)
	clear(s.peers)
	clear(s.packets[:len(s.entries)])
	clear(s.entries)
	clear(s.counts[:len(s.peers)])
	s.peers, s.entries = s.peers[:0], s.entries[:0]
}

type liveRXEntry struct {
	packet   core.Packet
	endpoint conn.Endpoint
}

type liveRXScratch struct {
	incoming   []liveRXEntry
	packets    []core.Packet
	endpoints  []conn.Endpoint
	results    []core.ReceiveResult
	writes     [][]byte
	resultUsed int
}

func newLiveRXScratch() liveRXScratch {
	return liveRXScratch{incoming: make([]liveRXEntry, 0, datapathLaneBatch*datapathBatchSize), packets: make([]core.Packet, 0, datapathLaneBatch*datapathBatchSize), endpoints: make([]conn.Endpoint, 0, datapathLaneBatch*datapathBatchSize),
		results: make([]core.ReceiveResult, datapathLaneBatch*datapathBatchSize), writes: make([][]byte, 0, datapathLaneBatch*datapathBatchSize)}
}
func (s *liveRXScratch) clearTransport() {
	clear(s.packets)
	clear(s.endpoints)
	clear(s.results[:s.resultUsed])
	s.resultUsed = 0
	s.packets, s.endpoints = s.packets[:0], s.endpoints[:0]
}
func (s *liveRXScratch) reset() {
	s.clearTransport()
	clear(s.incoming)
	clear(s.writes)
	s.incoming, s.writes = s.incoming[:0], s.writes[:0]
}
