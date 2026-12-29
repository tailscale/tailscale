// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"sync"
	"unsafe"

	core "github.com/tailscale/wireguard-go/peer"
	"tailscale.com/types/key"
)

const liveDirectoryShards = 32

type liveKeyShard struct {
	mu sync.RWMutex
	m  map[key.NodePublic]*livePeer
}

type liveCoreShard struct {
	mu sync.RWMutex
	m  map[*core.Peer]*livePeer
}

// liveDirectory is an incrementally updated, sharded lookup table for active
// peers. Peer activation and retirement mutate only one shard in O(1) without
// rebuilding node-wide maps.
type liveDirectory struct {
	byKey  [liveDirectoryShards]liveKeyShard
	byCore [liveDirectoryShards]liveCoreShard
}

func newLiveDirectory() *liveDirectory {
	d := &liveDirectory{}
	for i := range d.byKey {
		d.byKey[i].m = make(map[key.NodePublic]*livePeer)
		d.byCore[i].m = make(map[*core.Peer]*livePeer)
	}
	return d
}

func keyShardIndex(k key.NodePublic) int {
	raw := k.Raw32()
	return int(raw[0] & (liveDirectoryShards - 1))
}

func coreShardIndex(cp *core.Peer) int {
	// Shift past pointer alignment bits to spread across shards.
	return int((uintptr(unsafe.Pointer(cp)) >> 6) & (liveDirectoryShards - 1))
}

func (d *liveDirectory) add(k key.NodePublic, p *livePeer) {
	ks := &d.byKey[keyShardIndex(k)]
	ks.mu.Lock()
	ks.m[k] = p
	ks.mu.Unlock()

	cs := &d.byCore[coreShardIndex(p.p)]
	cs.mu.Lock()
	cs.m[p.p] = p
	cs.mu.Unlock()
}

func (d *liveDirectory) remove(k key.NodePublic, p *livePeer) {
	ks := &d.byKey[keyShardIndex(k)]
	ks.mu.Lock()
	if ks.m[k] == p {
		delete(ks.m, k)
	}
	ks.mu.Unlock()

	cs := &d.byCore[coreShardIndex(p.p)]
	cs.mu.Lock()
	if cs.m[p.p] == p {
		delete(cs.m, p.p)
	}
	cs.mu.Unlock()
}

func (d *liveDirectory) lookupKey(k key.NodePublic) *livePeer {
	ks := &d.byKey[keyShardIndex(k)]
	ks.mu.RLock()
	p := ks.m[k]
	ks.mu.RUnlock()
	return p
}

func (d *liveDirectory) lookupCore(cp *core.Peer) *livePeer {
	cs := &d.byCore[coreShardIndex(cp)]
	cs.mu.RLock()
	p := cs.m[cp]
	cs.mu.RUnlock()
	return p
}
