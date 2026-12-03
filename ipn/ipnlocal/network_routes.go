// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"net/netip"

	"go4.org/netipx"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/netmap"
)

// networkRoutes returns this node's addresses and accepted non-default outbound
// routes for multi-tailnet overlap diagnostics. It does not use advertised but
// unaccepted subnet routes or the OS router's aggregated Tailscale IPv6 /48.
func (b *LocalBackend) networkRoutes() []netip.Prefix {
	nb := b.currentNode()
	nb.mu.Lock()
	defer nb.mu.Unlock()
	seen := map[netip.Prefix]bool{}
	if nb.netMap != nil && nb.netMap.SelfNode.Valid() {
		for _, p := range nb.netMap.SelfNode.Addresses().All() {
			seen[p.Masked()] = true
		}
	}
	outbound := nb.routeMgr.Outbound()
	// Filter precise control-plane prefixes through accepted routes. OSRoutes
	// coarsens native ULA /128s to /48, while Outbound also contains extension
	// WireGuard-only prefixes; neither table alone is an ownership inventory.
	for _, peer := range nb.peers {
		for _, p := range peer.AllowedIPs().All() {
			if p.Bits() <= 0 {
				continue
			}
			if route, ok := outbound.Get(p.Masked()); ok && route.Key == peer.Key() {
				seen[p.Masked()] = true
			}
		}
	}
	out := make([]netip.Prefix, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	tsaddr.SortPrefixes(out)
	return out
}

// NetworkSnapshot is the last installed route and DNS ownership of a backend.
// Its contents are immutable and retained when its control map is cleared.
type NetworkSnapshot struct {
	NetMap      *netmap.NetworkMap
	Routes      []netip.Prefix
	RouteSet    *netipx.IPSet
	DNSAccepted bool
	WantRunning bool
}

// NetworkSnapshotReader enables ownership snapshots and returns a lock-free
// reader. Packet hooks must use this reader, never a LocalBackend method: peer
// removal holds b.mu while waiting for the packet-processing goroutine to exit.
func (b *LocalBackend) NetworkSnapshotReader() func() *NetworkSnapshot {
	if b.networkSnapshotEnabled.CompareAndSwap(false, true) {
		b.mu.Lock()
		b.captureNetworkSnapshot()
		b.mu.Unlock()
	}
	return b.networkSnapshot.Load
}

// captureNetworkSnapshot is called with b.mu held after route-manager commits.
func (b *LocalBackend) captureNetworkSnapshot() {
	if !b.networkSnapshotEnabled.Load() {
		return
	}
	prefs := b.pm.CurrentPrefs()
	var snapshot NetworkSnapshot
	if previous := b.networkSnapshot.Load(); previous != nil {
		snapshot = *previous
	}
	if nm := b.NetMapNoPeers(); nm != nil {
		snapshot.NetMap, snapshot.Routes = nm, b.networkRoutes()
		var routes netipx.IPSetBuilder
		for _, prefix := range snapshot.Routes {
			routes.AddPrefix(prefix)
		}
		snapshot.RouteSet, _ = routes.IPSet()
	}
	if prefs.Valid() {
		snapshot.DNSAccepted, snapshot.WantRunning = prefs.CorpDNS(), prefs.WantRunning()
	}
	b.networkSnapshot.Store(&snapshot)
}
