// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import "net/netip"

// ambiguousUDP reads only immutable snapshots. In particular, it must not call
// IPRoute or any backend method from the WireGuard packet-processing goroutine.
func (n *Network) ambiguousUDP(ip netip.Addr) bool {
	for _, pending := range n.pending {
		for _, prefix := range pending.claim.Routes {
			if prefix.Contains(ip) {
				return true
			}
		}
	}
	owners := 0
	for _, member := range n.members {
		if snapshot := member.snapshot(); snapshot != nil && snapshot.RouteSet != nil && snapshot.RouteSet.Contains(ip) {
			owners++
			if owners > 1 {
				return true
			}
		}
	}
	return false
}
