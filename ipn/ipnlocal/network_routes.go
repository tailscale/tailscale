// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"net/netip"

	"tailscale.com/net/tsaddr"
)

// NetworkRoutes returns this node's addresses and accepted non-default outbound
// routes for multi-tailnet overlap diagnostics. It does not use advertised but
// unaccepted subnet routes or the OS router's aggregated Tailscale IPv6 /48.
func (b *LocalBackend) NetworkRoutes() []netip.Prefix {
	nb := b.currentNode()
	seen := map[netip.Prefix]bool{}
	if self := nb.Self(); self.Valid() {
		for _, p := range self.Addresses().All() {
			seen[p.Masked()] = true
		}
	}
	for p := range nb.routeMgr.Outbound().All() {
		if p.Bits() > 0 {
			seen[p.Masked()] = true
		}
	}
	out := make([]netip.Prefix, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	tsaddr.SortPrefixes(out)
	return out
}
