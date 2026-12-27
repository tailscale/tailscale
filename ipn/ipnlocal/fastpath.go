// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"tailscale.com/types/netmap"
)

// bumpFastPath makes the external data plane (see [tstun.Wrapper.SetFastPath])
// forget the packet flows it learned. The tun layer reads routes, node addresses,
// capabilities and intercepted ports live for each packet. So this must follow
// directly on each store to such state, before anything that may block, as only
// then no verdict of the old state is used after it.
//
// It is a leaf: b.mu may be held or not.
func (b *LocalBackend) bumpFastPath() {
	if t, ok := b.sys.Tun.GetOK(); ok {
		t.BumpFastPath()
	}
}

// bumpFastPathForDelta is bumpFastPath after muts have been applied. It does
// nothing if they change neither routes, addresses nor capabilities, so that a
// peer going on or off line does not slow down all flows.
func (b *LocalBackend) bumpFastPathForDelta(muts []netmap.NodeMutation) {
	for _, m := range muts {
		switch m.(type) {
		case netmap.NodeMutationDERPHome,
			netmap.NodeMutationEndpoints,
			netmap.NodeMutationOnline,
			netmap.NodeMutationLastSeen:
		default: // including types that do not exist yet
			b.bumpFastPath()
			return
		}
	}
}
