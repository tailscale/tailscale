// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tstun

import (
	"net/netip"

	"tailscale.com/net/fastpath"
	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
	"tailscale.com/util/mak"
)

// SetFastPath sets the external data plane, which learns from the packets that t
// accepts. nil means none. It must be called before [Wrapper.Start] and before
// any other goroutine uses t. Observers that are already installed block c.
func (t *Wrapper) SetFastPath(c fastpath.Core) {
	t.fastPathObserverMu.Lock()
	defer t.fastPathObserverMu.Unlock()
	t.fastPath = c
	for b := range t.fastPathObservers {
		t.fastPathCore().SetBlock(b, true)
	}
}

func (t *Wrapper) fastPathCore() fastpath.Core { return fastpath.Or(t.fastPath) }

// BumpFastPath makes the external data plane forget every packet flow that was
// accepted so far. It must be called after storing any state that the verdict on
// a packet, its rewriting or its choice of peer depends on. It
// takes no lock that Go code holds, so it may be called with locks held.
func (t *Wrapper) BumpFastPath() { t.fastPathCore().Bump() }

// SetFastPathObserver calls store, which installs (on) or removes (!on) code that
// must see or may rewrite every packet. While that is installed, b keeps the
// external data plane from handling packets: it is set before the store and
// cleared after it.
func (t *Wrapper) SetFastPathObserver(b fastpath.Block, on bool, store func()) {
	// The mutex keeps an install and a removal from ending up with the observer
	// of one and the block of the other.
	t.fastPathObserverMu.Lock()
	defer t.fastPathObserverMu.Unlock()
	if on {
		mak.Set(&t.fastPathObservers, b, true)
		t.fastPathCore().SetBlock(b, true)
	}
	store()
	if !on {
		delete(t.fastPathObservers, b)
		t.fastPathCore().SetBlock(b, false)
	}
}

// fastPathGen returns the generation under which the external data plane may
// learn the accepted packet p, or 0 if it must not. gen is the
// generation that was sampled before the first policy read for p. src and dst are
// p's addresses as decoded: all rewriting (NAT, app connectors) goes through
// package checksum, which updates p.Src and p.Dst.
func fastPathGen(gen uint64, p *packet.Parsed, src, dst netip.AddrPort) uint64 {
	if p.Src != src || p.Dst != dst || (p.IPProto != ipproto.TCP && p.IPProto != ipproto.UDP) {
		return 0
	}
	return gen
}
