// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"io"
	"net/netip"
	"testing"

	"tailscale.com/net/fastpath"
	"tailscale.com/net/fastpath/fastpathtest"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
)

// TestFastPathBumps checks that no learned flow survives a change of the state that
// decides which packets netstack intercepts.
func TestFastPathBumps(t *testing.T) {
	fp := fastpathtest.New()
	ns := makeNetstack(t, func(ns *Impl) { ns.tundev.SetFastPath(fp) })
	fp.SetBlock(fastpath.NoKey, false)

	self := netip.MustParseAddr("100.64.0.100")
	nm := &netmap.NetworkMap{SelfNode: (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(self, 32)}}).View()}
	closeLater := func(c io.Closer, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
	}
	for _, tt := range []struct {
		name string
		do   func()
	}{
		{"UpdateNetstackIPs", func() { ns.UpdateNetstackIPs(nm) }},
		{"DialContextUDP", func() { closeLater(ns.DialContextUDP(t.Context(), netip.MustParseAddrPort("100.64.0.1:53"))) }},
		{"UpdateNetstackIPs(nil)", func() { ns.UpdateNetstackIPs(nil) }},
		{"UpdateIPServiceMappings", func() { ns.UpdateIPServiceMappings(netmap.IPServiceMappings{self: "svc:test"}) }},
		{"UpdateActiveVIPServices", func() { ns.UpdateActiveVIPServices(views.SliceOf([]string{"svc:test"})) }},
		{"ListenPacket", func() { closeLater(ns.ListenPacket("udp4", "0.0.0.0:1234")) }},
		{"ListenTCP", func() { closeLater(ns.ListenTCP("tcp4", "0.0.0.0:1234")) }},
	} {
		if !fp.Learn(fp.Gen(), "flow") {
			t.Fatal("not learned")
		}
		tt.do()
		if fp.Fast("flow") {
			t.Errorf("%s: flow is still fast", tt.name)
		}
	}
}

// TestFastPathPeerAPIPort checks netstack's own copy of the peerAPI port, which only
// a SYN updates. A flow to the port that was accepted before must reach netstack
// afterwards.
func TestFastPathPeerAPIPort(t *testing.T) {
	fp := fastpathtest.New()
	ns := makeNetstack(t, func(ns *Impl) { ns.tundev.SetFastPath(fp) })
	fp.SetBlock(fastpath.NoKey, false)
	self := netip.MustParseAddrPort("100.64.0.100:5555")
	pkt := func(flags packet.TCPFlag) *packet.Parsed {
		return &packet.Parsed{
			IPVersion: 4,
			IPProto:   ipproto.TCP,
			Src:       netip.MustParseAddrPort("100.64.0.1:1234"),
			Dst:       self,
			TCPFlags:  flags,
		}
	}

	ns.lb.ForTest().SetPeerAPIPorts(map[netip.Addr]int{self.Addr(): int(self.Port())})
	if ns.shouldProcessInbound(pkt(packet.TCPAck), ns.tundev) {
		t.Fatal("netstack knows the port without a SYN")
	}
	if !fp.Learn(fp.Gen(), "flow") {
		t.Fatal("not learned")
	}
	if !ns.shouldProcessInbound(pkt(packet.TCPSyn), ns.tundev) {
		t.Fatal("the SYN is not for netstack")
	}
	if fp.Fast("flow") {
		t.Error("the flow is still fast after the SYN")
	}
	if !ns.shouldProcessInbound(pkt(packet.TCPAck), ns.tundev) {
		t.Error("the next segment is not for netstack")
	}

	fp.TakeCalls()
	ns.shouldProcessInbound(pkt(packet.TCPSyn), ns.tundev)
	if calls := fp.TakeCalls(); len(calls) != 0 {
		t.Errorf("calls at a second SYN: %v", calls)
	}
}
