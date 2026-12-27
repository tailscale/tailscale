// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tstun

import (
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaissmai/bart"
	"github.com/tailscale/wireguard-go/tun/tuntest"
	"go4.org/netipx"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/fastpath"
	"tailscale.com/net/fastpath/fastpathtest"
	"tailscale.com/net/packet"
	"tailscale.com/net/routemanager"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/types/netlogfunc"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine/filter"
)

func newFastPathTUN(t testing.TB) (*fastpathtest.Core, *tuntest.ChannelTUN, *Wrapper) {
	chtun := tuntest.NewChannelTUN()
	tun := Wrap(logger.Discard, chtun.TUN(), new(usermetric.Registry), eventbustest.NewBus(t))
	t.Cleanup(func() { tun.Close() })
	fp := fastpathtest.New()
	fp.SetBlock(fastpath.NoKey, false)
	tun.SetFastPath(fp)
	setfilter(logger.Discard, tun)
	tun.Start()
	go func() {
		for {
			select {
			case <-chtun.Inbound:
			case <-tun.closed:
				return
			}
		}
	}()
	return fp, chtun, tun
}

// readGen sends pkt out through the tun and returns the generation under which it
// may be learned.
func readGen(t testing.TB, chtun *tuntest.ChannelTUN, tun *Wrapper, pkt []byte) uint64 {
	t.Helper()
	go func() { chtun.Outbound <- pkt }()
	slab, packets := getSinglePacketReadArgs()
	packets[0].FlowGen = 12345 // as left over from an earlier read
	n, err := tun.readQueues[0].Read(slab, packets)
	if n != 1 || err != nil {
		t.Fatalf("Read = %v, %v", n, err)
	}
	return packets[0].FlowGen
}

var (
	udpOut = udp4("1.2.3.4", "5.6.7.8", 98, 98)
	udpIn  = udp4("5.6.7.8", "1.2.3.4", 89, 89)
)

// masqTable is a route table with a peer that sees us as 9.9.9.9.
func masqTable() *bart.Table[*routemanager.PeerRoute] {
	rt := new(bart.Table[*routemanager.PeerRoute])
	rt.Insert(netip.MustParsePrefix("5.6.7.8/32"), &routemanager.PeerRoute{MasqAddr4: netip.MustParseAddr("9.9.9.9")})
	return rt
}

func TestFastPathOutboundGen(t *testing.T) {
	fp, chtun, tun := newFastPathTUN(t)
	if got := readGen(t, chtun, tun, udpOut); got == 0 || got != fp.Gen() {
		t.Errorf("accepted UDP packet: gen %d, want %d", got, fp.Gen())
	}
	icmp := packet.Generate(packet.ICMP4Header{
		IP4Header: packet.IP4Header{IPProto: ipproto.ICMPv4, Src: netip.MustParseAddr("1.2.3.4"), Dst: netip.MustParseAddr("5.6.7.8")},
		Type:      packet.ICMP4EchoRequest,
	}, []byte("1234"))
	if got := readGen(t, chtun, tun, icmp); got != 0 {
		t.Errorf("ICMP: gen %d, want 0", got)
	}
	tun.SetPeerRoutes(netip.MustParseAddr("1.2.3.4"), netip.Addr{}, masqTable())
	if got := readGen(t, chtun, tun, slices.Clone(udpOut)); got != 0 {
		t.Errorf("packet changed by SNAT: gen %d, want 0", got)
	}
	tun.SetPeerRoutes(netip.Addr{}, netip.Addr{}, nil)
	fp.SetBlock(fastpath.NetDown, true)
	if got := readGen(t, chtun, tun, udpOut); got != 0 {
		t.Errorf("blocked: gen %d, want 0", got)
	}
	fp.SetBlock(fastpath.NetDown, false)
	tun.disableFilter = true
	if got := readGen(t, chtun, tun, udpOut); got != 0 {
		t.Errorf("without a filter: gen %d, want 0", got)
	}
}

// TestWriteToVerdict checks that the accepted packets and their gens are compacted
// together.
func TestWriteToVerdict(t *testing.T) {
	fp, _, tun := newFastPathTUN(t)
	denied := udp4("5.6.7.8", "1.2.3.4", 22, 22)
	udpIn2 := udp4("5.6.7.8", "1.2.3.4", 90, 90)
	icmp := packet.Generate(packet.ICMP4Header{ // a reply, which every filter accepts
		IP4Header: packet.IP4Header{IPProto: ipproto.ICMPv4, Src: netip.MustParseAddr("5.6.7.8"), Dst: netip.MustParseAddr("1.2.3.4")},
		Type:      packet.ICMP4EchoReply,
	}, []byte("1234"))

	bufs := [][]byte{denied, udpIn, denied, icmp, udpIn2, denied}
	gens := []uint64{7, 7, 7, 7, 7, 7}
	n, err := tun.WriteToVerdict(0, bufs, 0, gens)
	if err != nil || n != 3 {
		t.Fatalf("WriteToVerdict = %v, %v; want 3 packets", n, err)
	}
	g := fp.Gen()
	if want := []uint64{g, 0, g}; !slices.Equal(gens[:n], want) {
		t.Errorf("gens = %v, want %v", gens[:n], want)
	}
	for i, want := range [][]byte{udpIn, icmp, udpIn2} {
		if &bufs[i][0] != &want[0] {
			t.Errorf("bufs[%d] is not the accepted packet %d", i, i)
		}
	}

	// A packet that DNAT changed.
	tun.SetPeerRoutes(netip.MustParseAddr("1.2.3.4"), netip.Addr{}, masqTable())
	n, err = tun.WriteToVerdict(0, [][]byte{udp4("5.6.7.8", "9.9.9.9", 89, 89), udpIn}, 0, gens)
	if n != 2 || err != nil {
		t.Fatalf("WriteToVerdict = %v, %v; want 2 packets", n, err)
	}
	if want := []uint64{0, fp.Gen()}; !slices.Equal(gens[:2], want) {
		t.Errorf("gens with DNAT = %v, want %v", gens[:2], want)
	}

	tun.disableFilter = true
	gens[0] = 7
	if n, err := tun.WriteToVerdict(0, [][]byte{denied}, 0, gens); n != 1 || err != nil || gens[0] != 0 {
		t.Errorf("without a filter: n=%v, err=%v, gen=%v; want 1, nil, 0", n, err, gens[0])
	}
	if n, err := tun.WriteTo(0, [][]byte{udpIn}, 0); n != 1 || err != nil {
		t.Errorf("WriteTo = %v, %v", n, err)
	}
}

// builtObservers are the blocks of the observers that this build has.
var builtObservers = func() (b fastpath.Block) {
	if buildfeatures.HasNetLog {
		b |= fastpath.NetlogTUN
	}
	if buildfeatures.HasCapture {
		b |= fastpath.CaptureTUN
	}
	return b
}()

// TestFastPathSetters checks that no learned flow survives a setter.
func TestFastPathSetters(t *testing.T) {
	fp, chtun, tun := newFastPathTUN(t)
	hook := func(packet.CapturePath, time.Time, []byte, packet.CaptureMeta) {}
	counter := netlogfunc.ConnectionCounter(func(ipproto.Proto, netip.AddrPort, netip.AddrPort, int, int, bool) {})
	tests := []struct {
		name    string
		set     func()
		undo    func()
		blocked fastpath.Block // after set
	}{
		{"SetFilter", func() { setfilter(logger.Discard, tun) }, nil, 0},
		{"SetJailedFilter", func() { tun.SetJailedFilter(nil) }, nil, 0},
		{"SetPeerRoutes", func() { tun.SetPeerRoutes(netip.MustParseAddr("1.2.3.4"), netip.Addr{}, masqTable()) },
			func() { tun.SetPeerRoutes(netip.Addr{}, netip.Addr{}, nil) }, 0},
		{"SetConnectionCounter", func() { tun.SetConnectionCounter(counter) }, func() { tun.SetConnectionCounter(nil) }, fastpath.NetlogTUN},
		{"InstallCaptureHook", func() { tun.InstallCaptureHook(hook) }, func() { tun.InstallCaptureHook(nil) }, fastpath.CaptureTUN},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.blocked&^builtObservers != 0 {
				t.Skip("not in this build")
			}
			if !fp.Learn(readGen(t, chtun, tun, udpOut), "f") {
				t.Fatal("not learned")
			}
			tt.set()
			if fp.Fast("f") {
				t.Error("flow is still fast after the setter")
			}
			if got := fp.Blocked(); got != tt.blocked {
				t.Errorf("blocked = %v, want %v", got, tt.blocked)
			}
			if tt.undo != nil {
				tt.undo()
			}
			if got := fp.Blocked(); got != 0 {
				t.Errorf("blocked = %v after undo", got)
			}
		})
	}

	fp.TakeCalls()
	tun.SetPeerRoutes(netip.Addr{}, netip.Addr{}, nil)
	if calls := fp.TakeCalls(); len(calls) != 0 {
		t.Errorf("SetPeerRoutes without a change: %v", calls)
	}
}

// TestSetFastPathAfterObservers checks that observers which were installed before
// the external data plane also keep it from handling packets.
func TestSetFastPathAfterObservers(t *testing.T) {
	tun := Wrap(logger.Discard, tuntest.NewChannelTUN().TUN(), new(usermetric.Registry), eventbustest.NewBus(t))
	defer tun.Close()
	tun.SetConnectionCounter(func(ipproto.Proto, netip.AddrPort, netip.AddrPort, int, int, bool) {})
	tun.InstallCaptureHook(func(packet.CapturePath, time.Time, []byte, packet.CaptureMeta) {})
	tun.SetFastPathObserver(fastpath.Conn25, true, func() {})
	tun.SetFastPathObserver(fastpath.Conn25, false, func() {})

	fp := fastpathtest.New()
	fp.SetBlock(fastpath.NoKey, false)
	tun.SetFastPath(fp)
	if got := fp.Blocked(); got != builtObservers {
		t.Errorf("blocked = %v, want %v", got, builtObservers)
	}
	tun.SetConnectionCounter(nil)
	tun.InstallCaptureHook(nil)
	if got := fp.Blocked(); got != 0 {
		t.Errorf("blocked = %v after the removal, want 0", got)
	}
}

// TestFastPathStorm lets a flow be learned while the policy flips. After a deny
// has been set, the flow must never be fast.
func TestFastPathStorm(t *testing.T) {
	fp, _, tun := newFastPathTUN(t)
	allow := tun.GetFilter()
	var ips netipx.IPSetBuilder
	ips.AddPrefix(netip.MustParsePrefix("1.2.0.0/16"))
	ipSet, _ := ips.IPSet()
	deny := filter.New(nil, nil, ipSet, ipSet, nil, logger.Discard)

	var stop atomic.Bool
	done := make(chan bool, 2)
	learned := make(chan bool, 2)
	for range 2 {
		go func() {
			gens := make([]uint64, 1)
			first := true
			for !stop.Load() {
				if n, _ := tun.WriteToVerdict(0, [][]byte{udpIn}, 0, gens); n == 1 && fp.Learn(gens[0], "in") && first {
					first = false
					learned <- true
				}
			}
			done <- true
		}()
	}
	// Without this the flips may be over before the writers run.
	<-learned
	<-learned
	for range 3000 {
		tun.SetFilter(deny)
		for range 5 {
			if fp.Fast("in") {
				t.Fatal("flow is fast under a denying filter")
			}
		}
		tun.SetFilter(allow)
	}
	stop.Store(true)
	<-done
	<-done
}

func TestFastPathIdleDuration(t *testing.T) {
	fp, _, tun := newFastPathTUN(t)
	tun.lastActivity.Store(tun.lastActivity.Load().Add(-time.Hour))
	if d := tun.IdleDuration(); d < time.Hour {
		t.Errorf("idle for %v, want at least 1h", d)
	}
	fp.SetIdleFor(3 * time.Second)
	if d := tun.IdleDuration(); d != 3*time.Second {
		t.Errorf("idle for %v, want 3s", d)
	}
}
