// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"bytes"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	wgtun "github.com/tailscale/wireguard-go/tun"
	"github.com/tailscale/wireguard-go/tun/tuntest"
	"go4.org/netipx"
	"tailscale.com/net/flowtrack"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/views"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/filter/filtertype"
)

type testConn25 struct {
	clientPrepareNewFlowForMagicIPFn        func(netip.Addr) (netip.Addr, error)
	connectorRealIPForTransitIPConnectionFn func(*packet.Parsed) (netip.Addr, error)

	// countsInvalidTransitIP makes ClientPrepareNewFlowForMagicIP model an
	// implementation that violates the [Conn25Datapath] contract by reporting
	// ok with a zero Transit IP, so tests can exercise the datapath's guard
	// against it.
	countsInvalidTransitIP bool
}

// ClientPrepareNewFlowForMagicIP counts a flow, and so reports ok, exactly when
// clientPrepareNewFlowForMagicIPFn resolves magicIP to a Transit IP.
func (tc *testConn25) ClientPrepareNewFlowForMagicIP(magicIP netip.Addr) (ClientFlowRef, bool, error) {
	transitIP, err := tc.clientPrepareNewFlowForMagicIPFn(magicIP)
	if err != nil {
		return ClientFlowRef{}, false, err
	}
	if !transitIP.IsValid() && !tc.countsInvalidTransitIP {
		return ClientFlowRef{}, false, nil
	}
	return ClientFlowRef{transit: transitIP}, true, nil
}

func (tc *testConn25) ConnectorRealIPForTransitIPConnection(p *packet.Parsed) (netip.Addr, error) {
	return tc.connectorRealIPForTransitIPConnectionFn(p)
}

// testNet is the cast of addresses the datapath tests run against: a client,
// the Magic and Transit IPs it talks through, and the real server behind them,
// all in a single address family. It also carries the bits needed to
// synthesize a packet in that family.
type testNet struct {
	name      string
	ipVersion uint8

	clientSrcIP       netip.Addr // a client's Tailscale IP
	unknownSrcIP      netip.Addr // a Tailscale IP with no mapping on the connector
	magicIP           netip.Addr // a Magic IP mapped to transitIP
	unusedMagicIP     netip.Addr // a Magic IP with no active Transit IP mapping
	unroutableMagicIP netip.Addr // a Magic IP whose Transit IP isn't installed in WireGuard yet
	transitIP         netip.Addr
	realIP            netip.Addr // the internet-facing address behind transitIP

	// otherFamilyTransitIP is the other testNet's transitIP, so that tests can
	// hand the datapath a Transit IP that is valid but can't be written into a
	// packet of this family.
	otherFamilyTransitIP netip.Addr
}

var testNets = []testNet{
	{
		name:      "ipv4",
		ipVersion: 4,

		clientSrcIP:       netip.MustParseAddr("100.70.0.1"),
		unknownSrcIP:      netip.MustParseAddr("100.99.99.99"),
		magicIP:           netip.MustParseAddr("10.64.0.1"),
		unusedMagicIP:     netip.MustParseAddr("10.64.0.2"),
		unroutableMagicIP: netip.MustParseAddr("10.64.0.3"),
		transitIP:         netip.MustParseAddr("169.254.0.1"),
		realIP:            netip.MustParseAddr("240.64.0.1"),

		otherFamilyTransitIP: netip.MustParseAddr("fd7a:115c:a1e0:a99c:200::1"),
	},
	{
		name:      "ipv6",
		ipVersion: 6,

		clientSrcIP:       netip.MustParseAddr("fd7a:115c:a1e0::1"),
		unknownSrcIP:      netip.MustParseAddr("fd7a:115c:a1e0::9999"),
		magicIP:           netip.MustParseAddr("fd7a:115c:a1e0:a99c:100::1"),
		unusedMagicIP:     netip.MustParseAddr("fd7a:115c:a1e0:a99c:100::2"),
		unroutableMagicIP: netip.MustParseAddr("fd7a:115c:a1e0:a99c:100::3"),
		transitIP:         netip.MustParseAddr("fd7a:115c:a1e0:a99c:200::1"),
		realIP:            netip.MustParseAddr("2606:4700::6812:1a78"),

		otherFamilyTransitIP: netip.MustParseAddr("169.254.0.1"),
	},
}

func (tn testNet) udpPacket(src, dst netip.AddrPort) *packet.Parsed {
	var b []byte
	if tn.ipVersion == 6 {
		b = packet.Generate(packet.UDP6Header{
			IP6Header: packet.IP6Header{Src: src.Addr(), Dst: dst.Addr()},
			SrcPort:   src.Port(),
			DstPort:   dst.Port(),
		}, []byte("hello"))
	} else {
		b = packet.Generate(packet.UDP4Header{
			IP4Header: packet.IP4Header{Src: src.Addr(), Dst: dst.Addr()},
			SrcPort:   src.Port(),
			DstPort:   dst.Port(),
		}, []byte("hello"))
	}
	p := &packet.Parsed{}
	p.Decode(b)
	return p
}

func (tn testNet) checkPacket(t *testing.T, p *packet.Parsed, src, dst netip.AddrPort) {
	t.Helper()

	if got, want := p.Src, src; got != want {
		t.Errorf("unexpected packet src: got %v, want %v", got, want)
	}
	if got, want := p.Dst, dst; got != want {
		t.Errorf("unexpected packet dst: got %v, want %v", got, want)
	}
	if got, want := p.Buffer(), tn.udpPacket(src, dst).Buffer(); !bytes.Equal(got, want) {
		t.Errorf("unexpected packet bytes:\n got %+x\nwant %+x", got, want)
	}
}

func (tn testNet) checkICMPUnreachable(t *testing.T, got []byte, from, to netip.Addr, invoking *packet.Parsed) {
	t.Helper()

	var p packet.Parsed
	p.Decode(got)
	if !p.IsError() {
		t.Errorf("injected packet is not an ICMP error")
	}
	if got, want := p.Src.Addr(), from; got != want {
		t.Errorf("injected packet src: got %v, want %v", got, want)
	}
	if got, want := p.Dst.Addr(), to; got != want {
		t.Errorf("injected packet dst: got %v, want %v", got, want)
	}

	var want []byte
	if tn.ipVersion == 6 {
		// RFC 4443: as much of the invoking packet as fits
		// without exceeding the minimum IPv6 MTU. The test packets are
		// far below that, so the whole packet is quoted.
		want = packet.Generate(packet.ICMP6Header{
			IP6Header: packet.IP6Header{Src: from, Dst: to},
			Type:      packet.ICMP6Unreachable,
			Code:      packet.ICMP6AddressUnreachable,
		}, append(make([]byte, 4), invoking.Buffer()...))
	} else {
		// RFC 792: the IPv4 header, which is 20 bytes for the option-less
		// test packets, plus the first 64 bits of the datagram.
		want = packet.Generate(packet.ICMP4Header{
			IP4Header: packet.IP4Header{Src: from, Dst: to},
			Type:      packet.ICMP4Unreachable,
			Code:      packet.ICMP4HostUnreachable,
		}, append(make([]byte, 4), invoking.Buffer()[:20+8]...))
	}
	if !bytes.Equal(got, want) {
		t.Errorf("unexpected injected packet bytes:\n got %+x\nwant %+x", got, want)
	}
}

func (tn testNet) newClientDatapath(t *testing.T, throwMappingErr bool) *datapathHandler {
	t.Helper()

	mock := &testConn25{}
	mock.clientPrepareNewFlowForMagicIPFn = func(mip netip.Addr) (netip.Addr, error) {
		if throwMappingErr {
			return netip.Addr{}, errors.New("synthetic mapping error")
		}
		switch mip {
		case tn.magicIP:
			return tn.transitIP, nil
		case tn.unusedMagicIP:
			return netip.Addr{}, ErrUnmappedMagicIP
		case tn.unroutableMagicIP:
			return netip.Addr{}, ErrTransitIPNotRoutable
		}
		return netip.Addr{}, nil
	}
	return newDatapathHandler(mock, t.Logf)
}

// connectorGrantedPort is the only destination port
// [testNet.newConnectorDatapath]'s connector has a grant for; anything else it
// reports as denied, standing in for a peer reaching past its grant.
const connectorGrantedPort = 80

func (tn testNet) newConnectorDatapath(t *testing.T, throwMappingErr bool) *datapathHandler {
	t.Helper()
	return newDatapathHandler(tn.newConnectorConn25(t, throwMappingErr), t.Logf)
}

func (tn testNet) newConnectorConn25(t *testing.T, throwMappingErr bool) *testConn25 {
	t.Helper()

	mock := &testConn25{}
	mock.connectorRealIPForTransitIPConnectionFn = func(p *packet.Parsed) (netip.Addr, error) {
		if throwMappingErr {
			return netip.Addr{}, errors.New("synthetic mapping error")
		}
		if p.Dst.Addr() == tn.transitIP {
			if p.Src.Addr() != tn.clientSrcIP {
				return netip.Addr{}, ErrUnmappedSrcAndTransitIP
			}
			if p.Dst.Port() != connectorGrantedPort {
				return netip.Addr{}, ErrGrantDenied
			}
			return tn.realIP, nil
		}
		return netip.Addr{}, nil
	}
	return mock
}

func TestHandlePacketFromTunDevice(t *testing.T) {
	const clientPort, serverPort = 1234, 80

	for _, tn := range testNets {
		tests := []struct {
			description            string
			src                    netip.AddrPort
			dst                    netip.AddrPort
			throwMappingErr        bool
			expectedSrc            netip.AddrPort
			expectedDst            netip.AddrPort
			expectedFilterResponse filter.Response
		}{
			{
				description:            "accept-and-nat-new-client-flow-mapped-magic-ip",
				src:                    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				dst:                    netip.AddrPortFrom(tn.magicIP, serverPort),
				expectedSrc:            netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedDst:            netip.AddrPortFrom(tn.transitIP, serverPort),
				expectedFilterResponse: filter.Accept,
			},
			{
				description:            "drop-unmapped-magic-ip",
				src:                    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				dst:                    netip.AddrPortFrom(tn.unusedMagicIP, serverPort),
				expectedSrc:            netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedDst:            netip.AddrPortFrom(tn.unusedMagicIP, serverPort),
				expectedFilterResponse: filter.Drop,
			},
			{
				description:            "drop-magic-ip-with-unroutable-transit-ip",
				src:                    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				dst:                    netip.AddrPortFrom(tn.unroutableMagicIP, serverPort),
				expectedSrc:            netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedDst:            netip.AddrPortFrom(tn.unroutableMagicIP, serverPort),
				expectedFilterResponse: filter.Drop,
			},
			{
				description:            "accept-dont-nat-other-mapping-error",
				src:                    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				dst:                    netip.AddrPortFrom(tn.magicIP, serverPort),
				throwMappingErr:        true,
				expectedSrc:            netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedDst:            netip.AddrPortFrom(tn.magicIP, serverPort),
				expectedFilterResponse: filter.Accept,
			},
			{
				description:            "accept-dont-nat-uninteresting-client-side",
				src:                    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				dst:                    netip.AddrPortFrom(tn.realIP, serverPort),
				expectedSrc:            netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedDst:            netip.AddrPortFrom(tn.realIP, serverPort),
				expectedFilterResponse: filter.Accept,
			},
			{
				description:            "accept-dont-nat-uninteresting-connector-side",
				src:                    netip.AddrPortFrom(tn.realIP, serverPort),
				dst:                    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedSrc:            netip.AddrPortFrom(tn.realIP, serverPort),
				expectedDst:            netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedFilterResponse: filter.Accept,
			},
		}

		t.Run(tn.name, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.description, func(t *testing.T) {
					dph := tn.newClientDatapath(t, tt.throwMappingErr)
					tun := newFakeTUN(t)
					p := tn.udpPacket(tt.src, tt.dst)

					if want, got := tt.expectedFilterResponse, dph.HandlePacketFromTunDevice(p, tun); want != got {
						t.Errorf("unexpected filter response: want %v, got %v", want, got)
					}
					tn.checkPacket(t, p, tt.expectedSrc, tt.expectedDst)
				})
			}
		})
	}
}

// TestUnreachableMagicIPHandling verifies how a packet to a Magic IP that
// can't carry traffic is handled. Such a packet is always dropped, but only a
// Magic IP with no Transit IP mapping at all also gets an ICMP host-unreachable
// error injected back toward the local host, sourced from the Magic IP and
// addressed to the original sender. A Magic IP whose Transit IP simply hasn't
// been installed in WireGuard for its connector yet is dropped silently,
// because that registration is normally still in flight and an ICMP error
// would stop the application from retrying.
func TestUnreachableMagicIPHandling(t *testing.T) {
	const clientPort, serverPort = 1234, 80

	for _, tn := range testNets {
		t.Run(tn.name, func(t *testing.T) {
			for _, mc := range []struct {
				name                  string
				magicIP               netip.Addr
				expectICMPUnreachable bool
			}{
				{name: "unmapped", magicIP: tn.unusedMagicIP, expectICMPUnreachable: true},
				{name: "unroutable-transit-ip", magicIP: tn.unroutableMagicIP, expectICMPUnreachable: false},
			} {
				t.Run(mc.name, func(t *testing.T) {
					dph := tn.newClientDatapath(t, false)
					chtun, tun := newChannelTUN(t)
					inbound := drainInbound(t, chtun)

					src := netip.AddrPortFrom(tn.clientSrcIP, clientPort)
					dst := netip.AddrPortFrom(mc.magicIP, serverPort)
					p := tn.udpPacket(src, dst)
					if got, want := dph.HandlePacketFromTunDevice(p, tun), filter.Drop; got != want {
						t.Fatalf("unexpected filter response: got %v, want %v", got, want)
					}
					// The dropped packet itself must be left untouched, since the
					// injected error quotes it.
					tn.checkPacket(t, p, src, dst)

					// Any injection happens inside HandlePacketFromTunDevice,
					// which has already returned, so an unwanted packet is
					// already on its way to the drain and a short grace period
					// is enough to catch it. Only the case that expects a packet
					// needs room for a slow machine.
					wait := 100 * time.Millisecond
					if mc.expectICMPUnreachable {
						wait = 5 * time.Second
					}
					var injected []byte
					select {
					case injected = <-inbound:
					case <-time.After(wait):
					}
					if got := injected != nil; got != mc.expectICMPUnreachable {
						t.Fatalf("injected a packet = %v, want %v (packet: % x)", got, mc.expectICMPUnreachable, injected)
					}
					if mc.expectICMPUnreachable {
						// The error should appear to come from the unreachable Magic IP,
						// addressed back to the original sender.
						tn.checkICMPUnreachable(t, injected, mc.magicIP, tn.clientSrcIP, p)
					}
				})
			}
		})
	}
}

// TestClientFlowRecoversWhenTransitIPBecomesRoutable covers the recovery that
// dropping a packet to an unroutable Transit IP, rather than answering it with
// an ICMP error, is meant to buy. A packet sent before the Transit IP reaches
// WireGuard is dropped silently, and the application's retransmit, once the
// registration has landed, is DNATed to the Transit IP and forwarded.
//
// The drop has to leave nothing behind in the client flow table. An entry
// there would match the retransmit at the top of HandlePacketFromTunDevice,
// which never consults the mapping again, so a window that is supposed to last
// one PeerAPI round trip would instead black-hole the flow for good.
func TestClientFlowRecoversWhenTransitIPBecomesRoutable(t *testing.T) {
	const clientPort, serverPort = 1234, 80

	for _, tn := range testNets {
		t.Run(tn.name, func(t *testing.T) {
			// Starts out mapped but not yet installed in WireGuard, the state
			// a Magic IP is in between the DNS response that assigned it and
			// the connector acknowledging its Transit IP.
			var routable atomic.Bool
			mock := &testConn25{}
			mock.clientPrepareNewFlowForMagicIPFn = func(mip netip.Addr) (netip.Addr, error) {
				if mip != tn.magicIP {
					return netip.Addr{}, nil
				}
				if !routable.Load() {
					return netip.Addr{}, ErrTransitIPNotRoutable
				}
				return tn.transitIP, nil
			}
			dph := newDatapathHandler(mock, t.Logf)
			chtun, tun := newChannelTUN(t)

			// Nothing should be injected at any point here. Drain anyway, so
			// that a regression that injects fails the test instead of
			// deadlocking HandlePacketFromTunDevice on the unread packet.
			injected := drainInbound(t, chtun)

			src := netip.AddrPortFrom(tn.clientSrcIP, clientPort)
			dst := netip.AddrPortFrom(tn.magicIP, serverPort)

			// Before the Transit IP is routable the packet is dropped, and the
			// flow table is left as empty as it was found.
			p := tn.udpPacket(src, dst)
			if got, want := dph.HandlePacketFromTunDevice(p, tun), filter.Drop; got != want {
				t.Fatalf("before the transit IP is routable: got filter response %v, want %v", got, want)
			}
			tn.checkPacket(t, p, src, dst)
			if _, ok := dph.clientFlowTable.LookupFromTunDevice(flowtrack.MakeTuple(p.IPProto, src, dst)); ok {
				t.Fatal("the dropped packet installed a client flow, and the retransmit would match instead of remapping")
			}

			// The registration lands, and the retransmit of the same packet is
			// DNATed to the Transit IP and passed along.
			routable.Store(true)
			p = tn.udpPacket(src, dst)
			if got, want := dph.HandlePacketFromTunDevice(p, tun), filter.Accept; got != want {
				t.Fatalf("after the transit IP is routable: got filter response %v, want %v", got, want)
			}
			tn.checkPacket(t, p, src, netip.AddrPortFrom(tn.transitIP, serverPort))

			select {
			case pkt := <-injected:
				t.Errorf("unexpected injected packet: % x", pkt)
			case <-time.After(100 * time.Millisecond):
			}
		})
	}
}

func TestHandlePacketFromWireGuard(t *testing.T) {
	const clientPort, serverPort = 1234, 80

	for _, tn := range testNets {
		tests := []struct {
			description            string
			src                    netip.AddrPort
			dst                    netip.AddrPort
			throwMappingErr        bool
			expectedSrc            netip.AddrPort
			expectedDst            netip.AddrPort
			expectedFilterResponse filter.Response
			expectedInjectedPkt    []byte
		}{
			{
				description:            "accept-and-nat-new-connector-flow-mapped-src-and-transit-ip",
				src:                    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				dst:                    netip.AddrPortFrom(tn.transitIP, serverPort),
				expectedSrc:            netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedDst:            netip.AddrPortFrom(tn.realIP, serverPort),
				expectedFilterResponse: filter.Accept,
			},
			{
				description:            "drop-unmapped-src-and-transit-ip",
				src:                    netip.AddrPortFrom(tn.unknownSrcIP, clientPort),
				dst:                    netip.AddrPortFrom(tn.transitIP, serverPort),
				expectedSrc:            netip.AddrPortFrom(tn.unknownSrcIP, clientPort),
				expectedDst:            netip.AddrPortFrom(tn.transitIP, serverPort),
				expectedFilterResponse: filter.Drop,
				expectedInjectedPkt: packet.Generate(packet.TailscaleRejectedHeader{
					IPSrc:  tn.transitIP,
					IPDst:  tn.unknownSrcIP,
					Proto:  ipproto.UDP,
					Src:    netip.AddrPortFrom(tn.unknownSrcIP, clientPort),
					Dst:    netip.AddrPortFrom(tn.transitIP, serverPort),
					Reason: packet.RejectedDueToUnknownAppConnectorTransitIP,
				}, nil),
			},
			{
				description:            "drop-ungranted-port",
				src:                    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				dst:                    netip.AddrPortFrom(tn.transitIP, serverPort+1),
				expectedSrc:            netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedDst:            netip.AddrPortFrom(tn.transitIP, serverPort+1),
				expectedFilterResponse: filter.Drop,
				// The grant is what denied this, so the sender is told the
				// packet was dropped by policy rather than that its mapping
				// went away: there is nothing for it to re-register.
				expectedInjectedPkt: packet.Generate(packet.TailscaleRejectedHeader{
					IPSrc:  tn.transitIP,
					IPDst:  tn.clientSrcIP,
					Proto:  ipproto.UDP,
					Src:    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
					Dst:    netip.AddrPortFrom(tn.transitIP, serverPort+1),
					Reason: packet.RejectedDueToACLs,
				}, nil),
			},
			{
				description:            "accept-dont-nat-other-mapping-error",
				src:                    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				dst:                    netip.AddrPortFrom(tn.transitIP, serverPort),
				throwMappingErr:        true,
				expectedSrc:            netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedDst:            netip.AddrPortFrom(tn.transitIP, serverPort),
				expectedFilterResponse: filter.Accept,
			},
			{
				description:            "accept-dont-nat-uninteresting-connector-side",
				src:                    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				dst:                    netip.AddrPortFrom(tn.realIP, serverPort),
				expectedSrc:            netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedDst:            netip.AddrPortFrom(tn.realIP, serverPort),
				expectedFilterResponse: filter.Accept,
			},
			{
				description:            "accept-dont-nat-uninteresting-client-side",
				src:                    netip.AddrPortFrom(tn.realIP, serverPort),
				dst:                    netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedSrc:            netip.AddrPortFrom(tn.realIP, serverPort),
				expectedDst:            netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				expectedFilterResponse: filter.Accept,
			},
		}

		t.Run(tn.name, func(t *testing.T) {
			for _, tt := range tests {
				t.Run(tt.description, func(t *testing.T) {
					dph := tn.newConnectorDatapath(t, tt.throwMappingErr)
					tun := newFakeTUN(t)
					p := tn.udpPacket(tt.src, tt.dst)

					if want, got := tt.expectedFilterResponse, dph.HandlePacketFromWireGuard(p, tun); want != got {
						t.Errorf("unexpected filter response: want %v, got %v", want, got)
					}
					tn.checkPacket(t, p, tt.expectedSrc, tt.expectedDst)
					if tt.expectedInjectedPkt != nil {
						slab := make([]byte, (2*wgtun.ReadPacketSpacing)+(2*(1<<16-1)))
						packets := make([]wgtun.ReadPacket, 1)
						n, err := tun.InjectionQueue().Read(slab, packets)
						if err != nil {
							t.Errorf("error reading injected packet: %v", err)
						}
						if n != 1 {
							t.Errorf("expected to read 1 packet, got %d", n)
						}
						if want, got := tt.expectedInjectedPkt, slab[packets[0].Offset:packets[0].Offset+packets[0].Size]; !bytes.Equal(want, got) {
							t.Errorf("unexpected contents of injected packet: want %+x, got %+x", want, got)
						}
					}
				})
			}
		})
	}
}

func TestClientFlowCache(t *testing.T) {
	const clientPort, serverPort = 1234, 80

	for _, tn := range testNets {
		t.Run(tn.name, func(t *testing.T) {
			getTransitIPCalled := false

			mock := &testConn25{}
			mock.clientPrepareNewFlowForMagicIPFn = func(mip netip.Addr) (netip.Addr, error) {
				if getTransitIPCalled {
					t.Errorf("ClientPrepareNewFlowForMagicIP unexpectedly called more than once")
				}
				getTransitIPCalled = true
				return tn.transitIP, nil
			}
			dph := newDatapathHandler(mock, t.Logf)
			tun := newFakeTUN(t)

			newOutgoing := func() *packet.Parsed {
				return tn.udpPacket(
					netip.AddrPortFrom(tn.clientSrcIP, clientPort),
					netip.AddrPortFrom(tn.magicIP, serverPort),
				)
			}

			o1 := newOutgoing()
			if dph.HandlePacketFromTunDevice(o1, tun) != filter.Accept {
				t.Errorf("first call to HandlePacketFromTunDevice was not accepted")
			}
			tn.checkPacket(t, o1,
				netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				netip.AddrPortFrom(tn.transitIP, serverPort))
			// The second call should use the cache.
			o2 := newOutgoing()
			if dph.HandlePacketFromTunDevice(o2, tun) != filter.Accept {
				t.Errorf("second call to HandlePacketFromTunDevice was not accepted")
			}
			tn.checkPacket(t, o2,
				netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				netip.AddrPortFrom(tn.transitIP, serverPort))

			// Return traffic should have the Transit IP as the source,
			// and be SNATed to the Magic IP.
			incoming := tn.udpPacket(
				netip.AddrPortFrom(tn.transitIP, serverPort),
				netip.AddrPortFrom(tn.clientSrcIP, clientPort),
			)

			if dph.HandlePacketFromWireGuard(incoming, tun) != filter.Accept {
				t.Errorf("call to HandlePacketFromWireGuard was not accepted")
			}
			tn.checkPacket(t, incoming,
				netip.AddrPortFrom(tn.magicIP, serverPort),
				netip.AddrPortFrom(tn.clientSrcIP, clientPort))
		})
	}
}

// TestClientFlowUnusableTransitIPDropped verifies the defensive measure against
// a flow with a Transit IP that can't be written into the packet.
func TestClientFlowUnusableTransitIPDropped(t *testing.T) {
	const clientPort, serverPort = 1234, 80

	for _, tn := range testNets {
		t.Run(tn.name, func(t *testing.T) {
			for _, tt := range []struct {
				name      string
				transitIP netip.Addr
			}{
				{"invalid", netip.Addr{}},
				{"wrong-family", tn.otherFamilyTransitIP},
			} {
				t.Run(tt.name, func(t *testing.T) {
					mock := &testConn25{countsInvalidTransitIP: true}
					mock.clientPrepareNewFlowForMagicIPFn = func(netip.Addr) (netip.Addr, error) {
						return tt.transitIP, nil
					}
					dph := newDatapathHandler(mock, t.Logf)
					chtun, tun := newChannelTUN(t)
					inbound := drainInbound(t, chtun)

					src := netip.AddrPortFrom(tn.clientSrcIP, clientPort)
					dst := netip.AddrPortFrom(tn.magicIP, serverPort)
					p := tn.udpPacket(src, dst)
					if got, want := dph.HandlePacketFromTunDevice(p, tun), filter.Drop; got != want {
						t.Fatalf("unexpected filter response: got %v, want %v", got, want)
					}
					// The dropped packet itself must be left untouched, since the
					// injected error quotes it.
					tn.checkPacket(t, p, src, dst)

					var injected []byte
					select {
					case injected = <-inbound:
					case <-time.After(1 * time.Second):
						t.Fatal("timed out waiting for injected ICMP packet")
					}
					tn.checkICMPUnreachable(t, injected, tn.magicIP, tn.clientSrcIP, p)
				})
			}
		})
	}
}

func TestConnectorFlowCache(t *testing.T) {
	const clientPort, serverPort = 1234, 80

	for _, tn := range testNets {
		t.Run(tn.name, func(t *testing.T) {
			getRealIPCalled := false

			mock := &testConn25{}
			mock.connectorRealIPForTransitIPConnectionFn = func(*packet.Parsed) (netip.Addr, error) {
				if getRealIPCalled {
					t.Errorf("ConnectorRealIPForTransitIPConnection unexpectedly called more than once")
				}
				getRealIPCalled = true
				return tn.realIP, nil
			}
			dph := newDatapathHandler(mock, t.Logf)
			tun := newFakeTUN(t)

			newOutgoing := func() *packet.Parsed {
				return tn.udpPacket(
					netip.AddrPortFrom(tn.clientSrcIP, clientPort),
					netip.AddrPortFrom(tn.transitIP, serverPort),
				)
			}

			o1 := newOutgoing()
			if dph.HandlePacketFromWireGuard(o1, tun) != filter.Accept {
				t.Errorf("first call to HandlePacketFromWireGuard was not accepted")
			}
			tn.checkPacket(t, o1,
				netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				netip.AddrPortFrom(tn.realIP, serverPort))
			// The second call should use the cache.
			o2 := newOutgoing()
			if dph.HandlePacketFromWireGuard(o2, tun) != filter.Accept {
				t.Errorf("second call to HandlePacketFromWireGuard was not accepted")
			}
			tn.checkPacket(t, o2,
				netip.AddrPortFrom(tn.clientSrcIP, clientPort),
				netip.AddrPortFrom(tn.realIP, serverPort))

			// Return traffic should have the Real IP as the source,
			// and be SNATed to the Transit IP.
			incoming := tn.udpPacket(
				netip.AddrPortFrom(tn.realIP, serverPort),
				netip.AddrPortFrom(tn.clientSrcIP, clientPort),
			)

			if dph.HandlePacketFromTunDevice(incoming, tun) != filter.Accept {
				t.Errorf("call to HandlePacketFromTunDevice was not accepted")
			}
			tn.checkPacket(t, incoming,
				netip.AddrPortFrom(tn.transitIP, serverPort),
				netip.AddrPortFrom(tn.clientSrcIP, clientPort))
		})
	}
}

// TestConnectorGrantDenialInstallsNoFlow checks that a packet the grant does
// not permit leaves nothing behind in the flow table. A flow installed for a
// denied packet would be a flow that answers the next one without asking
// anybody, which is the whole mechanism this check sits in front of.
func TestConnectorGrantDenialInstallsNoFlow(t *testing.T) {
	const clientPort = 1234

	for _, tn := range testNets {
		t.Run(tn.name, func(t *testing.T) {
			mock := tn.newConnectorConn25(t, false)
			resolved := 0
			inner := mock.connectorRealIPForTransitIPConnectionFn
			mock.connectorRealIPForTransitIPConnectionFn = func(p *packet.Parsed) (netip.Addr, error) {
				resolved++
				return inner(p)
			}
			dph := newDatapathHandler(mock, t.Logf)
			tun := newFakeTUN(t)

			ungranted := netip.AddrPortFrom(tn.transitIP, connectorGrantedPort+1)
			for i := range 2 {
				p := tn.udpPacket(netip.AddrPortFrom(tn.clientSrcIP, clientPort), ungranted)
				if got := dph.HandlePacketFromWireGuard(p, tun); got != filter.Drop {
					t.Fatalf("packet %d: HandlePacketFromWireGuard = %v, want %v", i, got, filter.Drop)
				}
			}
			// Both packets had to be resolved. One resolution would mean the
			// first denial installed a flow that carried the second.
			if resolved != 2 {
				t.Errorf("resolved %d times, want 2; a denied packet installed a flow", resolved)
			}
		})
	}
}

func newFakeTUN(t *testing.T) *tstun.Wrapper {
	t.Helper()
	return newWrappedTUN(t, tstun.NewFake())
}

// newChannelTUN is like newFakeTUN, but backed by a channel-based TUN device
// whose Inbound queue captures packets injected toward the local host (e.g. via
// InjectInboundCopy), so tests can observe them.
func newChannelTUN(t *testing.T) (*tuntest.ChannelTUN, *tstun.Wrapper) {
	t.Helper()

	chtun := tuntest.NewChannelTUN()
	return chtun, newWrappedTUN(t, chtun.TUN())
}

// drainInbound returns a channel delivering the first packet the datapath
// injects toward the local host, if it injects one at all. It keeps draining
// for the rest of the test after that first packet, and drops what it drains.
func drainInbound(t *testing.T, chtun *tuntest.ChannelTUN) <-chan []byte {
	t.Helper()

	got := make(chan []byte, 1)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case pkt, ok := <-chtun.Inbound:
				if !ok { // the TUN was closed
					return
				}
				select {
				case got <- pkt:
				default:
				}
			case <-done:
				return
			}
		}
	}()
	return got
}

// newWrappedTUN wraps dev in a started [tstun.Wrapper]. We're not testing the
// filter, so it installs one that allows everything through, in both address
// families.
func newWrappedTUN(t *testing.T, dev wgtun.Device) *tstun.Wrapper {
	t.Helper()

	reg := new(usermetric.Registry)
	bus := eventbustest.NewBus(t)
	tun := tstun.Wrap(t.Logf, dev, reg, bus)

	protos := views.SliceOf([]ipproto.Proto{
		ipproto.TCP,
		ipproto.UDP,
		ipproto.ICMPv4,
		ipproto.ICMPv6,
	})
	allIPs := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),
		netip.MustParsePrefix("::/0"),
	}
	var sb netipx.IPSetBuilder
	dsts := make([]filtertype.NetPortRange, 0, len(allIPs))
	for _, pfx := range allIPs {
		sb.AddPrefix(pfx)
		dsts = append(dsts, filtertype.NetPortRange{Net: pfx, Ports: filtertype.AllPorts})
	}
	matches := []filter.Match{
		{
			IPProto: protos,
			Srcs:    allIPs,
			Dsts:    dsts,
		},
	}
	ipSet, _ := sb.IPSet()
	tun.SetFilter(filter.New(matches, nil, ipSet, ipSet, nil, t.Logf))

	tun.Start()
	t.Cleanup(func() { tun.Close() })
	return tun
}

// TestUnmappedTransitIPRejectWithFullInjectionQueue verifies that the TSMP
// rejection of an unmapped Transit IP flow does not block when the injection
// queue is full and its reader is not draining it. The rejection is generated
// while processing an inbound packet, on the same goroutine that wireguard-go
// requires to complete before peer teardown can finish; a blocking injection
// here deadlocks peer removal against inbound packet processing, as in
// tailscale/corp#45544.
//
// The full queue is the only blocking operation on this path, so after
// synctest.Wait the call either returned or is provably stuck on the queue;
// no timeout is needed. A regressed, blocking sender is unblocked by closing
// the TUN before failing, so the bubble can settle.
func TestUnmappedTransitIPRejectWithFullInjectionQueue(t *testing.T) {
	const clientPort, serverPort = 1234, 80

	for _, tn := range testNets {
		t.Run(tn.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dph := tn.newConnectorDatapath(t, false)
				tun := newFakeTUN(t)
				p := tn.udpPacket(
					netip.AddrPortFrom(tn.unknownSrcIP, clientPort),
					netip.AddrPortFrom(tn.transitIP, serverPort),
				)

				// Fill the injection queue (depth 1) and leave it unread,
				// as its reader may be blocked behind wireguard-go's
				// device.peers lock held by RemovePeer.
				if err := tun.TryInjectOutbound(tn.udpPacket(
					netip.AddrPortFrom(tn.clientSrcIP, clientPort),
					netip.AddrPortFrom(tn.magicIP, serverPort),
				).Buffer()); err != nil {
					t.Fatal(err)
				}

				done := make(chan filter.Response, 1)
				go func() { done <- dph.HandlePacketFromWireGuard(p, tun) }()
				synctest.Wait()
				select {
				case res := <-done:
					if res != filter.Drop {
						t.Fatalf("unmapped Transit IP flow = %v, want Drop", res)
					}
				default:
					tun.Close()
					synctest.Wait()
					t.Fatal("reject generation blocked on a full injection queue")
				}
			})
		})
	}
}
