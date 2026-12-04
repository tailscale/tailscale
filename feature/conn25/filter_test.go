// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"net/netip"
	"testing"

	"github.com/google/go-cmp/cmp"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/appctype"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/views"
)

// mustProtoPortRanges builds the grant values a peer holds for an app.
func mustProtoPortRanges(t *testing.T, ss ...string) views.Slice[tailcfg.ProtoPortRange] {
	t.Helper()
	var out []tailcfg.ProtoPortRange
	for _, s := range ss {
		var p tailcfg.ProtoPortRange
		if err := p.UnmarshalText([]byte(s)); err != nil {
			t.Fatalf("parsing %q: %v", s, err)
		}
		out = append(out, p)
	}
	return views.SliceOf(out)
}

func TestProtoPortRangesAllow(t *testing.T) {
	pprs := func(ss ...string) views.Slice[tailcfg.ProtoPortRange] {
		return mustProtoPortRanges(t, ss...)
	}

	src := netip.MustParseAddr("100.64.0.1")
	dst := netip.MustParseAddr("169.254.0.1")

	pkt := func(ver uint8, proto ipproto.Proto, port uint16, flags packet.TCPFlag) packet.Parsed {
		return packet.Parsed{
			IPVersion: ver,
			IPProto:   proto,
			Src:       netip.AddrPortFrom(src, 12345),
			Dst:       netip.AddrPortFrom(dst, port),
			TCPFlags:  flags,
		}
	}
	tcpSyn := func(port uint16) packet.Parsed { return pkt(4, ipproto.TCP, port, packet.TCPSyn) }
	tcp := func(port uint16, flags packet.TCPFlag) packet.Parsed { return pkt(4, ipproto.TCP, port, flags) }
	udp := func(port uint16) packet.Parsed { return pkt(4, ipproto.UDP, port, 0) }
	sctp := func(port uint16) packet.Parsed { return pkt(4, ipproto.SCTP, port, 0) }

	// IsEchoResponse and IsError read the packet body, so ICMP cases need real
	// bytes rather than a hand-built [packet.Parsed].
	icmp4 := func(typ packet.ICMP4Type) packet.Parsed {
		buf := packet.Generate(packet.ICMP4Header{
			IP4Header: packet.IP4Header{Src: src, Dst: dst},
			Type:      typ,
			Code:      packet.ICMP4NoCode,
		}, []byte("payload!!"))
		var p packet.Parsed
		p.Decode(buf)
		if p.IPProto != ipproto.ICMPv4 {
			t.Fatalf("test setup error: built an %v packet, want ICMPv4", p.IPProto)
		}
		return p
	}

	// gre is a protocol that carries no port and gets no special handling.
	const gre = ipproto.Proto(47)

	tests := []struct {
		name   string
		ranges views.Slice[tailcfg.ProtoPortRange]
		p      packet.Parsed
		want   bool
	}{
		{"tcp-syn-match", pprs("tcp:443"), tcpSyn(443), true},
		{"tcp-syn-wrong-port", pprs("tcp:443"), tcpSyn(80), false},
		{"tcp-syn-wrong-proto", pprs("udp:443"), tcpSyn(443), false},
		{"tcp-syn-protoless", pprs("80"), tcpSyn(80), true},
		{"tcp-syn-wildcard", pprs("*"), tcpSyn(1), true},
		{"tcp-syn-any-port", pprs("tcp:*"), tcpSyn(9999), true},
		{"tcp-syn-range-first", pprs("tcp:80-90"), tcpSyn(80), true},
		{"tcp-syn-range-last", pprs("tcp:80-90"), tcpSyn(90), true},
		{"tcp-syn-range-low", pprs("tcp:80-90"), tcpSyn(79), false},
		{"tcp-syn-range-high", pprs("tcp:80-90"), tcpSyn(91), false},
		{"tcp-syn-empty-grant", pprs(), tcpSyn(443), false},
		{"tcp-syn-union-first", pprs("tcp:443", "udp:53"), tcpSyn(443), true},
		{"tcp-syn-union-neither", pprs("tcp:443", "udp:53"), tcpSyn(53), false},

		// Unlike RunIn, a packet that is not a lone SYN is held to the grant
		// too. Every packet of a session carries the app's port, so the ones
		// continuing a permitted session still pass...
		{"tcp-ack-granted-port", pprs("tcp:443"), tcp(443, packet.TCPAck), true},
		{"tcp-fin-granted-port", pprs("tcp:443"), tcp(443, packet.TCPFin), true},
		{"tcp-rst-granted-port", pprs("tcp:443"), tcp(443, packet.TCPRst), true},
		// ...while one aimed at a port the grant does not name does not, so a
		// peer cannot ACK-scan the app around the grant.
		{"tcp-ack-ungranted-port", pprs("tcp:443"), tcp(22, packet.TCPAck), false},
		{"tcp-ack-empty-grant", pprs(), tcp(22, packet.TCPAck), false},
		{"tcp-syn-ack-ungranted-port", pprs("tcp:443"), tcp(22, packet.TCPSynAck), false},
		{"tcp-rst-ungranted-port", pprs("tcp:443"), tcp(22, packet.TCPRst), false},

		{"udp-match", pprs("udp:53"), udp(53), true},
		{"udp-wrong-port", pprs("udp:53"), udp(54), false},
		{"udp-protoless", pprs("80"), udp(80), true},
		{"udp-empty-grant", pprs(), udp(53), false},
		{"udp-protoless-allowed", pprs("9"), udp(9), true},

		// Any grant at all permits ICMP, since ICMP carries no port for a
		// grant to name, and an empty grant permits none of it. The ICMP type
		// does not enter into it either way: unlike RunIn, responses and
		// errors are not admitted around the grant, there being no return
		// traffic on this path for that to serve.
		{"icmp4-request-with-grant", pprs("tcp:443"), icmp4(packet.ICMP4EchoRequest), true},
		{"icmp4-echo-reply-with-grant", pprs("tcp:443"), icmp4(packet.ICMP4EchoReply), true},
		{"icmp4-unreachable-with-grant", pprs("tcp:443"), icmp4(packet.ICMP4Unreachable), true},
		{"icmp4-request-empty-grant", pprs(), icmp4(packet.ICMP4EchoRequest), false},
		{"icmp4-echo-reply-empty-grant", pprs(), icmp4(packet.ICMP4EchoReply), false},
		{"icmp4-unreachable-empty-grant", pprs(), icmp4(packet.ICMP4Unreachable), false},
		// An ICMP protocol that disagrees with the packet's IP version is
		// refused rather than falling through to the default case.
		{"icmp6-on-ipv4", pprs("*"), pkt(4, ipproto.ICMPv6, 0, 0), false},
		{"icmp4-on-ipv6", pprs("*"), pkt(6, ipproto.ICMPv4, 0, 0), false},

		// Only the protocols the datapath can map to a transit IP are answered
		// for, so no grant permits anything else however it is written.
		{"sctp-granted-by-number", pprs("132:9"), sctp(9), false},
		{"sctp-protoless-grant", pprs("9"), sctp(9), false},
		{"gre-granted-by-number", pprs("47:*"), pkt(4, gre, 0, 0), false},
		{"gre-wildcard-grant", pprs("*"), pkt(4, gre, 0, 0), false},
		{"tsmp-granted-by-number", pprs("99:*"), pkt(4, ipproto.TSMP, 0, 0), false},
		{"tsmp-wildcard-grant", pprs("*"), pkt(4, ipproto.TSMP, 0, 0), false},
		{"tsmp-ipv6", pprs("*"), pkt(6, ipproto.TSMP, 0, 0), false},
		{"tsmp-empty-grant", pprs(), pkt(4, ipproto.TSMP, 0, 0), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := protoPortRangesAllow(tt.ranges, tt.p); got != tt.want {
				t.Errorf("protoPortRangesAllow(%v, %v) = %v, want %v",
					tt.ranges, &tt.p, got, tt.want)
			}
		})
	}
}

// TestConnectorGrantEnforcement checks [connector.realIPForTransitIPConnection],
// which the datapath consults for the first packet of a flow, holds peers to
// the protocols and ports their grant for the app permits, and reports a transit IP
// with no registered mapping as unmapped rather than as a denial, so the datapath can answer with
// the re-registration TSMP.
//
// The per-protocol matching itself is covered in more detail by [TestProtoPortRangesAllow].
func TestConnectorGrantEnforcement(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	otherPeerIP := netip.MustParseAddr("100.64.0.2")

	transitIP := netip.MustParseAddr("192.0.2.1")
	unmappedTransitIP := netip.MustParseAddr("192.0.2.2")
	destIP := netip.MustParseAddr("203.0.113.1")

	type probe struct {
		proto ipproto.Proto
		port  uint16
		// flags are the packet's TCP flags. A TCP probe that names none is
		// sent as a lone SYN.
		flags packet.TCPFlag
		dst   netip.Addr // defaults to transitIP
		src   netip.Addr // defaults to peerIP
		want  transitIPVerdict
	}

	tests := []struct {
		name  string
		grant []tailcfg.RawMessage
		// noRegister skips registering the transit IP mapping, leaving the
		// connector with nothing to look up for it.
		noRegister bool
		probes     []probe
	}{
		{
			name:  "wildcard",
			grant: []tailcfg.RawMessage{`"*"`},
			probes: []probe{
				{proto: ipproto.TCP, port: 443, want: transitIPAllowed},
				{proto: ipproto.TCP, port: 80, want: transitIPAllowed},
				{proto: ipproto.UDP, port: 53, want: transitIPAllowed},
				{proto: ipproto.ICMPv4, want: transitIPAllowed},
			},
		},
		{
			name:  "tcp-443",
			grant: []tailcfg.RawMessage{`"tcp:443"`},
			probes: []probe{
				{proto: ipproto.TCP, port: 443, want: transitIPAllowed},
				{proto: ipproto.TCP, port: 80, want: transitIPDenied},
				{proto: ipproto.TCP, port: 442, want: transitIPDenied},
				{proto: ipproto.TCP, port: 444, want: transitIPDenied},
				{proto: ipproto.UDP, port: 443, want: transitIPDenied},
				// ICMP has no port, so any grant at all permits it.
				{proto: ipproto.ICMPv4, want: transitIPAllowed},
			},
		},
		{
			name:  "protoless-port",
			grant: []tailcfg.RawMessage{`"80"`},
			probes: []probe{
				{proto: ipproto.TCP, port: 80, want: transitIPAllowed},
				{proto: ipproto.UDP, port: 80, want: transitIPAllowed},
				{proto: ipproto.TCP, port: 443, want: transitIPDenied},
				// A protocol-less range covers TCP and UDP, not SCTP.
				{proto: ipproto.SCTP, port: 80, want: transitIPDenied},
			},
		},
		{
			// A packet that is not a lone SYN is held to the grant's ports
			// too. Reaching here at all means the datapath found no flow for
			// it, so there is no established session for it to belong to.
			name:  "tcp-non-syn-held-to-ports",
			grant: []tailcfg.RawMessage{`"tcp:443"`},
			probes: []probe{
				{proto: ipproto.TCP, port: 443, flags: packet.TCPAck, want: transitIPAllowed},
				{proto: ipproto.TCP, port: 22, flags: packet.TCPAck, want: transitIPDenied},
				{proto: ipproto.TCP, port: 22, flags: packet.TCPSynAck, want: transitIPDenied},
				{proto: ipproto.TCP, port: 22, flags: packet.TCPSyn, want: transitIPDenied},
			},
		},
		{
			name:  "port-range",
			grant: []tailcfg.RawMessage{`"tcp:8000-8100"`},
			probes: []probe{
				{proto: ipproto.TCP, port: 7999, want: transitIPDenied},
				{proto: ipproto.TCP, port: 8000, want: transitIPAllowed},
				{proto: ipproto.TCP, port: 8050, want: transitIPAllowed},
				{proto: ipproto.TCP, port: 8100, want: transitIPAllowed},
				{proto: ipproto.TCP, port: 8101, want: transitIPDenied},
			},
		},
		{
			name:  "union-of-values",
			grant: []tailcfg.RawMessage{`"tcp:443"`, `"udp:53"`},
			probes: []probe{
				{proto: ipproto.TCP, port: 443, want: transitIPAllowed},
				{proto: ipproto.UDP, port: 53, want: transitIPAllowed},
				{proto: ipproto.UDP, port: 443, want: transitIPDenied},
				{proto: ipproto.TCP, port: 53, want: transitIPDenied},
			},
		},
		{
			name:  "empty-grant-permits-nothing",
			grant: []tailcfg.RawMessage{},
			probes: []probe{
				{proto: ipproto.TCP, port: 443, want: transitIPDenied},
				{proto: ipproto.UDP, port: 53, want: transitIPDenied},
				{proto: ipproto.ICMPv4, want: transitIPDenied},
				{proto: ipproto.TSMP, want: transitIPDenied},
			},
		},
		{
			// Without a mapping the connector has no grant to judge the
			// packet by, and reports that rather than a denial, so the
			// datapath tells the client to re-register.
			name:       "no-mapping-registered",
			grant:      []tailcfg.RawMessage{`"tcp:443"`},
			noRegister: true,
			probes: []probe{
				{proto: ipproto.TCP, port: 443, dst: unmappedTransitIP, want: transitIPUnmapped},
				{proto: ipproto.TCP, port: 80, dst: unmappedTransitIP, want: transitIPUnmapped},
			},
		},
		{
			// A mapping registered by one peer says nothing about another,
			// which lands in the no-mapping case above.
			name:  "different-peer",
			grant: []tailcfg.RawMessage{`"tcp:443"`},
			probes: []probe{
				{proto: ipproto.TCP, port: 80, src: otherPeerIP, want: transitIPUnmapped},
				{proto: ipproto.TCP, port: 443, src: otherPeerIP, want: transitIPUnmapped},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn25(t.Logf)
			c.reconfig(&config{
				isConfigured: true,
				appsByName:   map[string]appctype.AppConnectorAttr{appName: {}},
				ipSets:       ipSets{v4Transit: mustIPSetFromPrefix("192.0.2.0/24")},
			})

			if !tt.noRegister {
				peerCap := tailcfg.PeerCapMap{
					peercap.Conn25Prefix.ToAttribute(appName): tt.grant,
				}
				resp := c.handleConnectorTransitIPRequest(peerNode, peerCap, ConnectorTransitIPRequest{
					TransitIPs: []TransitIPRequest{withValidDstToken(t, c.connector, TransitIPRequest{
						TransitIP:     transitIP,
						DestinationIP: destIP,
						App:           appName,
					})},
				})
				if len(resp.TransitIPs) != 1 || resp.TransitIPs[0].Code != OK {
					t.Fatalf("registration failed: %+v", resp.TransitIPs)
				}
			}

			for _, p := range tt.probes {
				src, dst := p.src, p.dst
				if !src.IsValid() {
					src = peerIP
				}
				if !dst.IsValid() {
					dst = transitIP
				}
				flags := p.flags
				if p.proto == ipproto.TCP && flags == 0 {
					flags = packet.TCPSyn
				}
				gotAddr, got := c.connector.realIPForTransitIPConnection(&packet.Parsed{
					IPVersion: 4,
					IPProto:   p.proto,
					TCPFlags:  flags,
					Src:       netip.AddrPortFrom(src, 12345),
					Dst:       netip.AddrPortFrom(dst, p.port),
				})
				if got != p.want {
					t.Errorf("realIPForTransitIPConnection(%v %v -> %v:%d) verdict = %v, want %v",
						p.proto, src, dst, p.port, got, p.want)
					continue
				}
				// Only an allowed packet gets somewhere to go.
				wantAddr := netip.Addr{}
				if got == transitIPAllowed {
					wantAddr = destIP
				}
				if gotAddr != wantAddr {
					t.Errorf("realIPForTransitIPConnection(%v %v -> %v:%d) addr = %v, want %v",
						p.proto, src, dst, p.port, gotAddr, wantAddr)
				}
			}
		})
	}
}

// TestConnectorGrantRegistration checks that the grant's values are decoded
// and stored with the mapping, and that a grant that cannot be decoded is
// refused outright rather than registered under a partial interpretation.
func TestConnectorGrantRegistration(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	transitIP := netip.MustParseAddr("192.0.2.1")

	tests := []struct {
		name      string
		grant     []tailcfg.RawMessage
		omitCap   bool
		wantCode  TransitIPResponseCode
		wantMsg   string
		wantPorts []tailcfg.ProtoPortRange
	}{
		{
			name:      "proto-and-port",
			grant:     []tailcfg.RawMessage{`"tcp:443"`},
			wantCode:  OK,
			wantPorts: []tailcfg.ProtoPortRange{{Proto: int(ipproto.TCP), Ports: tailcfg.PortRange{First: 443, Last: 443}}},
		},
		{
			name:      "wildcard",
			grant:     []tailcfg.RawMessage{`"*"`},
			wantCode:  OK,
			wantPorts: []tailcfg.ProtoPortRange{{Ports: tailcfg.PortRangeAny}},
		},
		{
			name:      "empty",
			grant:     []tailcfg.RawMessage{},
			wantCode:  OK,
			wantPorts: []tailcfg.ProtoPortRange{},
		},
		{
			name:     "unparseable",
			grant:    []tailcfg.RawMessage{`"not-a-port"`},
			wantCode: UnparseableAppPermission,
			wantMsg:  unparseableAppPermissionMessage,
		},
		{
			name:     "no-capability",
			omitCap:  true,
			wantCode: MissingAppPermission,
			wantMsg:  missingAppPermissionMessage,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn25(t.Logf)
			c.reconfig(&config{
				isConfigured: true,
				appsByName:   map[string]appctype.AppConnectorAttr{appName: {}},
				ipSets:       ipSets{v4Transit: mustIPSetFromPrefix("192.0.2.0/24")},
			})

			peerCap := tailcfg.PeerCapMap{}
			if !tt.omitCap {
				peerCap[peercap.Conn25Prefix.ToAttribute(appName)] = tt.grant
			}
			resp := c.handleConnectorTransitIPRequest(peerNode, peerCap, ConnectorTransitIPRequest{
				TransitIPs: []TransitIPRequest{withValidDstToken(t, c.connector, TransitIPRequest{
					TransitIP:     transitIP,
					DestinationIP: netip.MustParseAddr("203.0.113.1"),
					App:           appName,
				})},
			})
			if len(resp.TransitIPs) != 1 {
				t.Fatalf("got %d responses, want 1", len(resp.TransitIPs))
			}
			if got := resp.TransitIPs[0].Code; got != tt.wantCode {
				t.Errorf("code = %d, want %d", got, tt.wantCode)
			}
			if got := resp.TransitIPs[0].Message; got != tt.wantMsg {
				t.Errorf("message = %q, want %q", got, tt.wantMsg)
			}

			c.connector.mu.Lock()
			defer c.connector.mu.Unlock()
			aa, ok := c.connector.lookupAppAddrBySrcIPAndTransitIPLocked(peerIP, transitIP)
			if tt.wantCode != OK {
				// A refused request must not leave a mapping behind.
				if ok {
					t.Errorf("mapping was registered for a refused request: %+v", aa)
				}
				return
			}
			if !ok {
				t.Fatal("no mapping registered")
			}
			if diff := cmp.Diff(tt.wantPorts, aa.ports.AsSlice()); diff != "" {
				t.Errorf("stored ports mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
