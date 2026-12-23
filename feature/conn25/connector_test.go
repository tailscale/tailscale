// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"go4.org/netipx"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/tstest"
	"tailscale.com/types/appctype"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/types/views"
	"tailscale.com/util/must"
)

// uint32ToIPv4 returns n as an IPv4 address, most significant byte first.
func uint32ToIPv4(n uint32) netip.Addr {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], n)
	return netip.AddrFrom4(buf)
}

func TestConnectorExpireTransitIPs(t *testing.T) {
	const appName = "app"

	peerA := netip.MustParseAddr("100.101.101.101")
	peerANode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerA, 32)}}).View()

	peerB := netip.MustParseAddr("100.101.101.102")
	peerBNode := (&tailcfg.Node{ID: 2, Addresses: []netip.Prefix{netip.PrefixFrom(peerB, 32)}}).View()

	tipOne := netip.MustParseAddr("0.0.0.1")
	tipTwo := netip.MustParseAddr("0.0.0.2")
	tipThree := netip.MustParseAddr("0.0.0.3")
	tipFour := netip.MustParseAddr("0.0.0.4")

	c := newConn25(logger.Discard)
	c.reconfig(&config{
		isConfigured: true,
		appsByName:   map[string]appctype.AppConnectorAttr{appName: {}},
		ipSets:       ipSets{v4Transit: mustIPSetFromPrefix("0.0.0.0/15")},
	})
	clock := tstest.NewClock(tstest.ClockOpts{Start: time.Now()})
	// this would be a data race if we had started the sweeper, but we haven't.
	c.connector.clock = clock

	peerCap := tailcfg.PeerCapMap{
		peercap.Conn25Prefix.ToAttribute(appName): []tailcfg.RawMessage{`"*"`},
	}

	register := func(peer tailcfg.NodeView, tip, dst netip.Addr) {
		c.handleConnectorTransitIPRequest(peer, peerCap, ConnectorTransitIPRequest{
			TransitIPs: []TransitIPRequest{withValidDstToken(t, c.connector, TransitIPRequest{
				TransitIP:     tip,
				DestinationIP: dst,
				App:           appName,
			})},
		})
	}

	register(peerANode, tipOne, netip.MustParseAddr("203.0.113.1"))
	register(peerANode, tipFour, netip.MustParseAddr("203.0.113.4"))
	register(peerBNode, tipThree, netip.MustParseAddr("203.0.113.3"))

	clock.Advance(30 * time.Minute)
	register(peerANode, tipTwo, netip.MustParseAddr("203.0.113.2"))
	// write over the tipFour mapping, with a different dst
	register(peerANode, tipFour, netip.MustParseAddr("203.0.113.5"))

	// advance past the hour expiry time of peerA+tipOne and peerB+tipThree
	// the peerA+tipTwo and the updated peerA+tipFour registrations are still within expiry
	clock.Advance(31 * time.Minute)
	if got := c.connector.expireTransitIPs(clock.Now()); got != 2 {
		t.Fatalf("expireTransitIPs removed %d mappings, want 2", got)
	}

	c.connector.mu.Lock()
	if _, ok := c.connector.transitIPs[peerA][tipOne]; ok {
		t.Fatalf("expected tipOne %v to be removed from the map", tipOne)
	}
	if _, ok := c.connector.transitIPs[peerA][tipTwo]; !ok {
		t.Fatalf("expected tipTwo %v to remain in the map", tipTwo)
	}
	if _, ok := c.connector.transitIPs[peerB]; ok {
		t.Fatalf("expected peerB sub-map to be pruned after its only mapping expired")
	}
	c.connector.mu.Unlock()

	// advance another 30 mins, expire the other two mappings
	clock.Advance(30 * time.Minute)
	if got := c.connector.expireTransitIPs(clock.Now()); got != 2 {
		t.Fatalf("expireTransitIPs removed %d mappings, want 2", got)
	}
	c.connector.mu.Lock()
	if c.connector.expiryQueue.Len() != 0 {
		t.Fatalf("queue should be all done now")
	}
	if _, ok := c.connector.transitIPs[peerA]; ok {
		t.Fatalf("expected peerA sub-map to be pruned after all mappings expired")
	}
	c.connector.mu.Unlock()

	// Transit IPs come from the pool configured above; destinations have to
	// stay out of it, or they'd be refused for being inside a configured pool.
	// The pool is 0.0.0.0/15, so the destinations start past 0.1.255.255.
	const dstBase = 200000 // 0.3.13.64
	var i uint32
	for i = 0; i < 100003; i++ {
		tip := uint32ToIPv4(i + 10)
		dst := uint32ToIPv4(i + dstBase)
		register(peerANode, tip, dst)
	}
	// go past expiry time out
	clock.Advance(61 * time.Minute)
	if got := c.connector.expireTransitIPs(clock.Now()); got != 100000 {
		t.Fatalf("expireTransitIPs removed %d mappings, want 100000, the limit for one run", got)
	}
	c.connector.mu.Lock()
	if c.connector.expiryQueue.Len() != 3 {
		t.Fatalf("expected 3 items remaining in queue")
	}
	if len(c.connector.transitIPs[peerA]) != 3 {
		t.Fatalf("expected 3 items remaining in peerA transitIPs")
	}
	c.connector.mu.Unlock()
}

// TestConnectorDisallowedDestinations checks which destinations
// [connector.handleTransitIPRequest] refuses: the ranges
// [routelimits.IsDisallowed] covers, private addresses, and the configured
// magic and transit IP pools. Addresses just outside those ranges have to
// still be accepted, so that the checks can't pass by refusing everything.
func TestConnectorDisallowedDestinations(t *testing.T) {
	const appName = "app"

	peerV4 := netip.MustParseAddr("100.101.101.101")
	peerV6 := netip.MustParseAddr("fd7a:115c:a1e0::101")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{
		netip.PrefixFrom(peerV4, 32),
		netip.PrefixFrom(peerV6, 128),
	}}).View()

	c := newConn25(logger.Discard)
	c.reconfig(&config{
		isConfigured: true,
		appsByName:   map[string]appctype.AppConnectorAttr{appName: {}},
		ipSets: ipSets{
			v4Magic:   mustIPSetFromPrefix("203.0.113.0/24"),
			v4Transit: mustIPSetFromPrefix("198.51.100.0/24"),
			v6Magic:   mustIPSetFromPrefix("2001:db8:11::/64"),
			v6Transit: mustIPSetFromPrefix("2001:db8:22::/64"),
		},
	})

	peerCap := tailcfg.PeerCapMap{
		peercap.Conn25Prefix.ToAttribute(appName): []tailcfg.RawMessage{`"*"`},
	}

	tests := []struct {
		name     string
		dst      string
		wantCode TransitIPResponseCode
	}{
		// Destinations that have to keep working. The 172 and ULA cases sit
		// just outside the private ranges, and 192.0.2.255 is a reminder that
		// a last octet of 255 is not in itself a broadcast address.
		{name: "globally-routable-v4", dst: "192.0.2.5", wantCode: OK},
		{name: "globally-routable-v6", dst: "2001:db8:33::5", wantCode: OK},
		{name: "below-private-172", dst: "172.15.255.254", wantCode: OK},
		{name: "above-private-172", dst: "172.32.0.1", wantCode: OK},
		{name: "below-ula", dst: "fb00::1", wantCode: OK},
		{name: "above-ula", dst: "fe00::1", wantCode: OK},
		{name: "last-octet-255", dst: "192.0.2.255", wantCode: OK},

		// Loopback.
		{name: "loopback-v4", dst: "127.0.0.1", wantCode: DisallowedDestination},
		{name: "loopback-v4-other", dst: "127.1.2.3", wantCode: DisallowedDestination},
		{name: "loopback-v6", dst: "::1", wantCode: DisallowedDestination},

		// Multicast.
		{name: "multicast-v4", dst: "224.0.0.1", wantCode: DisallowedDestination},
		{name: "multicast-v4-ssdp", dst: "239.255.255.250", wantCode: DisallowedDestination},
		{name: "multicast-v6", dst: "ff02::1", wantCode: DisallowedDestination},

		// Unspecified, which Linux connect() treats as localhost.
		{name: "unspecified-v4", dst: "0.0.0.0", wantCode: DisallowedDestination},
		{name: "unspecified-v6", dst: "::", wantCode: DisallowedDestination},

		// Limited broadcast.
		{name: "broadcast-v4", dst: "255.255.255.255", wantCode: DisallowedDestination},

		// Link-local unicast.
		{name: "link-local-v4", dst: "169.254.0.1", wantCode: DisallowedDestination},
		{name: "link-local-v6", dst: "fe80::1", wantCode: DisallowedDestination},

		// IPv4-in-IPv6 destinations are canonicalized by
		// [Conn25.handleConnectorTransitIPRequest] before they reach any of
		// these checks, so they are judged as the IPv4 address they map to
		// rather than refused outright for being 4-in-6.
		{name: "v4-in-v6-routable", dst: "::ffff:192.0.2.6", wantCode: OK},
		{name: "v4-in-v6-private", dst: "::ffff:10.1.2.3", wantCode: DisallowedDestination},
		{name: "v4-in-v6-magic-pool", dst: "::ffff:203.0.113.6", wantCode: DisallowedDestination},

		// Tailscale addresses, which would make the connector proxy back into
		// the tailnet.
		{name: "tailscale-cgnat", dst: "100.64.0.1", wantCode: DisallowedDestination},
		{name: "tailscale-service-ip", dst: "100.100.100.100", wantCode: DisallowedDestination},
		{name: "tailscale-ula", dst: "fd7a:115c:a1e0::1", wantCode: DisallowedDestination},

		// Cloud instance metadata.
		{name: "metadata-standard-v4", dst: "169.254.169.254", wantCode: DisallowedDestination},
		{name: "metadata-scaleway", dst: "169.254.42.42", wantCode: DisallowedDestination},
		{name: "metadata-alibaba", dst: "100.100.100.200", wantCode: DisallowedDestination},
		{name: "metadata-aws", dst: "fd00:ec2::254", wantCode: DisallowedDestination},
		{name: "metadata-gcp", dst: "fd20:ce::254", wantCode: DisallowedDestination},

		// Private addresses, which would let a client reach into the
		// connector's own network.
		{name: "private-10", dst: "10.1.2.3", wantCode: DisallowedDestination},
		{name: "private-172", dst: "172.16.0.9", wantCode: DisallowedDestination},
		{name: "private-172-high", dst: "172.31.255.254", wantCode: DisallowedDestination},
		{name: "private-192", dst: "192.168.1.1", wantCode: DisallowedDestination},
		{name: "ula-fc", dst: "fc00::1", wantCode: DisallowedDestination},
		{name: "ula-fd", dst: "fd12:3456:789a::1", wantCode: DisallowedDestination},

		// conn25's own address space.
		{name: "magic-pool-v4", dst: "203.0.113.5", wantCode: DisallowedDestination},
		{name: "transit-pool-v4", dst: "198.51.100.7", wantCode: DisallowedDestination},
		{name: "magic-pool-v6", dst: "2001:db8:11::5", wantCode: DisallowedDestination},
		{name: "transit-pool-v6", dst: "2001:db8:22::7", wantCode: DisallowedDestination},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dst := netip.MustParseAddr(tt.dst)
			// The handler canonicalizes the destination before checking it,
			// so the address family to match and the mapping to expect both
			// follow the unmapped form.
			unmapped := dst.Unmap()

			// Give each case its own transit IP, from the pool of the
			// destination's address family, so that the family check passes
			// and cases can't disturb each other's mappings.
			peerIP, transit := peerV6, netip.MustParseAddr("2001:db8:22::").As16()
			transit[15] = byte(1 + i)
			transitIP := netip.AddrFrom16(transit)
			if unmapped.Is4() {
				peerIP = peerV4
				transitIP = netip.AddrFrom4([4]byte{198, 51, 100, byte(1 + i)})
			}

			resp := c.handleConnectorTransitIPRequest(peerNode, peerCap, ConnectorTransitIPRequest{
				TransitIPs: []TransitIPRequest{withValidDstToken(t, c.connector, TransitIPRequest{TransitIP: transitIP, DestinationIP: dst, App: appName})},
			})
			if len(resp.TransitIPs) != 1 {
				t.Fatalf("got %d responses, want 1", len(resp.TransitIPs))
			}
			if got := resp.TransitIPs[0].Code; got != tt.wantCode {
				t.Errorf("code = %d, want %d", got, tt.wantCode)
			}
			wantMessage := ""
			if tt.wantCode == DisallowedDestination {
				wantMessage = disallowedDestinationMessage
			}
			if got := resp.TransitIPs[0].Message; got != wantMessage {
				t.Errorf("message = %q, want %q", got, wantMessage)
			}

			// A refused request must not leave a mapping behind for the
			// datapath to find.
			var wantDst netip.Addr
			if tt.wantCode == OK {
				wantDst = unmapped
			}
			if got, _ := c.connector.lookupAppAddrBySrcIPAndTransitIPLocked(peerIP, transitIP); got.addr != wantDst {
				t.Errorf("lookup(%v, %v) = %v, want %v", peerIP, transitIP, got.addr, wantDst)
			}
		})
	}
}

func TestConnectorLinkLocalAllow(t *testing.T) {
	src := netip.MustParseAddr("100.64.0.1")
	knownTip := netip.MustParseAddr("192.0.2.1")
	unknownTip := netip.MustParseAddr("100.64.0.42")

	v4TransitIPsBuilder := netipx.IPSetBuilder{}
	v4TransitIPsBuilder.AddPrefix(netip.MustParsePrefix("192.0.2.0/24"))
	v4TransitIPs := must.Get(v4TransitIPsBuilder.IPSet())

	c := newConn25(t.Logf)
	c.reconfig(&config{
		isConfigured: true,
		ipSets: ipSets{
			v4Transit: v4TransitIPs,
		},
	})

	if allow, _ := c.connector.linkLocalAllow(packet.Parsed{
		Src: netip.AddrPortFrom(src, 1234),
		Dst: netip.AddrPortFrom(knownTip, 1234),
	}); !allow {
		t.Fatal("knownTip: should have been allowed")
	}

	if allow, _ := c.connector.linkLocalAllow(packet.Parsed{
		Src: netip.AddrPortFrom(src, 1234),
		Dst: netip.AddrPortFrom(unknownTip, 1234),
	}); allow {
		t.Fatal("unknownTip: should not have been allowed")
	}
}

// TestConnectorIngressAllow checks that [connector.ingressAllow], the
// connector's ingress filter hook, admits exactly the packets the datapath can
// act on: those addressed into one of the configured transit IP pools, carrying
// a protocol the datapath can map.
//
// It deliberately does not vary the grant. Admitting a packet here is not a
// decision that it reaches the app, only that the datapath gets to see it, and
// the grant is enforced there, once per flow; see
// [TestConnectorGrantEnforcement]. A mapping registered under a narrow grant
// is what makes that visible below: ports and protocols the grant does not
// name are admitted alike, so whatever is refused is refused on pool
// membership or protocol alone.
func TestConnectorIngressAllow(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()

	mappedTip := netip.MustParseAddr("192.0.2.1")
	unmappedTip := netip.MustParseAddr("192.0.2.2")
	outsidePoolIP := netip.MustParseAddr("100.64.0.42")

	c := newConn25(t.Logf)
	c.reconfig(&config{
		isConfigured: true,
		appsByName:   map[string]appctype.AppConnectorAttr{appName: {}},
		ipSets:       ipSets{v4Transit: mustIPSetFromPrefix("192.0.2.0/24")},
	})
	// A grant of tcp:443 alone, so that the cases below can reach past it.
	peerCap := tailcfg.PeerCapMap{
		peercap.Conn25Prefix.ToAttribute(appName): {`"tcp:443"`},
	}
	resp := c.handleConnectorTransitIPRequest(peerNode, peerCap, ConnectorTransitIPRequest{
		TransitIPs: []TransitIPRequest{withValidDstToken(t, c.connector, TransitIPRequest{
			TransitIP:     mappedTip,
			DestinationIP: netip.MustParseAddr("203.0.113.1"),
			App:           appName,
		})},
	})
	if len(resp.TransitIPs) != 1 || resp.TransitIPs[0].Code != OK {
		t.Fatalf("registration failed: %+v", resp.TransitIPs)
	}

	tests := []struct {
		name  string
		proto ipproto.Proto
		port  uint16
		dst   netip.Addr
		want  bool
	}{
		// The protocols the datapath maps between a transit IP and a
		// destination, which is the whole point of admitting these.
		{"tcp", ipproto.TCP, 443, mappedTip, true},
		{"udp", ipproto.UDP, 53, mappedTip, true},
		{"icmpv4", ipproto.ICMPv4, 0, mappedTip, true},
		{"icmpv6", ipproto.ICMPv6, 0, mappedTip, true},

		// The grant names tcp:443 only, but the grant is not this hook's to
		// enforce: a port and a protocol it does not permit are admitted for
		// the datapath to deny.
		{"tcp-to-ungranted-port", ipproto.TCP, 22, mappedTip, true},
		{"udp-to-ungranted-port", ipproto.UDP, 443, mappedTip, true},
		// As is a pool address no peer has registered, so that the datapath
		// can answer with the re-registration TSMP.
		{"tcp-to-unmapped-transit-ip", ipproto.TCP, 443, unmappedTip, true},
		{"tcp-to-unmapped-transit-ip-ungranted-port", ipproto.TCP, 22, unmappedTip, true},

		// The rest the datapath passes through untouched, so admitting them
		// would only hand the host stack a packet addressed to a transit IP,
		// which is not an address this node holds.
		{"sctp", ipproto.SCTP, 80, mappedTip, false},
		{"gre", ipproto.Proto(47), 0, mappedTip, false},
		{"esp", ipproto.Proto(50), 0, mappedTip, false},
		{"tsmp", ipproto.TSMP, 0, mappedTip, false},

		// Outside the pools nothing is admitted whatever the protocol.
		{"tcp-outside-pool", ipproto.TCP, 443, outsidePoolIP, false},
		{"gre-outside-pool", ipproto.Proto(47), 0, outsidePoolIP, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, why := c.connector.ingressAllow(packet.Parsed{
				IPVersion: 4,
				IPProto:   tt.proto,
				Src:       netip.AddrPortFrom(peerIP, 12345),
				Dst:       netip.AddrPortFrom(tt.dst, tt.port),
			})
			if got != tt.want {
				t.Errorf("ingressAllow(%v %v -> %v:%d) = (%v, %q), want %v",
					tt.proto, peerIP, tt.dst, tt.port, got, why, tt.want)
			}
		})
	}
}

// benchConnectorMappings is the number of transit IP mappings the ingress
// benchmarks register before measuring.
const benchConnectorMappings = 1024

// benchTransitIPAt returns the i'th address of the transit pool the ingress
// benchmarks configure. The pool is a /15, so i has to be below 1<<17; past
// that the addresses leave the pool and registering them fails.
func benchTransitIPAt(i int) netip.Addr {
	return uint32ToIPv4(0xc0000000 | uint32(i))
}

// newBenchConnector returns a connector holding [benchConnectorMappings]
// mappings for the peer at peerIP, each registered under a grant of tcp:443.
func newBenchConnector(b *testing.B, peerIP netip.Addr) *Conn25 {
	const appName = "app"

	c := newConn25(logger.Discard)
	c.reconfig(&config{
		isConfigured: true,
		appsByName:   map[string]appctype.AppConnectorAttr{appName: {}},
		ipSets:       ipSets{v4Transit: mustIPSetFromPrefix("192.0.0.0/15")},
	})

	node := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	ports := views.SliceOf(must.Get(tailcfg.ParseProtoPortRanges([]string{"tcp:443"})))
	for i := range benchConnectorMappings {
		resp := c.connector.handleTransitIPRequest(node, peerIP, netip.Addr{}, TransitIPRequest{
			TransitIP:     benchTransitIPAt(i),
			DestinationIP: netip.MustParseAddr("203.0.113.1"),
			App:           appName,
		}, ports)
		// A refused request leaves no mapping behind, and an absent mapping is
		// not a denial, so a caller that did not check would quietly measure
		// the unmapped path instead of the grant.
		if resp.Code != OK {
			b.Fatalf("registering transit IP %v: code %d, %q", benchTransitIPAt(i), resp.Code, resp.Message)
		}
	}
	return c
}

func benchPacketTo(peerIP, tip netip.Addr) packet.Parsed {
	return packet.Parsed{
		IPVersion: 4,
		IPProto:   ipproto.TCP,
		TCPFlags:  packet.TCPSyn,
		Src:       netip.AddrPortFrom(peerIP, 12345),
		Dst:       netip.AddrPortFrom(tip, 443),
	}
}

// BenchmarkConnectorIngressAllow measures the per-packet cost of the filter
// hook, which every packet a peer sends to a transit IP pays, including the
// ones the datapath will answer from its flow table. It is the reason the
// grant is not checked here; compare
// [BenchmarkConnectorRealIPForTransitIPConnection], which runs once per flow.
func BenchmarkConnectorIngressAllow(b *testing.B) {
	peerIP := netip.MustParseAddr("100.64.0.1")
	c := newBenchConnector(b, peerIP)

	// Check the verdict's reason once, outside the measured loop, so that the
	// loop only has to test a bool: an allow is not enough on its own to know
	// the hook took the path this benchmark is named for.
	allow, reason := c.connector.ingressAllow(benchPacketTo(peerIP, benchTransitIPAt(0)))
	if !allow || reason != connectorPendingReason {
		b.Fatalf("ingressAllow = %v, %q, want true, %q", allow, reason, connectorPendingReason)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var i int
		for pb.Next() {
			i++
			allow, _ := c.connector.ingressAllow(benchPacketTo(peerIP, benchTransitIPAt(i%benchConnectorMappings)))
			if !allow {
				b.Error("not allowed")
				return
			}
		}
	})
}

// BenchmarkConnectorRealIPForTransitIPConnection measures the cost of the
// grant check, which a peer pays once per flow rather than once per packet.
func BenchmarkConnectorRealIPForTransitIPConnection(b *testing.B) {
	peerIP := netip.MustParseAddr("100.64.0.1")
	c := newBenchConnector(b, peerIP)

	// As above: establish the path once, so the loop only tests a verdict.
	p := benchPacketTo(peerIP, benchTransitIPAt(0))
	if _, verdict := c.connector.realIPForTransitIPConnection(&p); verdict != transitIPAllowed {
		b.Fatalf("realIPForTransitIPConnection = %v, want %v", verdict, transitIPAllowed)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var i int
		for pb.Next() {
			i++
			p := benchPacketTo(peerIP, benchTransitIPAt(i%benchConnectorMappings))
			if _, verdict := c.connector.realIPForTransitIPConnection(&p); verdict != transitIPAllowed {
				b.Errorf("verdict = %v, want %v", verdict, transitIPAllowed)
				return
			}
		}
	})
}
