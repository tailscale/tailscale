// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"net/netip"
	"testing"

	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/appctype"
	"tailscale.com/types/ipproto"
)

// grantFor builds the peer capability map a peer holds for app.
func grantFor(app string, values ...tailcfg.RawMessage) tailcfg.PeerCapMap {
	return tailcfg.PeerCapMap{peercap.Conn25Prefix.ToAttribute(app): values}
}

// TestConnectorRefreshGrants checks that [connector.refreshGrants] brings the
// permissions stored with a mapping in line with the peer's current grant, so
// that an edited grant takes effect without waiting for the mapping to be
// re-registered.
//
// Each case registers a mapping under one grant, refreshes against another,
// and then asks [connector.ingressAllow] what it makes of a packet, which is
// the question that matters: whether the connector would forward it.
func TestConnectorRefreshGrants(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	transitIP := netip.MustParseAddr("192.0.2.1")

	type probe struct {
		proto ipproto.Proto
		port  uint16
		want  bool
	}

	tests := []struct {
		name string
		// registered is the grant the mapping is registered under, and
		// refreshed the one in force when refreshGrants runs.
		registered []tailcfg.RawMessage
		refreshed  []tailcfg.RawMessage
		// dropCap removes the capability entirely rather than changing its
		// values, modelling a revoked grant.
		dropCap bool
		probes  []probe
	}{
		{
			name:       "narrowed",
			registered: []tailcfg.RawMessage{`"tcp:80"`, `"tcp:443"`},
			refreshed:  []tailcfg.RawMessage{`"tcp:443"`},
			probes: []probe{
				{proto: ipproto.TCP, port: 443, want: true},
				{proto: ipproto.TCP, port: 80, want: false},
			},
		},
		{
			// A widened grant takes effect just as promptly; the peer does not
			// have to wait out its old mapping to use the new ports.
			name:       "widened",
			registered: []tailcfg.RawMessage{`"tcp:443"`},
			refreshed:  []tailcfg.RawMessage{`"*"`},
			probes: []probe{
				{proto: ipproto.TCP, port: 443, want: true},
				{proto: ipproto.TCP, port: 80, want: true},
				{proto: ipproto.UDP, port: 53, want: true},
			},
		},
		{
			name:       "proto-swapped",
			registered: []tailcfg.RawMessage{`"tcp:443"`},
			refreshed:  []tailcfg.RawMessage{`"udp:443"`},
			probes: []probe{
				{proto: ipproto.UDP, port: 443, want: true},
				{proto: ipproto.TCP, port: 443, want: false},
			},
		},
		{
			// The capability is gone, so nothing is permitted. The mapping
			// itself has to survive for that to hold; see the separate
			// assertion below.
			name:       "revoked",
			registered: []tailcfg.RawMessage{`"*"`},
			dropCap:    true,
			probes: []probe{
				{proto: ipproto.TCP, port: 443, want: false},
				{proto: ipproto.UDP, port: 53, want: false},
				{proto: ipproto.ICMPv4, want: false},
			},
		},
		{
			// A grant present with no values already means "permits no
			// traffic" at registration; it means the same on a refresh.
			name:       "emptied",
			registered: []tailcfg.RawMessage{`"tcp:443"`},
			refreshed:  []tailcfg.RawMessage{},
			probes: []probe{
				{proto: ipproto.TCP, port: 443, want: false},
			},
		},
		{
			// Registration refuses a grant it cannot parse rather than acting
			// on half of it, so a grant that stops parsing permits nothing.
			name:       "unparseable",
			registered: []tailcfg.RawMessage{`"tcp:443"`},
			refreshed:  []tailcfg.RawMessage{`"not-a-port"`},
			probes: []probe{
				{proto: ipproto.TCP, port: 443, want: false},
			},
		},
		{
			name:       "unchanged",
			registered: []tailcfg.RawMessage{`"tcp:443"`},
			refreshed:  []tailcfg.RawMessage{`"tcp:443"`},
			probes: []probe{
				{proto: ipproto.TCP, port: 443, want: true},
				{proto: ipproto.TCP, port: 80, want: false},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestConnectorWithMapping(t, appName, peerNode, transitIP, tt.registered)

			refreshed := grantFor(appName, tt.refreshed...)
			if tt.dropCap {
				refreshed = tailcfg.PeerCapMap{}
			}
			c.connector.refreshGrants(func(netip.Addr) tailcfg.PeerCapMap { return refreshed })

			// The mapping must still be there whatever the grant now says. An
			// absent mapping is *accepted* by ingressAllow so the datapath can
			// answer with the re-registration TSMP, and the datapath consults
			// its flow table before the mapping, so dropping the mapping would
			// let a peer with an established flow keep reaching the app.
			c.connector.mu.Lock()
			_, ok := c.connector.lookupAppAddrBySrcIPAndTransitIPLocked(peerIP, transitIP)
			c.connector.mu.Unlock()
			if !ok {
				t.Fatal("refreshGrants deleted the mapping; it must stay and permit nothing")
			}

			for _, p := range tt.probes {
				got, why := c.connector.ingressAllow(parsedPacket(p.proto, peerIP, transitIP, p.port))
				if got != p.want {
					t.Errorf("ingressAllow(%v -> :%d) = (%v, %q), want %v",
						p.proto, p.port, got, why, p.want)
				}
			}
		})
	}
}

// TestConnectorRefreshGrantsScope checks that a refresh changes only the
// mappings whose grant changed, leaving other peers and other apps alone.
func TestConnectorRefreshGrantsScope(t *testing.T) {
	const (
		appA = "a"
		appB = "b"
	)

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	otherPeerIP := netip.MustParseAddr("100.64.0.2")
	otherPeerNode := (&tailcfg.Node{ID: 2, Addresses: []netip.Prefix{netip.PrefixFrom(otherPeerIP, 32)}}).View()

	tipA := netip.MustParseAddr("192.0.2.1")
	tipB := netip.MustParseAddr("192.0.2.2")
	tipOther := netip.MustParseAddr("192.0.2.3")

	c := newTestConn25(t, appA, appB)
	// One peer registers two apps; a second peer registers one.
	registerMapping(t, c, peerNode, tipA, appA, grantFor(appA, `"tcp:443"`))
	registerMapping(t, c, peerNode, tipB, appB, grantFor(appB, `"tcp:8080"`))
	registerMapping(t, c, otherPeerNode, tipOther, appA, grantFor(appA, `"tcp:443"`))

	// Revoke only appA for only the first peer. The stub is keyed by peer IP,
	// which also asserts that refreshGrants asks per peer rather than reusing
	// one peer's capabilities for another.
	caps := map[netip.Addr]tailcfg.PeerCapMap{
		peerIP: {
			peercap.Conn25Prefix.ToAttribute(appB): []tailcfg.RawMessage{`"tcp:8080"`},
		},
		otherPeerIP: grantFor(appA, `"tcp:443"`),
	}
	c.connector.refreshGrants(func(ip netip.Addr) tailcfg.PeerCapMap { return caps[ip] })

	for _, tt := range []struct {
		name string
		src  netip.Addr
		dst  netip.Addr
		port uint16
		want bool
	}{
		{"revoked-app-for-peer", peerIP, tipA, 443, false},
		{"other-app-same-peer", peerIP, tipB, 8080, true},
		{"same-app-other-peer", otherPeerIP, tipOther, 443, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, why := c.connector.ingressAllow(parsedPacket(ipproto.TCP, tt.src, tt.dst, tt.port))
			if got != tt.want {
				t.Errorf("ingressAllow(%v -> %v:%d) = (%v, %q), want %v",
					tt.src, tt.dst, tt.port, got, why, tt.want)
			}
		})
	}
}

// TestConnectorRefreshGrantsNoMappings checks that a connector with nothing
// registered does no work. This runs on every packet filter change, which on a
// large tailnet means every peer addition, so the common case of a node that
// is not a connector has to stay cheap.
func TestConnectorRefreshGrantsNoMappings(t *testing.T) {
	c := newTestConn25(t, "app")

	called := 0
	c.connector.refreshGrants(func(netip.Addr) tailcfg.PeerCapMap {
		called++
		return nil
	})
	if called != 0 {
		t.Errorf("peerCaps called %d times with no mappings registered, want 0", called)
	}
}

// TestConnectorRefreshGrantsConcurrentReregistration checks that a mapping
// re-registered while a refresh is reading capabilities keeps the grant it was
// re-registered with, rather than being overwritten by the older reading.
func TestConnectorRefreshGrantsConcurrentReregistration(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	transitIP := netip.MustParseAddr("192.0.2.1")

	c := newTestConnectorWithMapping(t, appName, peerNode, transitIP, []tailcfg.RawMessage{`"tcp:80"`})

	// The capability lookup re-registers the mapping under a newer, wider
	// grant, standing in for a peer that re-registers between the refresh's
	// snapshot and its apply.
	c.connector.refreshGrants(func(netip.Addr) tailcfg.PeerCapMap {
		registerMapping(t, c, peerNode, transitIP, appName, grantFor(appName, `"tcp:443"`))
		return grantFor(appName, `"tcp:80"`)
	})

	for _, tt := range []struct {
		port uint16
		want bool
	}{
		{443, true}, // from the re-registration, which is the newer grant
		{80, false}, // from the refresh, which must not have been applied
	} {
		got, why := c.connector.ingressAllow(parsedPacket(ipproto.TCP, peerIP, transitIP, tt.port))
		if got != tt.want {
			t.Errorf("ingressAllow(:%d) = (%v, %q), want %v; stale refresh overwrote the re-registration",
				tt.port, got, why, tt.want)
		}
	}
}

// newTestConn25 returns a configured [Conn25] serving apps, with a v4 transit
// pool of 192.0.2.0/24.
func newTestConn25(t *testing.T, apps ...string) *Conn25 {
	t.Helper()
	appsByName := make(map[string]appctype.AppConnectorAttr, len(apps))
	for _, a := range apps {
		appsByName[a] = appctype.AppConnectorAttr{}
	}
	c := newConn25(t.Logf)
	c.reconfig(&config{
		isConfigured: true,
		appsByName:   appsByName,
		ipSets:       ipSets{v4Transit: mustIPSetFromPrefix("192.0.2.0/24")},
	})
	return c
}

// newTestConnectorWithMapping returns a configured [Conn25] with transitIP
// registered for app by peer under grant.
func newTestConnectorWithMapping(t *testing.T, app string, peer tailcfg.NodeView, transitIP netip.Addr, grant []tailcfg.RawMessage) *Conn25 {
	t.Helper()
	c := newTestConn25(t, app)
	registerMapping(t, c, peer, transitIP, app, grantFor(app, grant...))
	return c
}

// registerMapping registers transitIP for app through the real PeerAPI request
// path, so that the mapping under test is built the way a peer's would be.
func registerMapping(t *testing.T, c *Conn25, peer tailcfg.NodeView, transitIP netip.Addr, app string, peerCaps tailcfg.PeerCapMap) {
	t.Helper()
	resp := c.handleConnectorTransitIPRequest(peer, peerCaps, ConnectorTransitIPRequest{
		TransitIPs: []TransitIPRequest{withValidDstToken(t, c.connector, TransitIPRequest{
			TransitIP:     transitIP,
			DestinationIP: netip.MustParseAddr("203.0.113.1"),
			App:           app,
		})},
	})
	if len(resp.TransitIPs) != 1 || resp.TransitIPs[0].Code != OK {
		t.Fatalf("registering %v for app %q: %+v", transitIP, app, resp.TransitIPs)
	}
}

// parsedPacket builds a packet from src to dst:port. ICMP needs no port and
// ignores it.
func parsedPacket(proto ipproto.Proto, src, dst netip.Addr, port uint16) packet.Parsed {
	return packet.Parsed{
		IPVersion: 4,
		IPProto:   proto,
		TCPFlags:  packet.TCPSyn,
		Src:       netip.AddrPortFrom(src, 12345),
		Dst:       netip.AddrPortFrom(dst, port),
	}
}
