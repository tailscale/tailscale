// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"net/netip"
	"sync"
	"testing"

	"tailscale.com/ipn"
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
// that an edited grant takes effect without waiting for the mapping to be re-registered.
//
// Each case registers a mapping under one grant, refreshes against another,
// and then asks [connector.realIPForTransitIPConnection] what it makes of a packet.
// That is where the grant is enforced, once per flow.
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
		// registered is the grant the mapping is registered under
		registered []tailcfg.RawMessage
		// refreshed is the grant in force when refreshGrants runs
		refreshed []tailcfg.RawMessage
		// dropCap removes the capability entirely rather than changing its values, modelling a revoked grant.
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
			// itself has to survive for that to hold.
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
			// absent mapping reads as unmapped, which has the datapath answer
			// with the re-registration TSMP rather than drop, sending the peer
			// round a registration it can only lose.
			c.connector.mu.Lock()
			_, ok := c.connector.lookupAppAddrBySrcIPAndTransitIPLocked(peerIP, transitIP)
			c.connector.mu.Unlock()
			if !ok {
				t.Fatal("refreshGrants deleted the mapping; it must stay and permit nothing")
			}

			for _, p := range tt.probes {
				// A packet the grant does not permit has to come back
				// *denied*, not unmapped: unmapped is the verdict for a
				// mapping that is gone, which the datapath answers with the
				// re-registration TSMP rather than a drop.
				want := wantVerdict(p.want)
				if got := verdictFor(c, p.proto, peerIP, transitIP, p.port); got != want {
					t.Errorf("realIPForTransitIPConnection(%v -> :%d) = %v, want %v",
						p.proto, p.port, got, want)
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
			want := wantVerdict(tt.want)
			if got := verdictFor(c, ipproto.TCP, tt.src, tt.dst, tt.port); got != want {
				t.Errorf("realIPForTransitIPConnection(%v -> %v:%d) = %v, want %v",
					tt.src, tt.dst, tt.port, got, want)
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
		want := wantVerdict(tt.want)
		if got := verdictFor(c, ipproto.TCP, peerIP, transitIP, tt.port); got != want {
			t.Errorf("realIPForTransitIPConnection(:%d) = %v, want %v; stale refresh overwrote the re-registration",
				tt.port, got, want)
		}
	}
}

// TestOnPolicyChangeConcurrentChange checks that a packet filter change
// arriving while a refresh is in flight leaves the newer grant stored, not the
// one it superseded.
//
// The hook fires a goroutine per filter change, so without serialization a
// refresh that read the old filter can apply after one that read the new one,
// restoring permissions the new filter had narrowed and leaving them in place
// until the next change or the mapping's expiry.
func TestOnPolicyChangeConcurrentChange(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	transitIP := netip.MustParseAddr("192.0.2.1")

	c := newTestConnectorWithMapping(t, appName, peerNode, transitIP, []tailcfg.RawMessage{`"tcp:80"`, `"tcp:443"`})

	reading := make(chan struct{}) // closed once the first refresh has read the grant it will apply
	release := make(chan struct{}) // closed to let the first refresh get on with applying it

	g := &fakeGrants{caps: grantFor(appName, `"tcp:80"`, `"tcp:443"`)}
	g.onCall = func(call int) {
		if call == 1 {
			close(reading)
			<-release
		}
	}
	e := newTestExtension(t, c, g)

	e.onPacketFilterChange()
	<-reading

	// The filter changes, narrowing the grant, and fires its own refresh while
	// the first is still parked holding the reading it supersedes.
	g.set(grantFor(appName, `"tcp:443"`))
	e.onPacketFilterChange()

	close(release)
	e.connectorGrantRefresh.refreshFn.Wait()

	if got := verdictFor(c, ipproto.TCP, peerIP, transitIP, 443); got != transitIPAllowed {
		t.Errorf("realIPForTransitIPConnection(:443) = %v, want %v", got, transitIPAllowed)
	}
	// 80 comes from the superseded reading, which must not be what was stored last.
	if got := verdictFor(c, ipproto.TCP, peerIP, transitIP, 80); got != transitIPDenied {
		t.Errorf("realIPForTransitIPConnection(:80) = %v, want %v; a refresh that read the old filter applied last",
			got, transitIPDenied)
	}
}

// TestOnPolicyChangeCoalesces checks that changes arriving while a refresh is
// in flight cost one further refresh between them rather than one each. The
// filter changes on every peer addition on a large tailnet, and each refresh
// takes the lock the datapath needs for every inbound packet.
func TestOnPolicyChangeCoalesces(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	transitIP := netip.MustParseAddr("192.0.2.1")

	c := newTestConnectorWithMapping(t, appName, peerNode, transitIP, []tailcfg.RawMessage{`"tcp:443"`})

	reading := make(chan struct{})
	release := make(chan struct{})

	g := &fakeGrants{caps: grantFor(appName, `"tcp:443"`)}
	g.onCall = func(call int) {
		if call == 1 {
			close(reading)
			<-release
		}
	}

	e := newTestExtension(t, c, g)

	e.onPacketFilterChange()
	<-reading

	for range 10 {
		e.onPacketFilterChange()
	}

	close(release)
	e.connectorGrantRefresh.refreshFn.Wait()

	// One peer means one capability lookup per refresh, so the call count is
	// the refresh count: the parked one, plus the one owed for all other changes.
	if got := g.callCount(); got != 2 {
		t.Errorf(
			"peerCaps called %d times, want 2; the changes arriving mid-refresh should coalesce into a single refresh",
			got,
		)
	}
}

// TestOnPolicyChangeNodeSwap checks that a refresh reconciles against the node
// the policy change hook read, not against whichever node is current by the
// time the refresh gets to run.
//
// A profile change swaps the node backend out without the policy hook firing
// for it, so a refresh that reaches back for the node when it runs can read
// one the hook was never told about, and store that node's grants over the
// mappings this one registered.
func TestOnPolicyChangeNodeSwap(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	transitIP := netip.MustParseAddr("192.0.2.1")

	c := newTestConnectorWithMapping(t, appName, peerNode, transitIP, []tailcfg.RawMessage{`"tcp:80"`, `"tcp:443"`})

	reading := make(chan struct{}) // closed once the first refresh has read the grant it will apply
	release := make(chan struct{}) // closed to let the first refresh get on with applying it

	g := &fakeGrants{caps: grantFor(appName, `"tcp:443"`)}
	g.onCall = func(call int) {
		if call == 1 {
			close(reading)
			<-release
		}
	}
	e := newTestExtension(t, c, g)

	e.onPacketFilterChange()
	<-reading

	// A second filter change, still on the node the hook knows about, owes a
	// further refresh once the parked one finishes.
	e.onPacketFilterChange()

	// The node is swapped out before that refresh runs, as a profile change
	// does, and the hook is not fired for the node that replaced it. Only the
	// test goroutine reads the host, and it is done with it by now.
	other := &fakeGrants{caps: grantFor(appName, `"tcp:80"`)}
	e.host.(*testHost).nb = &testNodeBackend{peerCaps: other.peerCaps}

	close(release)
	e.connectorGrantRefresh.refreshFn.Wait()

	if got := verdictFor(c, ipproto.TCP, peerIP, transitIP, 443); got != transitIPAllowed {
		t.Errorf("realIPForTransitIPConnection(:443) = %v, want %v", got, transitIPAllowed)
	}
	// 80 is permitted only by the node the hook was never told about.
	if got := verdictFor(c, ipproto.TCP, peerIP, transitIP, 80); got != transitIPDenied {
		t.Errorf("realIPForTransitIPConnection(:80) = %v, want %v; the refresh read a node the hook never saw",
			got, transitIPDenied)
	}
	if got := other.callCount(); got != 0 {
		t.Errorf("the swapped-in node's grants were read %d times, want 0", got)
	}
}

// TestOnSelfChangeRefreshesAfterUnconfigured checks that becoming configured
// again reconciles the grants the connector's mappings still hold.
//
// Becoming unconfigured does not reset the connector, so its mappings outlive
// it, but [extension.onPacketFilterChange] drops the filter changes that arrive while
// it lasts. The self node attribute that configures conn25 is not a filter
// input, so nothing fires the hook again on the way back, and without a refresh
// here the mappings would enforce the pre-revocation grant until they expire.
func TestOnSelfChangeRefreshesAfterUnconfigured(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	transitIP := netip.MustParseAddr("192.0.2.1")

	c := newTestConnectorWithMapping(t, appName, peerNode, transitIP, []tailcfg.RawMessage{`"tcp:80"`, `"tcp:443"`})

	g := &fakeGrants{caps: grantFor(appName, `"tcp:80"`, `"tcp:443"`)}
	e := newTestExtension(t, c, g)

	e.onPacketFilterChange()
	e.connectorGrantRefresh.refreshFn.Wait()

	// The self node loses the conn25 attribute. The mapping stays registered.
	e.onSelfChange((&tailcfg.Node{}).View())
	if e.conn25.isConfigured() {
		t.Fatal("conn25 still configured after a self node with no conn25 attribute")
	}

	// The grant is narrowed while we are unconfigured, and the filter change
	// carrying it is dropped.
	g.set(grantFor(appName, `"tcp:443"`))
	e.onPacketFilterChange()
	e.connectorGrantRefresh.refreshFn.Wait()

	selfNode := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       appName,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, appctype.Conn25PoolsAttr{}, nil)
	e.onSelfChange(selfNode)
	if !e.conn25.isConfigured() {
		t.Fatal("conn25 not configured after a self node carrying the conn25 attribute")
	}
	e.connectorGrantRefresh.refreshFn.Wait()

	if got := verdictFor(c, ipproto.TCP, peerIP, transitIP, 443); got != transitIPAllowed {
		t.Errorf("realIPForTransitIPConnection(:443) = %v, want %v", got, transitIPAllowed)
	}
	if got := verdictFor(c, ipproto.TCP, peerIP, transitIP, 80); got != transitIPDenied {
		t.Errorf(
			"realIPForTransitIPConnection(:80) = %v, want %v; it was revoked while unconfigured, by a filter change nothing refired",
			got, transitIPDenied,
		)
	}
}

// TestProfileStateChangeReleasesNode checks that becoming a different node
// releases the capability lookup the policy change hook captured.
//
// A retired node backend keeps its netmap and every index over it, so holding
// a method value over it holds the whole peer set with it, and nothing fires
// the policy hook to replace it when the netmap goes away.
func TestProfileStateChangeReleasesNode(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	transitIP := netip.MustParseAddr("192.0.2.1")

	c := newTestConnectorWithMapping(t, appName, peerNode, transitIP, []tailcfg.RawMessage{`"tcp:443"`})
	e := newTestExtension(t, c, &fakeGrants{caps: grantFor(appName, `"tcp:443"`)})

	e.onPacketFilterChange()
	e.connectorGrantRefresh.refreshFn.Wait()
	if e.connectorGrantRefresh.peerCaps.Load() == nil {
		t.Fatal("the policy change hook did not capture the node's capabilities")
	}

	// Staying on the same node keeps it: the mappings its grants apply to are
	// still registered.
	e.profileStateChange(ipn.LoginProfileView{}, testPrefsNotConnector, true)
	if e.connectorGrantRefresh.peerCaps.Load() == nil {
		t.Error("node capabilities released while still on the same node")
	}

	e.profileStateChange(ipn.LoginProfileView{}, testPrefsNotConnector, false)
	if e.connectorGrantRefresh.peerCaps.Load() != nil {
		t.Error("node capabilities still held after becoming a different node")
	}
}

// TestRegisterTransitIPsFilterChangeMidRegistration checks that a mapping
// registered while a packet filter change is landing ends up holding the new
// grant rather than the one the registration read.
//
// A refresh only visits the mappings registered when it starts, so one that
// runs after a registration read its capabilities but before it stored them
// leaves that mapping holding the superseded grant, and nothing fires the hook
// again for the change that narrowed it.
func TestRegisterTransitIPsFilterChangeMidRegistration(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	transitIP := netip.MustParseAddr("192.0.2.1")

	g := &fakeGrants{caps: grantFor(appName, `"tcp:80"`, `"tcp:443"`)}
	e := newTestExtension(t, newTestConn25(t, appName), g)

	// The peer reads the grant it is about to register under, and the filter
	// narrows it, refresh and all, before the registration takes the
	// connector's lock. The mapping is not registered yet, so that refresh has
	// nothing of this peer's to visit.
	peerCaps := func() tailcfg.PeerCapMap {
		caps := grantFor(appName, `"tcp:80"`, `"tcp:443"`)
		g.set(grantFor(appName, `"tcp:443"`))
		e.onPacketFilterChange()
		e.connectorGrantRefresh.refreshFn.Wait()
		return caps
	}

	resp := e.registerTransitIPs(peerNode, peerCaps, ConnectorTransitIPRequest{
		TransitIPs: []TransitIPRequest{withValidDstToken(t, e.conn25.connector, TransitIPRequest{
			TransitIP:     transitIP,
			DestinationIP: netip.MustParseAddr("203.0.113.1"),
			App:           appName,
		})},
	})
	if len(resp.TransitIPs) != 1 || resp.TransitIPs[0].Code != OK {
		t.Fatalf("registering %v: %+v", transitIP, resp.TransitIPs)
	}
	e.connectorGrantRefresh.refreshFn.Wait()

	if got := verdictFor(e.conn25, ipproto.TCP, peerIP, transitIP, 443); got != transitIPAllowed {
		t.Errorf("realIPForTransitIPConnection(:443) = %v, want %v", got, transitIPAllowed)
	}
	// 80 was narrowed away by the change the registration raced.
	if got := verdictFor(e.conn25, ipproto.TCP, peerIP, transitIP, 80); got != transitIPDenied {
		t.Errorf(
			"realIPForTransitIPConnection(:80) = %v, want %v; the mapping kept the grant the filter change superseded",
			got, transitIPDenied,
		)
	}
}

// TestRegisterTransitIPsNoFilterChange checks that a registration with no
// filter change against it costs no refresh. Peers re-register as their mappings
// expire, and a refresh takes the lock the datapath needs for every inbound packet.
func TestRegisterTransitIPsNoFilterChange(t *testing.T) {
	const appName = "app"

	peerIP := netip.MustParseAddr("100.64.0.1")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerIP, 32)}}).View()
	transitIP := netip.MustParseAddr("192.0.2.1")

	g := &fakeGrants{caps: grantFor(appName, `"tcp:443"`)}
	e := newTestExtension(t, newTestConn25(t, appName), g)

	e.onPacketFilterChange()
	e.connectorGrantRefresh.refreshFn.Wait()
	before := g.callCount()

	resp := e.registerTransitIPs(peerNode, func() tailcfg.PeerCapMap { return grantFor(appName, `"tcp:443"`) },
		ConnectorTransitIPRequest{
			TransitIPs: []TransitIPRequest{withValidDstToken(t, e.conn25.connector, TransitIPRequest{
				TransitIP:     transitIP,
				DestinationIP: netip.MustParseAddr("203.0.113.1"),
				App:           appName,
			})},
		})
	if len(resp.TransitIPs) != 1 || resp.TransitIPs[0].Code != OK {
		t.Fatalf("registering %v: %+v", transitIP, resp.TransitIPs)
	}
	e.connectorGrantRefresh.refreshFn.Wait()

	if got := g.callCount(); got != before {
		t.Errorf("peerCaps called %d times over a registration with no filter change, want %d", got-before, 0)
	}
	if got := verdictFor(e.conn25, ipproto.TCP, peerIP, transitIP, 443); got != transitIPAllowed {
		t.Errorf("realIPForTransitIPConnection(:443) = %v, want %v", got, transitIPAllowed)
	}
}

// newTestExtension returns an [extension] serving c, with the grants g gives
// standing in for the ones the packet filter currently gives each peer.
func newTestExtension(t *testing.T, c *Conn25, g *fakeGrants) *extension {
	t.Helper()
	e := newExtension(c, nil)
	e.host = &testHost{nb: &testNodeBackend{peerCaps: g.peerCaps}}
	return e
}

// fakeGrants stands in for the grants the packet filter currently gives a
// peer, so that a test can change them the way a filter change would and have
// the next refresh pass read the new value.
type fakeGrants struct {
	// onCall, if non-nil, is called after each lookup has read the grants and
	// before it returns them, with the 1-based number of that lookup. It runs
	// without mu held, so it may call back in.
	onCall func(call int)

	mu    sync.Mutex
	caps  tailcfg.PeerCapMap
	calls int
}

// set replaces the grants every subsequent lookup will read.
func (f *fakeGrants) set(caps tailcfg.PeerCapMap) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.caps = caps
}

// callCount reports how many lookups have been made.
func (f *fakeGrants) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// peerCaps is the [connector.refreshGrants] capability lookup.
func (f *fakeGrants) peerCaps(netip.Addr) tailcfg.PeerCapMap {
	f.mu.Lock()
	f.calls++
	call, caps := f.calls, f.caps
	f.mu.Unlock()
	if f.onCall != nil {
		f.onCall(call)
	}
	return caps
}

// newTestConn25 returns a configured [Conn25] serving apps, with a v4 transit pool of 192.0.2.0/24.
func newTestConn25(t *testing.T, apps ...string) *Conn25 {
	t.Helper()
	appsByName := make(map[string]appctype.AppConnectorAttr, len(apps))
	for _, a := range apps {
		appsByName[a] = appctype.AppConnectorAttr{}
	}
	c := newConn25(t.Logf)
	// Every family gets a set, empty where the test has no use for it, as
	// [configFromNodeView] gives them. A nil one leaves the pool built from it
	// holding a nil set, which a later reconfig compares against.
	sets := emptyIPSets()
	sets.v4Transit = mustIPSetFromPrefix("192.0.2.0/24")
	c.reconfig(&config{
		isConfigured: true,
		appsByName:   appsByName,
		ipSets:       sets,
	})
	return c
}

// newTestConnectorWithMapping returns a configured [Conn25] with transitIP
// registered for app by peer under grant.
func newTestConnectorWithMapping(
	t *testing.T,
	app string,
	peer tailcfg.NodeView,
	transitIP netip.Addr,
	grant []tailcfg.RawMessage,
) *Conn25 {
	t.Helper()
	c := newTestConn25(t, app)
	registerMapping(t, c, peer, transitIP, app, grantFor(app, grant...))
	return c
}

// registerMapping registers transitIP for app through the real PeerAPI request
// path, so that the mapping under test is built the way a peer's would be.
func registerMapping(
	t *testing.T,
	c *Conn25,
	peer tailcfg.NodeView,
	transitIP netip.Addr,
	app string,
	peerCaps tailcfg.PeerCapMap,
) {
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

// verdictFor asks the connector what it makes of a packet from src to dst:port,
// which is the per-flow lookup the datapath performs and the point at which the stored grant is enforced.
func verdictFor(c *Conn25, proto ipproto.Proto, src, dst netip.Addr, port uint16) transitIPVerdict {
	p := parsedPacket(proto, src, dst, port)
	_, verdict := c.connector.realIPForTransitIPConnection(&p)
	return verdict
}

// wantVerdict turns "the grant permits this" into the verdict a registered
// mapping should produce. The negative is [transitIPDenied] rather than
// [transitIPUnmapped] because these tests never remove the mapping.
func wantVerdict(permitted bool) transitIPVerdict {
	if permitted {
		return transitIPAllowed
	}
	return transitIPDenied
}

// parsedPacket builds a packet from src to dst:port. ICMP needs no port and ignores it.
func parsedPacket(proto ipproto.Proto, src, dst netip.Addr, port uint16) packet.Parsed {
	return packet.Parsed{
		IPVersion: 4,
		IPProto:   proto,
		TCPFlags:  packet.TCPSyn,
		Src:       netip.AddrPortFrom(src, 12345),
		Dst:       netip.AddrPortFrom(dst, port),
	}
}
