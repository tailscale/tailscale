// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"go4.org/mem"
	"go4.org/netipx"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/dns/resolver"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/appctype"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/opt"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/must"
	"tailscale.com/util/set"
)

func TestReserveIPs(t *testing.T) {
	c := newConn25(logger.Discard)
	const appName = "a"
	domainStr := "example.com."
	cfg := &config{
		isConfigured: true,
		appsByName:   map[string]appctype.AppConnectorAttr{appName: {}},
		ipSets: ipSets{
			v4Magic:   mustIPSetFromPrefix("100.64.0.0/24"),
			v6Magic:   mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0100::/80"),
			v4Transit: mustIPSetFromPrefix("169.254.0.0/24"),
			v6Transit: mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0200::/80"),
		},
	}
	c.reconfig(cfg)
	domain := must.Get(dnsname.ToFQDN(domainStr))

	for _, tt := range []struct {
		name        string
		dst         netip.Addr
		wantMagic   netip.Addr
		wantTransit netip.Addr
	}{
		{
			name:        "v4",
			dst:         netip.MustParseAddr("0.0.0.1"),
			wantMagic:   netip.MustParseAddr("100.64.0.0"),  // first from magic pool
			wantTransit: netip.MustParseAddr("169.254.0.0"), // first from transit pool
		},
		{
			name:        "v6",
			dst:         netip.MustParseAddr("::1"),
			wantMagic:   netip.MustParseAddr("fd7a:115c:a1e0:a99c:100::"), // first from magic pool
			wantTransit: netip.MustParseAddr("fd7a:115c:a1e0:a99c:200::"), // first from transit pool
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			addrs, err := c.client.reserveAddresses(appName, domain, tt.dst, 10, testConnectorPeer, "")
			if err != nil {
				t.Fatal(err)
			}
			if tt.dst != addrs.dst {
				t.Errorf("want %v, got %v", tt.dst, addrs.dst)
			}
			if tt.wantMagic != addrs.magic {
				t.Errorf("want %v, got %v", tt.wantMagic, addrs.magic)
			}
			if tt.wantTransit != addrs.currentConnector {
				t.Errorf("want %v, got %v", tt.wantTransit, addrs.currentConnector)
			}
			if appName != addrs.app {
				t.Errorf("want %s, got %s", appName, addrs.app)
			}
			if domain != addrs.domain {
				t.Errorf("want %s, got %s", domain, addrs.domain)
			}
		})
	}
}

func TestReserveAddressesDeduplicated(t *testing.T) {
	for _, tt := range []struct {
		name string
		dst  netip.Addr
	}{
		{
			name: "v4",
			dst:  netip.MustParseAddr("0.0.0.1"),
		},
		{
			name: "v6",
			dst:  netip.MustParseAddr("::1"),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const appName = "a"
			conn25 := newConn25(t.Logf)
			c := conn25.client
			c.v4MagicIPPool = newIPPool(mustIPSetFromPrefix("100.64.0.0/24"))
			c.v6MagicIPPool = newIPPool(mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0100::/80"))
			c.v4TransitIPPool = newIPPool(mustIPSetFromPrefix("169.254.0.0/24"))
			c.v6TransitIPPool = newIPPool(mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0200::/80"))

			first, err := c.reserveAddresses(appName, "example.com.", tt.dst, 10, testConnectorPeer, "")
			if err != nil {
				t.Fatal(err)
			}

			second, err := c.reserveAddresses(appName, "example.com.", tt.dst, 10, testConnectorPeer, "")
			if err != nil {
				t.Fatal(err)
			}

			if first != second {
				// reserveAddresses should return the existing entry when called for a domain that already has assigned addrs
				t.Fatalf("want first==second, got first: %v, second: %v", first, second)
			}

			if got := len(c.assignments.byMagicIP); got != 1 {
				t.Errorf("want 1 entry in byMagicIP, got %d", got)
			}
			if got := len(c.assignments.byDomainDst); got != 1 {
				t.Errorf("want 1 entry in byDomainDst, got %d", got)
			}
		})
	}
}

// TestReserveAddressesNoLeakOnFailure checks that a magic IP isn't lost from
// its pool when the reservation fails after the magic IP was handed out. Once
// an address is marked in use it can only be returned via popExpired, which
// never sees assignments that failed to be inserted, so a leak here is permanent.
func TestReserveAddressesNoLeakOnFailure(t *testing.T) {
	// An empty transit pool is reachable from config: the magic and transit
	// pools come from independent node capabilities. A single-address transit
	// pool exhausts itself after one reservation.
	for _, tt := range []struct {
		name    string
		is6     bool
		magic   string
		transit *netipx.IPSet
	}{
		{
			name:    "v4-empty-transit-pool",
			magic:   "100.64.0.0/24",
			transit: &netipx.IPSet{},
		},
		{
			name:    "v4-exhausted-transit-pool",
			magic:   "100.64.0.0/24",
			transit: mustIPSetFromPrefix("169.254.0.0/30"),
		},
		{
			name:    "v6-empty-transit-pool",
			is6:     true,
			magic:   "fd7a:115c:a1e0:a99c:0100::/80",
			transit: &netipx.IPSet{},
		},
		{
			name:    "v6-exhausted-transit-pool",
			is6:     true,
			magic:   "fd7a:115c:a1e0:a99c:0100::/80",
			transit: mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0200::/127"),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const appName = "a"
			c := newConn25(t.Logf).client

			magicPool, transitPool := &c.v4MagicIPPool, &c.v4TransitIPPool
			if tt.is6 {
				magicPool, transitPool = &c.v6MagicIPPool, &c.v6TransitIPPool
			}
			*magicPool = newIPPool(mustIPSetFromPrefix(tt.magic))
			*transitPool = newIPPool(tt.transit)

			// Reserve until the transit pool runs out, then keep going. Every
			// failure past that point must leave the magic pool untouched.
			var gotErr error
			var reserved int
			for i := range 5 {
				dst := netip.AddrFrom4([4]byte{0, 0, 0, byte(i + 1)})
				if tt.is6 {
					dst = netip.MustParseAddr(fmt.Sprintf("::%d", i+1))
				}
				domain := must.Get(dnsname.ToFQDN(fmt.Sprintf("e%d.example.com.", i)))
				if _, err := c.reserveAddresses(appName, domain, dst, 10, testConnectorPeer, ""); err != nil {
					gotErr = err
				} else {
					reserved++
				}
			}
			if !errors.Is(gotErr, errPoolExhausted) {
				t.Fatalf("want errPoolExhausted from the transit pool, got %v", gotErr)
			}
			if got := (*magicPool).inUseCount(); got != int64(reserved) {
				t.Errorf("magic pool has %d addresses in use, want %d (one per successful reservation)", got, reserved)
			}
			if got := (*transitPool).inUseCount(); got != int64(reserved) {
				t.Errorf("transit pool has %d addresses in use, want %d (one per successful reservation)", got, reserved)
			}
		})
	}
}

// TestReserveAddressesRollbackOnQueueFull checks that an assignment that
// couldn't be enqueued isn't left behind. The connector never learns about such
// an assignment, and nothing will tell it later, so keeping it would mean every
// later lookup for the same domain/dst returns a mapping the connector can't
// use.
//
// The same goes for switching an existing assignment to a new connector: a
// switch that couldn't be enqueued must leave the assignment as it was, with
// the new connector's Transit IP back in its pool.
func TestReserveAddressesRollbackOnQueueFull(t *testing.T) {
	otherConnector := (&tailcfg.Node{
		ID:       tailcfg.NodeID(100),
		Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
		Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 31: 0x64})),
	}).View()
	for _, tt := range []struct {
		name string
		dst  netip.Addr
	}{
		{
			name: "v4",
			dst:  netip.MustParseAddr("0.0.0.1"),
		},
		{
			name: "v6",
			dst:  netip.MustParseAddr("::1"),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const appName = "a"
			domain := must.Get(dnsname.ToFQDN("example.com."))
			c := newConn25(t.Logf).client
			c.v4MagicIPPool = newIPPool(mustIPSetFromPrefix("100.64.0.0/24"))
			c.v6MagicIPPool = newIPPool(mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0100::/80"))
			c.v4TransitIPPool = newIPPool(mustIPSetFromPrefix("169.254.0.0/24"))
			c.v6TransitIPPool = newIPPool(mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0200::/80"))

			magicPool, transitPool := c.v4MagicIPPool, c.v4TransitIPPool
			if tt.dst.Is6() {
				magicPool, transitPool = c.v6MagicIPPool, c.v6TransitIPPool
			}

			// Nothing reads this channel, so the first enqueue fills it and the
			// second one fails.
			c.addrsCh = make(chan addrs, 1)
			if _, err := c.reserveAddresses(appName, "filler.example.com.", tt.dst, 10, testConnectorPeer, ""); err != nil {
				t.Fatal(err)
			}

			_, err := c.reserveAddresses(appName, domain, tt.dst, 10, testConnectorPeer, "")
			if !errors.Is(err, errQueueFull) {
				t.Fatalf("want errQueueFull, got %v", err)
			}

			// Only the filler assignment should remain, in every index.
			if got := len(c.assignments.byMagicIP); got != 1 {
				t.Errorf("want 1 entry in byMagicIP, got %d", got)
			}
			if got := len(c.assignments.byTransitIP); got != 1 {
				t.Errorf("want 1 entry in byTransitIP, got %d", got)
			}
			if got := len(c.assignments.byDomainDst); got != 1 {
				t.Errorf("want 1 entry in byDomainDst, got %d", got)
			}
			if got := c.assignments.byExpiresAt.Len(); got != 1 {
				t.Errorf("want 1 entry in byExpiresAt, got %d", got)
			}
			if _, ok := c.assignments.lookupByDomainDst(domain, tt.dst); ok {
				t.Error("dropped assignment is still reachable by domain/dst")
			}

			// Both addresses should be back in their pools.
			if got := magicPool.inUseCount(); got != 1 {
				t.Errorf("magic pool has %d addresses in use, want 1 (the filler)", got)
			}
			if got := transitPool.inUseCount(); got != 1 {
				t.Errorf("transit pool has %d addresses in use, want 1 (the filler)", got)
			}

			// Once there's room again, the next attempt gets a fresh
			// assignment and actually enqueues it.
			<-c.addrsCh
			as, err := c.reserveAddresses(appName, domain, tt.dst, 10, testConnectorPeer, "")
			if err != nil {
				t.Fatal(err)
			}
			select {
			case queued := <-c.addrsCh:
				if queued.currentConnector != as.currentConnector {
					t.Errorf("queued transit IP %v, want %v", queued.currentConnector, as.currentConnector)
				}
			default:
				t.Error("reservation after rollback didn't enqueue an assignment")
			}

			// Another connector answers for the same domain/dst while the
			// queue is full, so the switch to it can't be enqueued.
			c.addrsCh <- addrs{}
			oldTransit := as.currentConnector
			_, err = c.reserveAddresses(appName, domain, tt.dst, 10, otherConnector, "")
			if !errors.Is(err, errQueueFull) {
				t.Fatalf("switching connector: want errQueueFull, got %v", err)
			}

			// The assignment should be as it was, and only its and the
			// filler's Transit IPs should be indexed and in use.
			if as.currentConnector != oldTransit {
				t.Errorf("current transit IP after failed switch = %v, want %v", as.currentConnector, oldTransit)
			}
			if got := len(as.connectors); got != 1 {
				t.Errorf("want 1 connector after failed switch, got %d", got)
			}
			if got := len(c.assignments.byTransitIP); got != 2 {
				t.Errorf("want 2 entries in byTransitIP after failed switch, got %d", got)
			}
			if got := transitPool.inUseCount(); got != 2 {
				t.Errorf("transit pool has %d addresses in use after failed switch, want 2", got)
			}

			// Once there's room again, the next answer from the other
			// connector switches to it and actually enqueues the registration.
			<-c.addrsCh
			if _, err := c.reserveAddresses(appName, domain, tt.dst, 10, otherConnector, ""); err != nil {
				t.Fatal(err)
			}
			select {
			case queued := <-c.addrsCh:
				ca := queued.connectors[queued.currentConnector]
				if queued.currentConnector != as.currentConnector || ca.node.ID() != otherConnector.ID() {
					t.Errorf("queued transit IP %v for %v, want %v for %v",
						queued.currentConnector, ca.node.ID(), as.currentConnector, otherConnector.ID())
				}
			default:
				t.Error("switch after rollback didn't enqueue a registration")
			}
		})
	}
}

// TestReserveAddressesSwitchConnector checks what reserveAddresses returns,
// and what it queues for sendLoop to register, as DNS responses for a domain
// and destination arrive from different connectors. The assignment, and so
// its Magic IP, stays the same throughout; the connector it currently uses
// changes, and each connector keeps its own Transit IP.
func TestReserveAddressesSwitchConnector(t *testing.T) {
	newConnector := func(id byte) tailcfg.NodeView {
		return (&tailcfg.Node{
			ID:       tailcfg.NodeID(id),
			Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
			Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 31: id})),
		}).View()
	}
	connA, connB, connC := testConnectorPeer, newConnector(100), newConnector(101)

	c := newConn25(t.Logf).client
	c.v4MagicIPPool = newIPPool(mustIPSetFromPrefix("100.64.0.0/24"))
	c.v4TransitIPPool = newIPPool(mustIPSetFromPrefix("169.254.0.0/24"))
	c.addrsCh = make(chan addrs, 1)

	steps := []struct {
		name  string
		conn  tailcfg.NodeView
		token string

		// wantCurrent is the connector the returned assignment currently uses.
		wantCurrent tailcfg.NodeView
		// wantQueued is whether a registration of wantCurrent's Transit IP,
		// with token, is queued.
		wantQueued bool
	}{
		{name: "new-assignment", conn: connA, token: "a1", wantCurrent: connA, wantQueued: true},
		{name: "same-connector", conn: connA, token: "a2", wantCurrent: connA},
		{name: "new-connector", conn: connB, token: "b1", wantCurrent: connB, wantQueued: true},
		{name: "switch-back", conn: connA, token: "a3", wantCurrent: connA},
		{name: "another-new-connector", conn: connC, token: "c1", wantCurrent: connC, wantQueued: true},
	}

	var first *addrs
	transitFor := map[tailcfg.NodeID]netip.Addr{} // each connector's Transit IP, once seen
	for _, step := range steps {
		as, err := c.reserveAddresses("a", "example.com.", netip.MustParseAddr("1.0.0.1"), time.Minute, step.conn, step.token)
		if err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		var queued []addrs
		for len(c.addrsCh) > 0 {
			queued = append(queued, <-c.addrsCh)
		}

		if first == nil {
			first = as
		} else if as != first || as.magic != first.magic {
			// The MagicIP stays the same through all the steps.
			t.Errorf("%s: returned assignment %p with Magic IP %v, want the existing %p with %v", step.name, as, as.magic, first, first.magic)
		}
		current := as.connectors[as.currentConnector]
		if current.node.ID() != step.wantCurrent.ID() || current.token != step.token {
			t.Errorf("%s: current connector %v with token %q, want %v with %q", step.name, current.node.ID(), current.token, step.wantCurrent.ID(), step.token)
		}
		if owner, ok := c.assignments.lookupByTransitIP(as.currentConnector); !ok || owner != as {
			t.Errorf("%s: current Transit IP %v isn't indexed to the assignment in byTransitIP", step.name, as.currentConnector)
		}
		if tip, ok := transitFor[current.node.ID()]; ok && tip != as.currentConnector {
			t.Errorf("%s: current Transit IP %v, want %v's existing %v", step.name, as.currentConnector, current.node.ID(), tip)
		}
		transitFor[current.node.ID()] = as.currentConnector

		if !step.wantQueued {
			if len(queued) != 0 {
				t.Errorf("%s: queued %d registrations, want none", step.name, len(queued))
			}
			continue
		}
		if len(queued) != 1 {
			t.Fatalf("%s: queued %d registrations, want 1", step.name, len(queued))
		}
		q := queued[0]
		qca := q.connectors[q.currentConnector]
		if q.currentConnector != as.currentConnector || qca.node.ID() != step.wantCurrent.ID() || qca.token != step.token {
			t.Errorf("%s: queued %v for %v with token %q, want %v for %v with %q",
				step.name, q.currentConnector, qca.node.ID(), qca.token, as.currentConnector, step.wantCurrent.ID(), step.token)
		}
	}
}

func TestResetDrainsQueuedAssignments(t *testing.T) {
	const appName = "a"
	conn25 := newConn25(t.Logf)
	conn25.reconfig(&config{
		isConfigured: true,
		appsByName:   map[string]appctype.AppConnectorAttr{appName: {}},
		ipSets: ipSets{
			v4Magic:   mustIPSetFromPrefix("100.64.0.0/24"),
			v6Magic:   mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0100::/80"),
			v4Transit: mustIPSetFromPrefix("169.254.0.0/24"),
			v6Transit: mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0200::/80"),
		},
	})
	c := conn25.client

	// Nothing reads the channel, so these assignments stay queued.
	for _, dst := range []netip.Addr{netip.MustParseAddr("0.0.0.1"), netip.MustParseAddr("::1")} {
		if _, err := c.reserveAddresses(appName, "example.com.", dst, 10, testConnectorPeer, ""); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(c.addrsCh); got != 2 {
		t.Fatalf("want 2 queued assignments before reset, got %d", got)
	}

	c.reset()

	if got := len(c.addrsCh); got != 0 {
		t.Errorf("want empty send queue after reset, got %d queued assignments", got)
	}

	// The channel is still usable afterwards.
	as, err := c.reserveAddresses(appName, "example.com.", netip.MustParseAddr("0.0.0.1"), 10, testConnectorPeer, "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case queued := <-c.addrsCh:
		if queued.currentConnector != as.currentConnector {
			t.Errorf("queued transit IP %v, want %v", queued.currentConnector, as.currentConnector)
		}
	default:
		t.Error("reservation after reset didn't enqueue an assignment")
	}
}

// TestResetDropsInFlightAssignment covers the assignment that sendLoop has
// already taken off the queue when reset runs: the drain can't reach it, and
// because reset rebuilds the pools from scratch the same transit IP can be
// handed back out, so a presence check on byTransitIP would wrongly let the
// stale assignment register its connector.
func TestResetDropsInFlightAssignment(t *testing.T) {
	const appName = "a"
	conn25 := newConn25(t.Logf)
	conn25.reconfig(&config{
		isConfigured: true,
		appsByName:   map[string]appctype.AppConnectorAttr{appName: {}},
		ipSets: ipSets{
			v4Magic:   mustIPSetFromPrefix("100.64.0.0/24"),
			v6Magic:   mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0100::/80"),
			v4Transit: mustIPSetFromPrefix("169.254.0.0/24"),
			v6Transit: mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0200::/80"),
		},
	})
	c := conn25.client

	oldConnector := (&tailcfg.Node{
		ID:       tailcfg.NodeID(7),
		Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
		Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 31: 0x07})),
	}).View()

	dst := netip.MustParseAddr("0.0.0.1")
	as, err := c.reserveAddresses(appName, "example.com.", dst, 10, oldConnector, "")
	if err != nil {
		t.Fatal(err)
	}
	// Stand in for sendLoop dequeuing the assignment and blocking in the
	// PeerAPI request: it's out of the queue, and no lock is held.
	inFlight := <-c.addrsCh

	c.reset()

	// The new profile reserves and gets the same transit IP back, so the
	// stale assignment's IP is present in byTransitIP again.
	fresh, err := c.reserveAddresses(appName, "example.com.", dst, 10, testConnectorPeer, "")
	if err != nil {
		t.Fatal(err)
	}
	if fresh.currentConnector != as.currentConnector {
		t.Fatalf("test needs the transit IP to be reused after reset: got %v, want %v",
			fresh.currentConnector, as.currentConnector)
	}

	// The in-flight request now completes against the new state.
	err = c.addTransitIPForConnector(inFlight)
	if !errors.Is(err, errStaleGeneration) {
		t.Errorf("applying an assignment from before the reset: got error %v, want %v", err, errStaleGeneration)
	}
	if tips, ok := c.lookupTransitIPsByConnID(oldConnector.ID()); ok {
		t.Errorf("connector from before the reset got transit IPs registered: %v", tips)
	}
}

func (c *client) currentGeneration() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation
}

// enqueueAddressAssignmentForTest is [client.enqueueAddressAssignmentLocked]
// with the lock it expects callers to hold, plus the generation stamp that
// [client.reserveAddresses] would have applied. The production callers all
// enqueue from inside a c.mu critical section; tests reach for it on its own,
// and build the [addrs] by hand rather than reserving one. Without the stamp
// such an assignment looks like it predates the last [client.reset] and is
// silently dropped.
func (c *client) enqueueAddressAssignmentForTest(as *addrs) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	as.generation = c.generation
	return c.enqueueAddressAssignmentLocked(as)
}

func TestTransitIPConnMapping(t *testing.T) {
	conn25 := newConn25(t.Logf)

	tip := netip.MustParseAddr("169.254.0.1")
	as := &addrs{
		dst:              netip.MustParseAddr("1.2.3.1"),
		magic:            netip.MustParseAddr("100.64.0.1"),
		generation:       conn25.client.currentGeneration(),
		currentConnector: tip,
		connectors: map[netip.Addr]connectorAddr{
			tip: {
				transit: tip,
			},
		},
		domain: "woo.example.com.",
		app:    "app1",
	}
	// forConnector is the assignment as it would reach
	// [client.addTransitIPForConnector] had it been reserved against n.
	forConnector := func(n tailcfg.NodeView) addrs {
		a := *as
		current := a.connectors[a.currentConnector]
		current.node = n
		a.connectors[a.currentConnector] = current
		return a
	}

	connectorPeers := []tailcfg.NodeView{
		(&tailcfg.Node{
			ID:       tailcfg.NodeID(0),
			Tags:     []string{"tag:woo"},
			Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
			Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 31: 0x01})),
		}).View(),
		(&tailcfg.Node{
			ID:       tailcfg.NodeID(2),
			Tags:     []string{"tag:hoo"},
			Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
			Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 31: 0x02})),
		}).View(),
	}

	// Adding a transit IP that isn't known should fail
	if err := conn25.client.addTransitIPForConnector(forConnector(connectorPeers[1])); err == nil {
		t.Error("adding an unknown transit IP should fail")
	}

	// Insert the address assignments
	conn25.client.assignments.insert(as)

	// Adding a transit IP for a node with an unset node ID should fail
	if err := conn25.client.addTransitIPForConnector(forConnector(connectorPeers[0])); err == nil {
		t.Error("adding an transit IP mapping for a connector with a zero node ID should fail")
	}
	// Adding a transit IP that is known should succeed
	if err := conn25.client.addTransitIPForConnector(forConnector(connectorPeers[1])); err != nil {
		t.Errorf("unexpected error for first time add: %v", err)
	}
	// And doing it again shouldn't fail (this is done when resending mappings
	// to a restarted connector)
	if err := conn25.client.addTransitIPForConnector(forConnector(connectorPeers[1])); err != nil {
		t.Errorf("error adding duplicate transitIP for a connector: %v", err)
	}
}

// TestLookupTransitIPsByConnIDOrder covers the stable-order requirement that
// [ipnext.Hooks.ExtraWireGuardAllowedIPs], which this lookup feeds, places on
// its results: an unchanged set of Transit IPs has to come back in an unchanged
// order, or the consumer reads it as a change and resyncs the connector's
// WireGuard peer on every reconfig. byConnID stores the Transit IPs in a
// map-backed set, which iterates in a different order each time, so this only
// holds because the lookup sorts.
func TestLookupTransitIPsByConnIDOrder(t *testing.T) {
	const appName = "a"
	conn25 := newConn25(t.Logf)
	conn25.reconfig(&config{
		isConfigured: true,
		appsByName:   map[string]appctype.AppConnectorAttr{appName: {}},
		ipSets: ipSets{
			v4Magic:   mustIPSetFromPrefix("100.64.0.0/24"),
			v6Magic:   mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0100::/80"),
			v4Transit: mustIPSetFromPrefix("169.254.0.0/24"),
			v6Transit: mustIPSetFromPrefix("fd7a:115c:a1e0:a99c:0200::/80"),
		},
	})
	c := conn25.client

	// Reserve a handful of assignments against one connector, mixing families
	// so the result spans the v4/v6 boundary.
	var reserved []*addrs
	for i := range 4 {
		for _, dst := range []netip.Addr{
			netip.MustParseAddr(fmt.Sprintf("0.0.0.%d", i+1)),
			netip.MustParseAddr(fmt.Sprintf("2001:db8::%d", i+1)),
		} {
			as, err := c.reserveAddresses(appName, "example.com.", dst, time.Minute, testConnectorPeer, "")
			if err != nil {
				t.Fatalf("reserveAddresses(%v): %v", dst, err)
			}
			reserved = append(reserved, as)
		}
	}
	// Register them in reverse, so insertion order isn't the sorted order.
	for i := len(reserved) - 1; i >= 0; i-- {
		if err := c.addTransitIPForConnector(*reserved[i]); err != nil {
			t.Fatalf("addTransitIPForConnector(%v): %v", reserved[i].currentConnector, err)
		}
	}

	want := make([]netip.Prefix, 0, len(reserved))
	for _, as := range reserved {
		tip := as.currentConnector
		want = append(want, netip.PrefixFrom(tip, tip.BitLen()))
	}
	tsaddr.SortPrefixes(want)

	// Repeat the lookup: one sorted result could be the luck of the map, but
	// a run of identical ones can only come from sorting.
	for range 10 {
		got, ok := c.lookupTransitIPsByConnID(testConnectorPeer.ID())
		if !ok {
			t.Fatalf("no Transit IPs registered for connector %d", testConnectorPeer.ID())
		}
		if !slices.Equal(got, want) {
			t.Fatalf("Transit IPs out of order:\n got %v\nwant %v", got, want)
		}
	}
}

// registerTransitIPs registers each assignment's Transit IP with its connector,
// as the PeerAPI round trip in sendLoop does in production, so that
// [client.prepareNewFlowForMagicIP] considers the Transit IP routable. With no
// assignments given it registers every assignment the client currently holds,
// for tests that create them indirectly by running a DNS response through the
// extension.
func registerTransitIPs(t *testing.T, c *client, assignments ...*addrs) {
	t.Helper()
	if len(assignments) == 0 {
		c.mu.Lock()
		for _, as := range c.assignments.byMagicIP {
			assignments = append(assignments, as)
		}
		c.mu.Unlock()
	}
	for _, as := range assignments {
		if err := c.addTransitIPForConnector(*as); err != nil {
			t.Fatal(err)
		}
	}
}

// TestPrepareNewFlowForMagicIPRoutability checks that a Transit IP is only handed
// to the datapath once it has been registered against its connector, which is
// what puts it in that peer's WireGuard allowed IPs. Before that, and again
// after a [client.reset] drops the registration, the mapping exists but
// WireGuard would have nowhere to send the packets.
func TestPrepareNewFlowForMagicIPRoutability(t *testing.T) {
	magicIP := netip.MustParseAddr("100.64.0.1")
	transitIP := netip.MustParseAddr("169.254.0.1")

	c := newConn25(t.Logf).client
	connector := (&tailcfg.Node{
		ID:       tailcfg.NodeID(2),
		Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
		Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 31: 0x02})),
	}).View()
	as := &addrs{
		dst:              netip.MustParseAddr("1.2.3.1"),
		magic:            magicIP,
		generation:       c.currentGeneration(),
		currentConnector: transitIP,
		connectors: map[netip.Addr]connectorAddr{
			transitIP: {
				transit: transitIP,
				node:    connector,
			},
		},
		domain: "woo.example.com.",
		app:    "app1",
	}

	// No assignment at all yet.
	if _, err := c.prepareNewFlowForMagicIP(magicIP); !errors.Is(err, errNoMagicIPAssignment) {
		t.Errorf("before reserving: got error %v, want %v", err, errNoMagicIPAssignment)
	}

	// The assignment exists, but the connector hasn't acknowledged it, so the
	// Transit IP isn't in WireGuard yet.
	if err := c.assignments.insert(as); err != nil {
		t.Fatal(err)
	}
	if _, err := c.prepareNewFlowForMagicIP(magicIP); !errors.Is(err, ErrTransitIPNotRoutable) {
		t.Errorf("before registering with the connector: got error %v, want %v", err, ErrTransitIPNotRoutable)
	}
	if got := as.activeFlowCount; got != 0 {
		t.Errorf("unroutable Transit IP counted %d flows, want 0", got)
	}

	// Registering it with the connector makes it usable.
	if err := c.addTransitIPForConnector(*as); err != nil {
		t.Fatal(err)
	}
	ref, err := c.prepareNewFlowForMagicIP(magicIP)
	if err != nil {
		t.Errorf("after registering with the connector: unexpected error %v", err)
	}
	if tip := ref.TransitIP(); tip != transitIP {
		t.Errorf("after registering with the connector: got transit IP %v, want %v", tip, transitIP)
	}
	ref.Release()

	// A reset clears the WireGuard registrations along with everything else.
	c.reset()
	fresh := *as
	fresh.expiresAt = time.Time{}
	fresh.generation = c.currentGeneration()
	if err := c.assignments.insert(&fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := c.prepareNewFlowForMagicIP(magicIP); !errors.Is(err, ErrTransitIPNotRoutable) {
		t.Errorf("after reset: got error %v, want %v", err, ErrTransitIPNotRoutable)
	}
}

func TestIsKnownTransitIP(t *testing.T) {
	knownTip := netip.MustParseAddr("100.64.0.41")
	unknownTip := netip.MustParseAddr("100.64.0.42")

	c := newConn25(t.Logf)
	err := c.client.assignments.insert(&addrs{
		currentConnector: knownTip,
		connectors: map[netip.Addr]connectorAddr{
			knownTip: {
				transit: knownTip,
			},
		},
	})
	if err != nil {
		t.Errorf("error inserting address assignment: %v", err)
		return
	}

	if !c.client.isKnownTransitIP(knownTip) {
		t.Fatal("knownTip: should have been known")
	}
	if c.client.isKnownTransitIP(unknownTip) {
		t.Fatal("unknownTip: should not have been known")
	}
}

func TestLinkLocalAllow(t *testing.T) {
	knownTip := netip.MustParseAddr("100.64.0.41")

	c := newConn25(t.Logf)
	err := c.client.assignments.insert(&addrs{
		currentConnector: knownTip,
		connectors: map[netip.Addr]connectorAddr{
			knownTip: {
				transit: knownTip,
			},
		},
	})
	if err != nil {
		t.Fatalf("error inserting address assignment: %v", err)
	}

	if allow, _ := c.client.linkLocalAllow(packet.Parsed{
		Dst: netip.AddrPortFrom(knownTip, 1234),
	}); !allow {
		t.Fatal("knownTip: should have been allowed")
	}

	if allow, _ := c.client.linkLocalAllow(packet.Parsed{
		Dst: netip.AddrPort{},
	}); allow {
		t.Fatal("unknownTip: should not have been allowed")
	}
}

func TestReconfigDoesNotReissueInUseAddresses(t *testing.T) {
	appName := "app1"
	mustRange := func(from, to string) netipx.IPRange {
		return netipx.IPRangeFrom(netip.MustParseAddr(from), netip.MustParseAddr(to))
	}
	beforeRangeV4 := mustRange("0.0.0.1", "0.0.0.3")
	beforeRangeV6 := mustRange("::1", "::3")
	afterRangeV4 := mustRange("0.0.0.4", "0.0.0.7")
	afterRangeV6 := mustRange("::4", "::7")
	makeNodeFromMagicRange := func(v4, v6 netipx.IPRange) tailcfg.NodeView {
		return makeSelfNode(t, []appctype.AppConnectorAttr{{
			Name:       appName,
			Connectors: []string{"tag:woo"},
			Domains:    []string{"example.com"},
			Mode:       appctype.MagicIP,
		}}, appctype.Conn25PoolsAttr{
			V4MagicIPPool:   []netipx.IPRange{v4},
			V6MagicIPPool:   []netipx.IPRange{v6},
			V4TransitIPPool: []netipx.IPRange{mustRange("169.254.0.0", "169.254.0.10")},
			V6TransitIPPool: []netipx.IPRange{mustRange("fd7a:115c:a1e0:a99c:0200::", "fd7a:115c:a1e0:a99c:0200::10")},
		}, []string{})
	}
	domain := must.Get(dnsname.ToFQDN("example.com."))

	for _, tt := range []struct {
		name   string
		dstOne netip.Addr
		dstTwo netip.Addr
	}{
		{
			name:   "v4",
			dstOne: netip.MustParseAddr("0.0.0.100"),
			dstTwo: netip.MustParseAddr("0.0.0.101"),
		},
		{
			name:   "v6",
			dstOne: netip.MustParseAddr("::100"),
			dstTwo: netip.MustParseAddr("::101"),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn25(t.Logf)
			ext := &extension{
				conn25: c,
			}

			_, err := c.client.reserveAddresses(appName, domain, tt.dstOne, 10, testConnectorPeer, "")
			if !errors.Is(err, errUninitializedIPPool) {
				t.Fatalf("want %v, got %v", errUninitializedIPPool, err)
			}

			ext.onSelfChange(makeNodeFromMagicRange(beforeRangeV4, beforeRangeV6))
			beforeAddrs, err := c.client.reserveAddresses(appName, domain, tt.dstOne, 10, testConnectorPeer, "")
			if err != nil {
				t.Fatal(err)
			}
			ext.onSelfChange(makeNodeFromMagicRange(afterRangeV4, afterRangeV6))
			afterAddrs, err := c.client.reserveAddresses(appName, domain, tt.dstTwo, 10, testConnectorPeer, "")
			if err != nil {
				t.Fatal(err)
			}
			if afterAddrs.magic == beforeAddrs.magic {
				t.Errorf("pool reissued magic: %v that was already assigned", beforeAddrs.magic)
			}
		})
	}
}

// TestAddressExpiryDependsOnActiveFlows creates a Conn25 and
//
//  1. runs a DNS response through it
//  2. uses the ClientPrepareNewFlowForMagicIP API and its cleanup function,
//     and advances the clock
//  3. runs a second DNS response through the Conn25
//  4. asserts things about the expected state of the clients assignments
//     table based on 1-3
//
// to try and verify how the assignments table entries expiration is affected
// by the presence of active flows for the addresses in the entry
func TestAddressExpiryDependsOnActiveFlows(t *testing.T) {
	configuredDomain := "example.com"
	domainName := configuredDomain + "."
	dnsMessageName := dnsmessage.MustNewName(domainName)
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       "app1",
		Connectors: []string{"tag:woo"},
		Domains:    []string{configuredDomain},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)

	var ttlSecs uint32 = 300
	ttlDur := time.Duration(ttlSecs) * time.Second

	ipOne := netip.MustParseAddr("1.0.0.1")
	dnsRespIPOne := makeDNSResponseForSections(
		t,
		[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		[]dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttlSecs},
				Body:   &dnsmessage.AResource{A: ipOne.As4()},
			},
		},
		nil,
	)

	ipTwo := netip.MustParseAddr("1.0.0.2")
	dnsRespIPTwo := makeDNSResponseForSections(
		t,
		[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		[]dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttlSecs},
				Body:   &dnsmessage.AResource{A: ipTwo.As4()},
			},
		},
		nil,
	)

	tests := []struct {
		name                    string
		flowsAndTimeFx          func(*Conn25, *tstest.Clock, netip.Addr)
		secondDNSResponse       *resolver.Response
		assertSecondDNSResponse func(*testing.T, []byte)
		wantUnexpiredDstIPs     set.Set[netip.Addr]
		wantExpiredAtTime       map[netip.Addr]time.Duration // since the startTime
	}{
		{
			// The first dns response should create an assignments entry for ipOne
			// (tested elsewhere).
			// Then time advances past that entry's expiresAt.
			// Then a second dns response creates an assignments entry for ipTwo.
			// We clean up some expired assignments entries when we create a new one
			// and so we expect the entry for ipOne to be removed, and the entry for
			// ipTwo to be present.
			name: "flows-zero",
			flowsAndTimeFx: func(c *Conn25, clock *tstest.Clock, magic netip.Addr) {
				clock.Advance(30 * time.Hour)
			},
			wantUnexpiredDstIPs: set.SetOf([]netip.Addr{ipTwo}),
			wantExpiredAtTime: map[netip.Addr]time.Duration{
				ipTwo: (30 * time.Hour) + ttlDur,
			},
		},
		{
			// Same as flows-zero except this time the datapath has let us know that
			// there is a flow for the transit address that was assigned to the entry for
			// ipOne.
			// And so that entry does not get expired.
			name: "flows-not-zero",
			flowsAndTimeFx: func(c *Conn25, clock *tstest.Clock, magic netip.Addr) {
				c.ClientPrepareNewFlowForMagicIP(magic)
				clock.Advance(30 * time.Hour)
			},
			wantUnexpiredDstIPs: set.SetOf([]netip.Addr{ipOne, ipTwo}),
			wantExpiredAtTime: map[netip.Addr]time.Duration{
				ipOne: (30 * time.Hour) + extendForActiveFlowDuration,
				ipTwo: (30 * time.Hour) + ttlDur,
			},
		},
		{
			// Like flows-not-zero except that this time the datapath removed the
			// client flow after creating it.
			// So the expired entry is removed.
			name: "last-flow-removed-a-while-ago",
			flowsAndTimeFx: func(c *Conn25, clock *tstest.Clock, magic netip.Addr) {
				ref, _, _ := c.ClientPrepareNewFlowForMagicIP(magic)
				clock.Advance(30 * time.Hour)
				ref.Release()
				clock.Advance(3 * time.Minute)
			},
			wantUnexpiredDstIPs: set.SetOf([]netip.Addr{ipTwo}),
			wantExpiredAtTime: map[netip.Addr]time.Duration{
				ipTwo: (30 * time.Hour) + (3 * time.Minute) + ttlDur,
			},
		},
		{
			// Like last-flow-removed-a-while-ago except the flow was removed recently,
			// within the cooldown period.
			// And so the expired entry is not removed.
			name: "last-flow-recently-removed",
			flowsAndTimeFx: func(c *Conn25, clock *tstest.Clock, magic netip.Addr) {
				ref, _, _ := c.ClientPrepareNewFlowForMagicIP(magic)
				clock.Advance(30 * time.Hour)
				ref.Release()
				clock.Advance(1 * time.Second)
			},
			wantUnexpiredDstIPs: set.SetOf([]netip.Addr{ipOne, ipTwo}),
			wantExpiredAtTime: map[netip.Addr]time.Duration{
				ipOne: (30 * time.Hour) + extendForActiveFlowDuration + (1 * time.Second),
				ipTwo: (30 * time.Hour) + (1 * time.Second) + ttlDur,
			},
		},
		{
			// Like flows-not-zero except that the second dns response is for the same address as the first.
			// So the entry is not removed.
			name:              "repeated-response-with-expired-and-active-flow",
			secondDNSResponse: dnsRespIPOne,
			flowsAndTimeFx: func(c *Conn25, clock *tstest.Clock, magic netip.Addr) {
				c.ClientPrepareNewFlowForMagicIP(magic)
				clock.Advance(30 * time.Hour)
			},
			wantUnexpiredDstIPs: set.SetOf([]netip.Addr{ipOne}),
			wantExpiredAtTime: map[netip.Addr]time.Duration{
				ipOne: (30 * time.Hour) + ttlDur,
			},
			assertSecondDNSResponse: assertParsesToAnswers(
				[]netip.Addr{
					netip.MustParseAddr("100.64.0.0"),
				},
			),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn25(logger.Discard)
			startTime := time.Now()
			clock := tstest.NewClock(tstest.ClockOpts{Start: startTime})
			c.client.assignments.clock = clock
			cfg := mustConfig(t, sn)
			c.reconfig(cfg)

			ext := &extension{
				conn25: c,
				host: &testHost{nb: &testNodeBackend{
					peers: []tailcfg.NodeView{testConnectorPeer},
				}},
			}

			// we get a dns response for ipone
			bs1 := ext.mapDNSResponse(dnsRespIPOne)
			assertParsesToAnswers(
				[]netip.Addr{
					netip.MustParseAddr("100.64.0.0"),
				},
			)(t, bs1)

			ipOneDD := domainDst{
				domain: dnsname.FQDN(domainName),
				dst:    ipOne,
			}

			// the connector acknowledges the assignment, which is what makes
			// its Transit IP routable and so eligible to carry a flow
			registerTransitIPs(t, c.client)

			// there are client flows and time passes
			tt.flowsAndTimeFx(c, clock, c.client.assignments.byDomainDst[ipOneDD].magic)

			// then a second dns response
			dnsR2 := tt.secondDNSResponse
			assertSecondResponseFx := tt.assertSecondDNSResponse
			if dnsR2 == nil {
				dnsR2 = dnsRespIPTwo
				assertSecondResponseFx = assertParsesToAnswers(
					[]netip.Addr{
						netip.MustParseAddr("100.64.0.1"),
					},
				)
			}
			bs2 := ext.mapDNSResponse(dnsR2)
			assertSecondResponseFx(t, bs2)

			// assert which addresses have expired / remain unexpired
			assignmentsDsts := set.Set[netip.Addr]{}
			for _, a := range c.client.assignments.byMagicIP {
				assignmentsDsts.Add(a.dst)
			}
			if !assignmentsDsts.Equal(tt.wantUnexpiredDstIPs) {
				t.Fatalf("unexpired dst IPs: want: %v, got %v", tt.wantUnexpiredDstIPs, assignmentsDsts)
			}

			for a, dur := range tt.wantExpiredAtTime {
				dd := domainDst{
					domain: dnsname.FQDN(domainName),
					dst:    a,
				}
				as := c.client.assignments.byDomainDst[dd]
				expected := startTime.Add(dur)
				if !as.expiresAt.Equal(expected) {
					t.Fatalf("a: %v, as.ExpiredAt: %v, expected: %v, dur: %v", a, as.expiresAt, expected, dur)
				}
			}
		})
	}
}

// TestFlowRemovedAfterTransitIPReassigned checks that a flow removal arriving
// after its assignment was dropped, and the transit IP handed back out, leaves
// the new assignment alone. The datapath creates flows on tun goroutines while
// [client.reset] runs on the profile-change path, so a flow created just before
// a reset can outlive the assignment it was counted against.
func TestFlowRemovedAfterTransitIPReassigned(t *testing.T) {
	const appName = "app1"
	const domain = dnsname.FQDN("example.com.")
	const ttl = 5 * time.Minute
	dstOne := netip.MustParseAddr("1.0.0.1")
	dstTwo := netip.MustParseAddr("1.0.0.2")

	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       appName,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)

	c := newConn25(logger.Discard)
	clock := tstest.NewClock(tstest.ClockOpts{Start: time.Now()})
	c.client.assignments.clock = clock
	c.reconfig(mustConfig(t, sn))

	before, err := c.client.reserveAddresses(appName, domain, dstOne, ttl, testConnectorPeer, "")
	if err != nil {
		t.Fatal(err)
	}
	transit := before.currentConnector
	registerTransitIPs(t, c.client, before)

	// A flow is established against that assignment, and then the profile
	// changes and the client's state is reset out from under the flow.
	ref, ok, err := c.ClientPrepareNewFlowForMagicIP(before.magic)
	if err != nil || !ok {
		t.Fatalf("ClientPrepareNewFlowForMagicIP(%v) = (_, %v, %v), want (_, true, nil)", before.magic, ok, err)
	}
	c.client.reset()

	// reset rebuilds the pools, so iteration restarts and the next assignment
	// is handed the same transit IP, now for a different destination.
	after, err := c.client.reserveAddresses(appName, domain, dstTwo, ttl, testConnectorPeer, "")
	if err != nil {
		t.Fatal(err)
	}
	if after.currentConnector != transit {
		t.Fatalf("transit %v was not reissued after reset (got %v); this test no longer covers reassignment", transit, after.currentConnector)
	}
	if after == before {
		t.Fatal("expected a distinct assignment after reset")
	}

	// The pre-reset flow is finally torn down. The removal refers to an
	// assignment that no longer exists, so it must not touch the new one.
	ref.Release()

	if got := after.activeFlowCount; got != 0 {
		t.Errorf("activeFlowCount for reissued transit %v = %d, want 0", transit, got)
	}

	// A zero flow count must leave the reissued assignment able to expire and
	// return its addresses to the pools. A negative count can never satisfy
	// popExpired's zero-flow test, which would pin it in the expiry heap.
	clock.Advance(ttl + deadFlowWaitTimeout + time.Minute)
	if got := c.client.assignments.popExpired(clock.Now()); got != after {
		t.Errorf("popExpired = %+v, want the reissued assignment for %v", got, dstTwo)
	}
}

// TestFlowRemovedDoesNotReclaimReissuedTransitIPInUse is
// [TestFlowRemovedAfterTransitIPReassigned] where the reissued assignment has a
// live flow of its own. A removal misattributed to it would drop its count to
// zero while that flow is still forwarding, reclaiming both of its addresses
// back to the pools mid-connection. Clamping the count at zero does not catch
// this, because the misattributed decrement lands on a positive count.
func TestFlowRemovedDoesNotReclaimReissuedTransitIPInUse(t *testing.T) {
	const appName = "app1"
	const domain = dnsname.FQDN("example.com.")
	const ttl = 5 * time.Minute
	dstOne := netip.MustParseAddr("1.0.0.1")
	dstTwo := netip.MustParseAddr("1.0.0.2")

	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       appName,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)

	c := newConn25(logger.Discard)
	clock := tstest.NewClock(tstest.ClockOpts{Start: time.Now()})
	c.client.assignments.clock = clock
	c.reconfig(mustConfig(t, sn))

	before, err := c.client.reserveAddresses(appName, domain, dstOne, ttl, testConnectorPeer, "")
	if err != nil {
		t.Fatal(err)
	}
	transit := before.currentConnector
	registerTransitIPs(t, c.client, before)

	staleRef, ok, err := c.ClientPrepareNewFlowForMagicIP(before.magic)
	if err != nil || !ok {
		t.Fatalf("ClientPrepareNewFlowForMagicIP(%v) = (_, %v, %v), want (_, true, nil)", before.magic, ok, err)
	}
	c.client.reset()

	after, err := c.client.reserveAddresses(appName, domain, dstTwo, ttl, testConnectorPeer, "")
	if err != nil {
		t.Fatal(err)
	}
	if after.currentConnector != transit {
		t.Fatalf("transit %v was not reissued after reset (got %v); this test no longer covers reassignment", transit, after.currentConnector)
	}
	if after == before {
		t.Fatal("expected a distinct assignment after reset")
	}
	registerTransitIPs(t, c.client, after)

	// The reissued assignment picks up a flow of its own, which is still live
	// when the pre-reset flow is torn down.
	if _, ok, err := c.ClientPrepareNewFlowForMagicIP(after.magic); err != nil || !ok {
		t.Fatalf("ClientPrepareNewFlowForMagicIP(%v) = (_, %v, %v), want (_, true, nil)", after.magic, ok, err)
	}
	if got := after.activeFlowCount; got != 1 {
		t.Fatalf("activeFlowCount for the reissued assignment = %d, want 1", got)
	}
	staleRef.Release()
	if got := after.activeFlowCount; got != 1 {
		t.Errorf("activeFlowCount after the stale removal = %d, want 1", got)
	}

	// With a flow still active, the assignment must hold its addresses.
	clock.Advance(ttl + deadFlowWaitTimeout + time.Minute)
	if got := c.client.assignments.popExpired(clock.Now()); got != nil {
		t.Errorf("popExpired = %+v, want nil; the assignment for %v is still in use", got, dstTwo)
	}
}

// TestFlowCleanupRunsOnce checks that a flow's cleanup releases its reference
// to the assignment at most once, so a caller that runs the same cleanup more
// than once cannot undercount the flows still forwarding over that assignment
// and have its addresses reclaimed back to the pools mid-connection.
func TestFlowCleanupRunsOnce(t *testing.T) {
	const appName = "app1"
	const domain = dnsname.FQDN("example.com.")
	const ttl = 5 * time.Minute
	dst := netip.MustParseAddr("1.0.0.1")

	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       appName,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)

	c := newConn25(logger.Discard)
	clock := tstest.NewClock(tstest.ClockOpts{Start: time.Now()})
	c.client.assignments.clock = clock
	c.reconfig(mustConfig(t, sn))

	as, err := c.client.reserveAddresses(appName, domain, dst, ttl, testConnectorPeer, "")
	if err != nil {
		t.Fatal(err)
	}
	registerTransitIPs(t, c.client, as)

	// Two flows over the same assignment. The first is torn down; the second
	// stays live.
	firstRef, ok, err := c.ClientPrepareNewFlowForMagicIP(as.magic)
	if err != nil || !ok {
		t.Fatalf("ClientPrepareNewFlowForMagicIP(%v) = (_, %v, %v), want (_, true, nil)", as.magic, ok, err)
	}
	if _, ok, err := c.ClientPrepareNewFlowForMagicIP(as.magic); err != nil || !ok {
		t.Fatalf("ClientPrepareNewFlowForMagicIP(%v) = (_, %v, %v), want (_, true, nil)", as.magic, ok, err)
	}
	if got := as.activeFlowCount; got != 2 {
		t.Fatalf("activeFlowCount = %d, want 2", got)
	}

	firstRef.Release()
	firstRef.Release()
	firstRef.Release()
	if got := as.activeFlowCount; got != 1 {
		t.Errorf("activeFlowCount after repeated cleanup of one flow = %d, want 1", got)
	}

	// With a flow still active, the assignment must hold its addresses.
	clock.Advance(ttl + deadFlowWaitTimeout + time.Minute)
	if got := c.client.assignments.popExpired(clock.Now()); got != nil {
		t.Errorf("popExpired = %+v, want nil; the assignment for %v is still in use", got, dst)
	}
}

// singleTransitIPPools has exactly one Transit IP per address family, so that
// the next reservation after one is returned to the pool is handed that same address back.
var singleTransitIPPools = appctype.Conn25PoolsAttr{
	V4MagicIPPool:   []netipx.IPRange{v4RangeFrom("0", "10")},
	V6MagicIPPool:   []netipx.IPRange{v6RangeFrom("0", "10")},
	V4TransitIPPool: []netipx.IPRange{v4RangeFrom("40", "40")},
	V6TransitIPPool: []netipx.IPRange{v6RangeFrom("40", "40")},
}

// TestClientPrepareNewFlowForMagicIPPinsAssignment checks that resolving a
// Magic IP for a new flow and counting that flow against its assignment happen
// as one step. The datapath DNATs the flow to the Transit IP this returns, so
// a window between resolving that address and counting the flow would let a
// concurrent reservation expire the assignment and hand the Transit IP to an
// unrelated destination, silently forwarding the flow to the wrong host.
//
// The window is stood in for here by expiring the assignment before resolving
// it: a reservation that runs afterwards sweeps it with popExpired. The test
// first runs that sequence without resolving the Magic IP, to show that the
// sweep really does reissue the address, so that the pinned half is not passing
// vacuously.
func TestClientPrepareNewFlowForMagicIPPinsAssignment(t *testing.T) {
	const appName = "app1"
	const domain = dnsname.FQDN("example.com.")
	const ttl = 5 * time.Minute
	dstOne := netip.MustParseAddr("1.0.0.1")
	dstTwo := netip.MustParseAddr("1.0.0.2")

	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       appName,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, singleTransitIPPools, nil)

	// newExpiredAssignment returns a fresh Conn25 holding a single assignment,
	// for dstOne, that is past its expiry and so free for the next
	// reservation's popExpired sweep to reclaim and return to the pools.
	newExpiredAssignment := func(t *testing.T) (*Conn25, *addrs) {
		t.Helper()
		c := newConn25(logger.Discard)
		clock := tstest.NewClock(tstest.ClockOpts{Start: time.Now()})
		c.client.assignments.clock = clock
		c.reconfig(mustConfig(t, sn))

		as, err := c.client.reserveAddresses(appName, domain, dstOne, ttl, testConnectorPeer, "")
		if err != nil {
			t.Fatal(err)
		}
		registerTransitIPs(t, c.client, as)
		clock.Advance(ttl + deadFlowWaitTimeout + time.Minute)
		return c, as
	}

	// First, without a flow to pin it: the assignment is swept and its Transit
	// IP goes straight back out to a different destination. This is the
	// reassignment the pinned half below has to prevent.
	c, before := newExpiredAssignment(t)
	transit := before.currentConnector
	after, err := c.client.reserveAddresses(appName, domain, dstTwo, ttl, testConnectorPeer, "")
	if err != nil {
		t.Fatal(err)
	}
	if after.currentConnector != transit {
		t.Fatalf("transit %v was not reissued to %v (got %v); this test no longer covers reassignment", transit, dstTwo, after.currentConnector)
	}

	// Then the same sequence, with the Magic IP resolved through the
	// flow-creating API before the second reservation runs.
	c, before = newExpiredAssignment(t)
	transit = before.currentConnector

	ref, ok, err := c.ClientPrepareNewFlowForMagicIP(before.magic)
	if err != nil || !ok {
		t.Fatalf("ClientPrepareNewFlowForMagicIP(%v) = (_, %v, %v), want (_, true, nil)", before.magic, ok, err)
	}
	if got := ref.TransitIP(); got != transit {
		t.Fatalf("ClientPrepareNewFlowForMagicIP(%v) transit = %v, want %v", before.magic, got, transit)
	}
	if got := before.activeFlowCount; got != 1 {
		t.Fatalf("activeFlowCount for the assignment for %v = %d, want 1", dstOne, got)
	}

	// The only Transit IP is carrying a flow, so there is nothing left to
	// assign. Refusing the reservation is the point: the alternative is handing
	// dstTwo an address that dstOne's flow is still being forwarded to.
	after, err = c.client.reserveAddresses(appName, domain, dstTwo, ttl, testConnectorPeer, "")
	if !errors.Is(err, errPoolExhausted) {
		t.Fatalf("reserveAddresses for %v = (%+v, %v), want errPoolExhausted", dstTwo, after, err)
	}
	stillAssigned, ok, err := c.ClientPrepareNewFlowForMagicIP(before.magic)
	if got := stillAssigned.TransitIP(); err != nil || !ok || got != transit {
		t.Errorf("after the refused reservation, ClientPrepareNewFlowForMagicIP(%v) = (%v, %v, %v), want (%v, true, nil)", before.magic, got, ok, err, transit)
	}
	stillAssigned.Release()
}

// TestResendTransitIPMappingConcurrent races resendTransitIPMapping, against a writer of client.assignments.
func TestResendTransitIPMappingConcurrent(t *testing.T) {
	const appName = "a"
	conn25 := newConn25(logger.Discard)
	c := conn25.client

	// A mapping for the resending goroutine to find, so it takes the found
	// path and copies *addrs rather than returning early on the miss.
	knownTransit := netip.MustParseAddr("169.254.255.255")
	if err := c.assignments.insert(&addrs{
		dst:              netip.MustParseAddr("1.2.3.4"),
		magic:            netip.MustParseAddr("100.64.255.255"),
		currentConnector: knownTransit,
		connectors: map[netip.Addr]connectorAddr{
			knownTransit: {
				transit: knownTransit,
			},
		},
		app:    appName,
		domain: "example.com.",
	}); err != nil {
		t.Fatal(err)
	}

	const iters = 2000
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range iters {
			tip := netip.AddrFrom4([4]byte{169, 254, byte(i >> 8), byte(i)})
			as := &addrs{
				dst:              netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}),
				magic:            netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}),
				currentConnector: tip,
				connectors: map[netip.Addr]connectorAddr{
					tip: {
						transit: tip,
					},
				},
				app:    appName,
				domain: must.Get(dnsname.ToFQDN(fmt.Sprintf("h%d.example.com.", i))),
			}
			// insert writes the maps resendTransitIPMapping reads, so hold
			// c.mu around it exactly as the production writers do.
			c.mu.Lock()
			err := c.assignments.insert(as)
			c.mu.Unlock()
			if err != nil {
				t.Errorf("insert(%v): %v", as.domain, err)
				return
			}
		}
	})
	wg.Go(func() {
		for range iters {
			c.resendTransitIPMapping(knownTransit)
		}
	})
	wg.Wait()
}

// TestEnqueueAddressAssignmentCopiesConnectors checks that the assignment
// queued for sendLoop doesn't share its connectors map with the stored
// assignment. sendLoop reads the queued copy without c.mu, while DNS
// responses go on updating the stored assignment's connectors under it, so a
// shared map would be a concurrent map read and write.
func TestEnqueueAddressAssignmentCopiesConnectors(t *testing.T) {
	c := newConn25(t.Logf).client
	tip := netip.MustParseAddr("169.254.0.1")
	as := &addrs{
		dst:              netip.MustParseAddr("1.0.0.1"),
		magic:            netip.MustParseAddr("100.64.0.1"),
		currentConnector: tip,
		connectors: map[netip.Addr]connectorAddr{
			tip: {transit: tip, node: testConnectorPeer, token: "before"},
		},
		domain: "example.com.",
		app:    "a",
	}
	if err := c.enqueueAddressAssignmentForTest(as); err != nil {
		t.Fatal(err)
	}
	queued := <-c.addrsCh

	// Changes to the stored assignment don't reach the queued copy.
	ca := as.connectors[tip]
	ca.token = "after"
	as.connectors[tip] = ca
	as.connectors[netip.MustParseAddr("169.254.0.2")] = connectorAddr{}
	if got := len(queued.connectors); got != 1 {
		t.Errorf("queued copy has %d connectors after the stored assignment gained one, want 1", got)
	}
	if got := queued.connectors[tip].token; got != "before" {
		t.Errorf("queued copy's token = %q after the stored assignment's changed, want %q", got, "before")
	}

	// Nor the other way round.
	queued.connectors[netip.MustParseAddr("169.254.0.3")] = connectorAddr{}
	if got := len(as.connectors); got != 2 {
		t.Errorf("stored assignment has %d connectors after the queued copy gained one, want 2", got)
	}
}
