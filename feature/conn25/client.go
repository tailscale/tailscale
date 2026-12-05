// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
	"tailscale.com/types/views"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/mak"
	"tailscale.com/util/set"
)

// client performs the conn25 functionality for clients of connectors
// It allocates magic and transit IP addresses and communicates them with
// connectors.
// It's safe for concurrent use.
type client struct {
	logf      logger.Logf
	addrsCh   chan []addrs // sendLoop registers each element in one request
	getIPSets func() ipSets

	// Remember to add new fields to [client.reset] if needed.
	mu              sync.Mutex // protects the fields below
	closed          bool
	generation      uint64 // Current generation ID
	v4MagicIPPool   *ippool
	v4TransitIPPool *ippool
	v6MagicIPPool   *ippool
	v6TransitIPPool *ippool
	assignments     addrAssignments
	byConnID        map[tailcfg.NodeID]set.Set[netip.Prefix]

	// registered holds the assignments added to byConnID that no
	// ExtraWireGuardAllowedIPs hook call has returned yet.
	registered []*addrs
	// handed holds the assignments that the hook has returned and that
	// WireGuard has not applied yet.
	handed []*addrs
}

// errNoMagicIPAssignment is returned by [client.PrepareNewFlowForMagicIP] when
// this client holds no address assignment for the given Magic IP.
var errNoMagicIPAssignment = errors.New("no address assignment for magic IP")

// transitIPRoutableLocked reports whether as's Transit IP is registered under
// its connector's node key, i.e. whether [client.extraWireGuardAllowedIPs]
// will tell WireGuard to route packets for it to that connector. Until it is,
// sending to the Transit IP would be a black hole: the assignment exists, but
// no peer claims the address.
// c.mu must be held.
func (c *client) transitIPRoutableLocked(as *addrs) bool {
	conn := as.connectorAddr.node
	if !conn.Valid() || conn.Key().IsZero() {
		return false
	}
	tip := as.connectorAddr.transit
	return c.byConnID[conn.ID()].Contains(netip.PrefixFrom(tip, tip.BitLen()))
}

// linkLocalAllow returns true if the provided packet with a link-local Dst address has a
// Dst that is one of our transit IPs, and false otherwise.
// Tailscale's wireguard filters drop link-local unicast packets (see [wgengine/filter/filter.go])
// but conn25 uses link-local addresses for transit IPs.
// Let the filter know if this is one of our addresses and should be allowed.
func (c *client) linkLocalAllow(p packet.Parsed) (bool, string) {
	ok := c.isKnownTransitIP(p.Dst.Addr())
	if ok {
		return true, clientEgressReason
	}
	return false, ""
}

func (c *client) isKnownTransitIP(tip netip.Addr) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.assignments.lookupByTransitIP(tip)
	return ok
}

func (c *client) reconfig() {
	c.mu.Lock()
	defer c.mu.Unlock()

	ipSets := c.getIPSets()

	c.v4MagicIPPool = c.v4MagicIPPool.reconfig(ipSets.v4Magic)
	c.v4TransitIPPool = c.v4TransitIPPool.reconfig(ipSets.v4Transit)
	c.v6MagicIPPool = c.v6MagicIPPool.reconfig(ipSets.v6Magic)
	c.v6TransitIPPool = c.v6TransitIPPool.reconfig(ipSets.v6Transit)
}

// reset clears all internal state of [client], that are not configuration
// passed into it.
func (c *client) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.generation++
	c.markAllReadyLocked()
	c.registered = nil
	c.handed = nil
	ipSets := c.getIPSets()
	c.v4MagicIPPool = newIPPool(ipSets.v4Magic)
	c.v4TransitIPPool = newIPPool(ipSets.v4Transit)
	c.v6MagicIPPool = newIPPool(ipSets.v6Magic)
	c.v6TransitIPPool = newIPPool(ipSets.v6Transit)
	c.assignments = addrAssignments{clock: c.assignments.clock}
	c.byConnID = nil

	// Drop any assignments still waiting to be sent. They describe the state
	// we just cleared, so delivering them would register transit IPs with
	// connectors that this client no longer knows anything about.
	c.drainAddrsLocked()
}

// shutdown stops the client from accepting further address assignments and
// drops any that are still queued.
func (c *client) shutdown() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.closed = true
	c.markAllReadyLocked()
	c.drainAddrsLocked()
	close(c.addrsCh)
}

// drainAddrsLocked empties the send queue. c.mu must be held, which is what
// makes the drain complete: senders can't refill the queue behind it.
func (c *client) drainAddrsLocked() {
	for {
		select {
		case _, ok := <-c.addrsCh:
			if !ok {
				return
			}
		default:
			return
		}
	}
}

// reserveAddresses tries to make an assignment of addrs from the address pools
// for this domain+dst address, so that this client can use conn25 connectors.
// The name of the matching app is also provided, no validation is done to check whether or not
// the app name refers to a configured app.
// It checks that this domain should be routed and that this client is not itself a connector for the domain
// and generally if it is valid to make the assignment.
func (c *client) reserveAddresses(appName string, domain dnsname.FQDN, dst netip.Addr, ttl time.Duration, connectorNode tailcfg.NodeView, token string) (*addrs, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	as, isNew, err := c.reserveLocked(appName, domain, dst, ttl, connectorNode, token)
	if err != nil {
		return nil, err
	}
	if isNew {
		if err := c.enqueueAddressAssignmentLocked(as); err != nil {
			c.unreserveLocked(as)
			return nil, err
		}
	}
	return as, nil
}

// reserveLocked is [client.reserveAddresses] without queueing the assignment
// for registration. It reports whether the assignment is new, in which case
// the caller must queue it or call [client.unreserveLocked].
// c.mu must be held.
func (c *client) reserveLocked(appName string, domain dnsname.FQDN, dst netip.Addr, ttl time.Duration, connectorNode tailcfg.NodeView, token string) (as *addrs, isNew bool, err error) {
	if !dst.IsValid() {
		return nil, false, errors.New("dst is not valid")
	}
	if !connectorNode.Valid() {
		return nil, false, errors.New("connector node is not valid")
	}
	if existing, ok := c.assignments.lookupByDomainDst(domain, dst); ok {
		// We have the domain/dst, but it's possible this came from another connector
		// and the original connector is dead, in which case we currently don't
		// call enqueueAddressAssignmentLocked and register the TransitIP with the
		// other connector. And we don't install the new connector's node key in WireGuard.
		//
		// The correct action would be to allocate a new TransitIP associated
		// with that new connector, and then register the TransitIP address, and
		// install the node key.
		// But as of 2026-10-01, the data model doesn't support multiple TransitIPs
		// per domain/dst/magic.
		//
		// For now, try to use the old connector, even if this new DNS request came from
		// a new connector.
		//
		// Token management. If it came from the old connector, token should be updated,
		// because it is what the connector will expect. If it came from a different
		// connector, don't modify the token for the original connector.
		//
		// TODO(tailscale/corp#50318): support multiple TransitIPs/connectors per domain/dst/magic.
		if existing.connectorAddr.node.ID() == connectorNode.ID() {
			existing.connectorAddr.token = token
		}
		c.assignments.updateFromTTL(existing, ttl)
		return existing, false, nil
	}

	// Before we check out more addresses from the pools try to return some.
	// Trying to return any number greater than 1 will cause the number of
	// addresses used to trend down in general. But as we have 2 different
	// pools for the different IP versions, use a number a bit higher than
	// 2 to try and process bursty behavior faster.
	now := c.assignments.clock.Now()
	for range 10 {
		a := c.assignments.popExpired(now)
		if a == nil {
			break
		}
		if a.is4() {
			c.v4MagicIPPool.returnAddr(a.magic)
			c.v4TransitIPPool.returnAddr(a.connectorAddr.transit)
		} else if a.is6() {
			c.v6MagicIPPool.returnAddr(a.magic)
			c.v6TransitIPPool.returnAddr(a.connectorAddr.transit)
		} else {
			return nil, false, errors.New("unexpected neither 4 nor 6")
		}
	}

	var magicPool, transitPool *ippool
	if dst.Is4() {
		magicPool, transitPool = c.v4MagicIPPool, c.v4TransitIPPool
	} else if dst.Is6() {
		magicPool, transitPool = c.v6MagicIPPool, c.v6TransitIPPool
	} else {
		return nil, false, errors.New("unexpected neither 4 nor 6")
	}
	// Addresses are only returned to the pools by the popExpired loop above,
	// which can only see them once they're in c.assignments. So any failure
	// before the insert below has to put them back itself, or they're leaked
	// from the pool for the lifetime of the process.
	mip, err := magicPool.next()
	if err != nil {
		return nil, false, err
	}
	tip, err := transitPool.next()
	if err != nil {
		magicPool.returnAddr(mip)
		return nil, false, err
	}
	as = &addrs{
		dst:        dst,
		magic:      mip,
		generation: c.generation,
		ready:      make(chan struct{}),
		connectorAddr: connectorAddr{
			transit: tip,
			node:    connectorNode,
			token:   token,
		},
		app:    appName,
		domain: domain,
	}
	if err := c.assignments.insertFromTTL(as, ttl); err != nil {
		magicPool.returnAddr(mip)
		transitPool.returnAddr(tip)
		return nil, false, err
	}
	return as, true, nil
}

// unreserveLocked removes as and returns its addresses to their pools.
// c.mu must be held.
func (c *client) unreserveLocked(as *addrs) {
	c.assignments.remove(as)
	if as.is4() {
		c.v4MagicIPPool.returnAddr(as.magic)
		c.v4TransitIPPool.returnAddr(as.connectorAddr.transit)
	} else {
		c.v6MagicIPPool.returnAddr(as.magic)
		c.v6TransitIPPool.returnAddr(as.connectorAddr.transit)
	}
}

func (c *client) addTransitIPForConnector(as addrs) error {
	conn := as.connectorAddr.node
	if !conn.Valid() {
		return fmt.Errorf("unexpectedly received invalid connector node")
	}
	if conn.ID() == 0 {
		return fmt.Errorf("node with stable ID %q does not have a node ID", conn.StableID())
	}
	return c.insertTransitConnMapping(as, conn.ID())
}

// errQueueFull is returned when the address assignment send queue is full and
// the assignment was dropped. It's backpressure, not a hard failure.
var errQueueFull = errors.New("queue full")

// errClientShutdown is returned once [client.shutdown] has run and the client
// no longer accepts address assignments.
var errClientShutdown = errors.New("conn25 client shut down")

// enqueueAddressAssignmentLocked queues batch to be registered by sendLoop in
// one request. Every element of batch must have the same connector.
// c.mu must be held.
func (c *client) enqueueAddressAssignmentLocked(batch ...*addrs) error {
	if c.closed {
		return errClientShutdown
	}
	item := make([]addrs, len(batch))
	for i, as := range batch {
		item[i] = *as
	}
	select {
	case c.addrsCh <- item:
		return nil
	default:
		c.logf("address assignment queue full, dropping transit assignment for %v", batch[0].domain)
		return errQueueFull
	}
}

// ClientFlowRef is a client-side flow's reference to the address assignment it was counted against.
type ClientFlowRef struct {
	transit netip.Addr
	release func()
}

// TransitIP returns the Transit IP of the assignment the flow was counted
// against, which is the address its packets should be forwarded to.
func (r ClientFlowRef) TransitIP() netip.Addr {
	return r.transit
}

// Release gives up the flow's claim on the address assignment, letting the
// assignment be reclaimed once nothing else holds it. It must be called once
// the flow is gone, or right away if the caller ends up installing no flow at all.
func (r ClientFlowRef) Release() {
	if r.release != nil {
		r.release()
	}
}

// prepareNewFlowForMagicIP resolves magicIP to the transit IP currently assigned
// to it and records that a flow is being established against that assignment,
// returning the reference that both names that transit IP and keeps the
// assignment from being reclaimed.
//
// It returns [errNoMagicIPAssignment] if there is no assignment for magicIP, and
// [ErrTransitIPNotRoutable] if there is one but its Transit IP can't carry
// traffic yet. Nothing is counted on either error path, so the returned
// reference is the zero value and must not be released.
func (c *client) prepareNewFlowForMagicIP(magicIP netip.Addr) (ClientFlowRef, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.assignments.lookupByMagicIP(magicIP)
	if !ok {
		return ClientFlowRef{}, errNoMagicIPAssignment
	}
	if !c.transitIPRoutableLocked(entry) {
		return ClientFlowRef{}, ErrTransitIPNotRoutable
	}
	transit := entry.connectorAddr.transit
	entry.activeFlowCount++
	var released bool
	return ClientFlowRef{transit: transit, release: func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if released {
			return
		}
		released = true
		if entry.activeFlowCount <= 0 {
			c.logf("flow removed for transit %v with no active flows", transit)
			return
		}
		entry.activeFlowCount--
		if entry.activeFlowCount == 0 {
			entry.zeroFlowTime = c.assignments.clock.Now()
		}
	}}, nil
}

func (c *client) extraWireGuardAllowedIPs(id tailcfg.NodeID) views.Slice[netip.Prefix] {
	tips, ok := c.lookupTransitIPsByConnID(id)
	if !ok {
		return views.Slice[netip.Prefix]{}
	}
	return views.SliceOf(tips)
}

func (c *client) rewriteDNSResponse(appName string, hdr dnsmessage.Header, question dnsmessage.Question, answers []dnsResponseRewrite) ([]byte, error) {
	magics, err := c.reserveForAnswers(appName, answers)
	if err != nil {
		return nil, err
	}

	b := dnsmessage.NewBuilder(nil, hdr)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(question); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}

	// make an answer for each rewrite
	for i, rw := range answers {
		name, err := dnsmessage.NewName(rw.domain.WithTrailingDot())
		if err != nil {
			return nil, err
		}
		if rw.dst.Is4() {
			rhdr := dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: rw.ttlSeconds}
			if err := b.AResource(rhdr, dnsmessage.AResource{A: magics[i].As4()}); err != nil {
				return nil, err
			}
		} else if rw.dst.Is6() {
			rhdr := dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: rw.ttlSeconds}
			if err := b.AAAAResource(rhdr, dnsmessage.AAAAResource{AAAA: magics[i].As16()}); err != nil {
				return nil, err
			}
		} else {
			return nil, errors.New("unexpected neither 4 nor 6")
		}
	}
	// We do _not_ include the additional section in our rewrite. (We don't want to include
	// eg DNSSEC info, or other extra info like related records).
	out, err := b.Finish()
	if err != nil {
		return nil, err
	}
	return out, nil
}

// reserveForAnswers reserves addresses for each of answers, which must all be
// from one connector, and returns their Magic IPs in the same order. It queues
// the new assignments to be registered in one request. On error it reserves
// nothing.
func (c *client) reserveForAnswers(appName string, answers []dnsResponseRewrite) ([]netip.Addr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var magics []netip.Addr
	var added []*addrs
	undo := func() {
		for _, as := range added {
			c.unreserveLocked(as)
		}
	}
	for _, rw := range answers {
		as, isNew, err := c.reserveLocked(appName, rw.domain, rw.dst, time.Duration(rw.ttlSeconds)*time.Second, rw.connectorNode, rw.token)
		if err != nil {
			undo()
			return nil, err
		}
		if isNew {
			added = append(added, as)
		}
		if !as.isValid() {
			undo()
			return nil, errors.New("connector addresses empty")
		}
		magics = append(magics, as.magic)
	}
	if len(added) > 0 {
		if err := c.enqueueAddressAssignmentLocked(added...); err != nil {
			undo()
			return nil, err
		}
	}
	return magics, nil
}

type addrs struct {
	dst             netip.Addr
	magic           netip.Addr
	generation      uint64
	connectorAddr   connectorAddr
	domain          dnsname.FQDN
	app             string
	expiresAt       time.Time
	activeFlowCount int
	zeroFlowTime    time.Time

	// ready is non-nil while the DNS response for this assignment should be
	// held. It is closed and set to nil when the Transit IP can carry
	// traffic, or when it is known that it will not.
	ready chan struct{}
}

func (as addrs) isValid() bool {
	return as.dst.IsValid()
}

func (as addrs) is4() bool {
	return as.dst.Is4()
}

func (as addrs) is6() bool {
	return as.dst.Is6()
}

// errStaleGeneration is returned when an assignment reserved before a
// [client.reset] is applied after it. The assignment describes state that no
// longer exists, so it's dropped rather than applied.
var errStaleGeneration = errors.New("address assignment is from a previous generation")

func (c *client) assignmentIsCurrent(as addrs) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return as.generation == c.generation
}

// insertTransitConnMapping adds an entry to the byConnID map
// for the provided transitIP (as a prefix).
// The provided assignment must already be present in the byTransitIP map, and
// must be from the current generation.
func (c *client) insertTransitConnMapping(as addrs, connID tailcfg.NodeID) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if as.generation != c.generation {
		return errStaleGeneration
	}
	tip := as.connectorAddr.transit
	entry, ok := c.assignments.lookupByTransitIP(tip)
	if !ok {
		return errors.New("transit IP is not already known")
	}
	if entry.ready != nil {
		c.registered = append(c.registered, entry)
	}

	ctips, ok := c.byConnID[connID]
	tipp := netip.PrefixFrom(tip, tip.BitLen())
	if !ok {
		ctips.Make()
		mak.Set(&c.byConnID, connID, ctips)
	}
	ctips.Add(tipp)
	return nil
}

// lookupTransitIPsByConnID returns a slice containing the transit IPs (as netipPrefix)
// associated with the given connector (identified by node ID), or (nil, false) if there is no entry
// for the given ID.
func (c *client) lookupTransitIPsByConnID(id tailcfg.NodeID) ([]netip.Prefix, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.byConnID[id]
	if !ok {
		return nil, false
	}
	tips := s.Slice()
	// Sort the result, so an unchanged set of transit IPs yields an identical slice on every call.
	tsaddr.SortPrefixes(tips)
	return tips, true
}

// resendTransitIPMapping enqueues a request to re-establish an existing
// transit IP-real IP mapping after a connector tells the client that the
// mapping does not exist on its end. If a mapping is not found on the client
// either, this is a no-op.
func (c *client) resendTransitIPMapping(transitIP netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	mapping, ok := c.assignments.lookupByTransitIP(transitIP)
	if !ok {
		// We have no mappings for this transit IP, so nothing to resend.
		return
	}
	err := c.enqueueAddressAssignmentLocked(mapping)
	if err != nil {
		c.logf("error enqueueing address assignment for resend: %v", err)
	}
}

// markReady ends the hold on DNS responses for as.
// The client's mu must be held.
func (as *addrs) markReady() {
	if as.ready != nil {
		close(as.ready)
		as.ready = nil
	}
}

// markAllReadyLocked ends the hold on DNS responses for every assignment.
// c.mu must be held.
func (c *client) markAllReadyLocked() {
	for _, as := range c.assignments.byMagicIP {
		as.markReady()
	}
}

// registrationFailed ends the hold on DNS responses for the assignments in
// failed, whose Transit IPs could not be registered with their connector.
func (c *client) registrationFailed(failed ...addrs) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, as := range failed {
		if as.generation != c.generation {
			continue
		}
		if entry, ok := c.assignments.lookupByTransitIP(as.connectorAddr.transit); ok {
			entry.markReady()
		}
	}
}

// wgAllowedIPsHanded records that the ExtraWireGuardAllowedIPs hook is
// returning the Transit IPs registered so far.
func (c *client) wgAllowedIPsHanded() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handed = append(c.handed, c.registered...)
	c.registered = nil
}

// wgAllowedIPsApplied records that WireGuard has applied the Transit IPs that
// the ExtraWireGuardAllowedIPs hook last returned.
func (c *client) wgAllowedIPsApplied() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, as := range c.handed {
		as.markReady()
	}
	c.handed = nil
}

// waitUntilReady blocks until the assignments for answers are ready, and
// reports whether they all were within d.
func (c *client) waitUntilReady(answers []dnsResponseRewrite, d time.Duration) bool {
	var pending []chan struct{}
	c.mu.Lock()
	for _, rw := range answers {
		if as, ok := c.assignments.lookupByDomainDst(rw.domain, rw.dst); ok && as.ready != nil {
			pending = append(pending, as.ready)
		}
	}
	c.mu.Unlock()
	if len(pending) == 0 {
		return true
	}

	timeout := time.NewTimer(d)
	defer timeout.Stop()
	for _, ready := range pending {
		select {
		case <-ready:
		case <-timeout.C:
			return false
		}
	}
	return true
}
