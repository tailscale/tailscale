// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"errors"
	"fmt"
	"maps"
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
	addrsCh   chan addrs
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
}

// errNoMagicIPAssignment is returned by [client.PrepareNewFlowForMagicIP] when
// this client holds no address assignment for the given Magic IP.
var errNoMagicIPAssignment = errors.New("no address assignment for magic IP")

// transitIPRoutableLocked reports whether ca's Transit IP is registered under
// its connector's node ID, i.e. whether [client.extraWireGuardAllowedIPs]
// will tell WireGuard to route packets for it to that connector. Until it is,
// sending to the Transit IP would be a black hole: the assignment exists, but
// no peer claims the address.
// c.mu must be held.
func (c *client) transitIPRoutableLocked(ca connectorAddr) bool {
	conn := ca.node
	if !conn.Valid() || conn.Key().IsZero() {
		return false
	}
	tip := ca.transit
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
	if !dst.IsValid() {
		return nil, errors.New("dst is not valid")
	}
	if !connectorNode.Valid() {
		return nil, errors.New("connector node is not valid")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var magicPool, transitPool *ippool
	if dst.Is4() {
		magicPool, transitPool = c.v4MagicIPPool, c.v4TransitIPPool
	} else if dst.Is6() {
		magicPool, transitPool = c.v6MagicIPPool, c.v6TransitIPPool
	} else {
		return nil, errors.New("unexpected neither 4 nor 6")
	}
	if existing, ok := c.assignments.lookupByDomainDst(domain, dst); ok {
		// We have the domain/dst, but it's possible this response came from another connector.
		// The original connector may be dead, or a more preferable connector may have come online.
		//
		// If we already know about the connector, we promote it to currentConnector (it may already be),
		// and update its token, in case the connector asks for a new mapping request in the future. We also
		// extend the lifetime of the entire address assignment. We return the existing assignment with the
		// updated currentConnector.
		//
		// TODO(tailscale/corp#48353): Just because the connector is known to the client doesn't mean the mapping
		// was successfully registered with the connector. The lack of TransitIP in c.byConnID could mean
		// there was an error in registering the mapping, or it could mean the queued registration hasn't
		// completed yet. When we handle failed registrations, we can keep state to distinguish among cases
		// and choose here to re-enqueue the mapping request.
		for tip, ca := range existing.connectors {
			if ca.node.ID() == connectorNode.ID() {
				ca.token = token // update to the new token
				existing.currentConnector = ca.transit
				existing.connectors[tip] = ca
				c.assignments.updateFromTTL(existing, ttl)
				return existing, nil
			}
		}

		// If we don't know about this connector, we allocate a TransitIP for it,
		// associate the connector with the existing assignment, and update the
		// appropriate indexes.
		tip, err := transitPool.next()
		if err != nil {
			return nil, err
		}
		if err := c.assignments.addConnector(existing, connectorAddr{
			transit: tip,
			node:    connectorNode,
			token:   token,
		}); err != nil {
			transitPool.returnAddr(tip)
			return nil, err
		}

		// We enqueue the assignment again for registering the mapping with the connector,
		// and roll back state if we fail to enqueue. We only extend the assignment's lifetime
		// if we succeed in enqueuing.
		forRollbackCurrent := existing.currentConnector
		existing.currentConnector = tip
		if err := c.enqueueAddressAssignmentLocked(existing); err != nil {
			existing.currentConnector = forRollbackCurrent
			c.assignments.removeConnector(existing, tip)
			transitPool.returnAddr(tip)
			return nil, err
		}
		c.assignments.updateFromTTL(existing, ttl)
		return existing, nil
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
			for tip := range a.connectors {
				c.v4TransitIPPool.returnAddr(tip)
			}
		} else if a.is6() {
			c.v6MagicIPPool.returnAddr(a.magic)
			for tip := range a.connectors {
				c.v6TransitIPPool.returnAddr(tip)
			}
		} else {
			return nil, errors.New("unexpected neither 4 nor 6")
		}
	}

	// Addresses are only returned to the pools by the popExpired loop above,
	// which can only see them once they're in c.assignments. So any failure
	// before the insert below has to put them back itself, or they're leaked
	// from the pool for the lifetime of the process.
	mip, err := magicPool.next()
	if err != nil {
		return nil, err
	}
	tip, err := transitPool.next()
	if err != nil {
		magicPool.returnAddr(mip)
		return nil, err
	}
	ca := connectorAddr{
		transit: tip,
		node:    connectorNode,
		token:   token,
	}
	caMap := map[netip.Addr]connectorAddr{}
	caMap[ca.transit] = ca
	as := &addrs{
		dst:              dst,
		magic:            mip,
		generation:       c.generation,
		currentConnector: ca.transit,
		connectors:       caMap,
		app:              appName,
		domain:           domain,
	}
	if err := c.assignments.insertFromTTL(as, ttl); err != nil {
		magicPool.returnAddr(mip)
		transitPool.returnAddr(tip)
		return nil, err
	}
	if err := c.enqueueAddressAssignmentLocked(as); err != nil {
		c.assignments.remove(as)
		magicPool.returnAddr(mip)
		transitPool.returnAddr(tip)
		return nil, err
	}
	return as, nil
}

func (c *client) addTransitIPForConnector(as addrs) error {
	conn := as.connectors[as.currentConnector].node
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

// enqueueAddressAssignmentLocked queues addrs to be registered with its
// connector by sendLoop. c.mu must be held.
func (c *client) enqueueAddressAssignmentLocked(addrs *addrs) error {
	addrs = addrs.clone()
	if c.closed {
		return errClientShutdown
	}
	select {
	// TODO(fran) investigate the value of waiting for multiple addresses and sending them
	// in one ConnectorTransitIPRequest
	case c.addrsCh <- *addrs:
		return nil
	default:
		c.logf("address assignment queue full, dropping transit assignment for %v", addrs.domain)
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
	if !entry.currentConnector.IsValid() || !c.transitIPRoutableLocked(entry.connectors[entry.currentConnector]) {
		return ClientFlowRef{}, ErrTransitIPNotRoutable
	}
	entry.activeFlowCount++

	// Capture the TransitIP for logging, since entry.currentConnector may change when release func fires.
	tip := entry.currentConnector
	var released bool
	return ClientFlowRef{transit: entry.currentConnector, release: func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if released {
			return
		}
		released = true
		if entry.activeFlowCount <= 0 {
			c.logf("flow removed for transit %v with no active flows", tip)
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
	for _, rw := range answers {
		as, err := c.reserveAddresses(appName, rw.domain, rw.dst, time.Duration(rw.ttlSeconds)*time.Second, rw.connectorNode, rw.token)
		if err != nil {
			return nil, err
		}
		if !as.isValid() {
			return nil, errors.New("connector addresses empty")
		}
		name, err := dnsmessage.NewName(rw.domain.WithTrailingDot())
		if err != nil {
			return nil, err
		}
		if rw.dst.Is4() {
			rhdr := dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: rw.ttlSeconds}
			if err := b.AResource(rhdr, dnsmessage.AResource{A: as.magic.As4()}); err != nil {
				return nil, err
			}
		} else if rw.dst.Is6() {
			rhdr := dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: rw.ttlSeconds}
			if err := b.AAAAResource(rhdr, dnsmessage.AAAAResource{AAAA: as.magic.As16()}); err != nil {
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

type addrs struct {
	dst              netip.Addr
	magic            netip.Addr
	generation       uint64
	currentConnector netip.Addr
	connectors       map[netip.Addr]connectorAddr
	domain           dnsname.FQDN
	app              string
	expiresAt        time.Time
	activeFlowCount  int
	zeroFlowTime     time.Time
}

func (as *addrs) clone() *addrs {
	toRet := *as
	toRet.connectors = maps.Clone(as.connectors)
	return &toRet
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
// for as's current connector's transitIP (as a prefix).
// The provided assignment must already be present in the byTransitIP map, and
// must be from the current generation.
func (c *client) insertTransitConnMapping(as addrs, connID tailcfg.NodeID) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if as.generation != c.generation {
		return errStaleGeneration
	}
	tip := as.currentConnector
	if _, ok := c.assignments.lookupByTransitIP(tip); !ok {
		return errors.New("transit IP is not already known")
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

	// TODO(tailscale/corp#53646): We enqueue the whole mapping, but that results in
	// TransitIP mapping registration for whichever connector is current
	// at the time of enqueue, which could be different from the transitIP
	// passed in to this method. We should specify which TransitIP is to
	// be enqueued, perhaps by changing the type of addrsCh.
	err := c.enqueueAddressAssignmentLocked(mapping)
	if err != nil {
		c.logf("error enqueueing address assignment for resend: %v", err)
	}
}
