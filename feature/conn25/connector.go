// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"container/list"
	"context"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/net/routelimits"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime"
	"tailscale.com/types/logger"
	"tailscale.com/types/views"
)

type appAddr struct {
	app  string
	addr netip.Addr
	// ports are the protocol and port combinations the peer was permitted to
	// reach through app at the moment it registered this mapping.
	ports       views.Slice[tailcfg.ProtoPortRange]
	expiryEntry *list.Element
}

func (c *connector) handleTransitIPRequest(
	n tailcfg.NodeView,
	peerV4 netip.Addr,
	peerV6 netip.Addr,
	tipr TransitIPRequest,
	ports views.Slice[tailcfg.ProtoPortRange],
) TransitIPResponse {
	if tipr.TransitIP.Is4() != tipr.DestinationIP.Is4() {
		c.logf("[Unexpected] peer attempt to map a transit IP to dest IP did not have matching families: node: %s, tIPv4: %v dIPv4: %v",
			n.StableID(), tipr.TransitIP.Is4(), tipr.DestinationIP.Is4())
		return TransitIPResponse{Code: AddrFamilyMismatch, Message: addrFamilyMismatchMessage}
	}

	if c.destIsDisallowed(tipr.DestinationIP) {
		return TransitIPResponse{Code: DisallowedDestination, Message: disallowedDestinationMessage}
	}

	// The transit address has to come from a transit IP pool we're configured with.
	if !c.transitIPInPool(tipr.TransitIP) {
		c.logf("[Unexpected] peer attempt to map a transit IP outside of the configured pools: node: %s, IP: %v",
			n.StableID(), tipr.TransitIP)
		return TransitIPResponse{Code: TransitIPNotInPool, Message: transitIPNotInPoolMessage}
	}

	// Datapath lookups only have access to the peer IP, and that will match the family
	// of the transit IP, so we need to store v4 and v6 mappings separately.
	var peerAddr netip.Addr
	if tipr.TransitIP.Is4() {
		peerAddr = peerV4
	} else {
		peerAddr = peerV6
	}

	// If we couldn't find a matching family, return an error.
	if !peerAddr.IsValid() {
		c.logf("[Unexpected] peer attempt to map a transit IP did not have a matching address family: node: %s, IPv4: %v",
			n.StableID(), tipr.TransitIP.Is4())
		return TransitIPResponse{NoMatchingPeerIPFamily, noMatchingPeerIPFamilyMessage}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.transitIPs == nil {
		c.transitIPs = make(map[netip.Addr]map[netip.Addr]appAddr)
	}
	peerMap, ok := c.transitIPs[peerAddr]
	if !ok {
		peerMap = make(map[netip.Addr]appAddr)
		c.transitIPs[peerAddr] = peerMap
	}
	// if there's already an entry for this peer+transitIP, clean up the expiryQueue entry
	if prev, ok := peerMap[tipr.TransitIP]; ok && prev.expiryEntry != nil {
		c.expiryQueue.Remove(prev.expiryEntry)
	}
	// create a new expiryQueue entry
	elem := c.expiryQueue.PushBack(&transitIPExpiryEntry{
		peerIP:    peerAddr,
		transitIP: tipr.TransitIP,
		createdAt: c.clock.Now(),
	})
	peerMap[tipr.TransitIP] = appAddr{addr: tipr.DestinationIP, app: tipr.App, ports: ports, expiryEntry: elem}
	return TransitIPResponse{}
}

// connectorTransitIPExpiry is the minimum length of time a peer+transitIP -> dstIP mapping will be held in the connector.
// The longer this time is the larger the map will be in memory.
// The shorter this time is the more often a client will try to use a mapping, find it doesn't exist anymore and have to re-register.
// We are not (yet 2026-08-12) tracking either of those things, this is a guess at a reasonable duration.
const connectorTransitIPExpiry = time.Hour

type connector struct {
	logf      logger.Logf
	getIPSets func() ipSets
	clock     tstime.Clock

	// Remember to add new fields to [connector.reset] if needed.
	mu sync.Mutex // protects the fields below
	// tokenSecret is the random secret used to mint and verify tokens in TransitIPRequests.
	// It is generated in memory at creation, rotated on [connector.reset] (ie on profile change), and not persisted.
	tokenSecret [tokenSecretLen]byte
	// transitIPs is a map of connector client peer IP -> client transitIPs that we update as connector client peers instruct us to, and then use to route traffic to its destination on behalf of connector clients.
	// Note that each peer could potentially have two maps: one for its IPv4 address, and one for its IPv6 address. The transit IPs map for a given peer IP will contain transit IPs of the same family as the peer's IP.
	transitIPs map[netip.Addr]map[netip.Addr]appAddr
	// expiryQueue is processed by the goroutine from [connector.startExpirySweeper] so
	// that transitIPs doesn't grow indefinitely.
	expiryQueue *list.List
}

type transitIPExpiryEntry struct {
	peerIP    netip.Addr
	transitIP netip.Addr
	createdAt time.Time
}

// transitIPVerdict is what [connector.realIPForTransitIPConnection] made of a packet addressed to a transit IP.
type transitIPVerdict int

const (
	// transitIPInvalid is not a verdict. It is the zero value, so that a
	// verdict nothing assigned to fails closed in the callers.
	transitIPInvalid transitIPVerdict = iota
	// transitIPUnmapped means the peer has registered no mapping for the
	// transit IP, so the connector has nothing to forward the packet to.
	transitIPUnmapped
	// transitIPDenied means the peer has a mapping, but the grant it holds for
	// the app does not permit the packet's protocol and destination port.
	transitIPDenied
	// transitIPAllowed means the packet may be forwarded to the real IP
	// returned alongside this verdict.
	transitIPAllowed
)

func (v transitIPVerdict) String() string {
	switch v {
	case transitIPInvalid:
		return "invalid"
	case transitIPUnmapped:
		return "unmapped"
	case transitIPDenied:
		return "denied"
	case transitIPAllowed:
		return "allowed"
	}
	return "transitIPVerdict(" + strconv.Itoa(int(v)) + ")"
}

// realIPForTransitIPConnection is part of the implementation of the [Conn25Datapath] interface for dataflow lookups.
// See also [Conn25Datapath.ConnectorRealIPForTransitIPConnection].
//
// It is reached only for a packet the datapath has no flow installed for, and
// so is where the peer's grant for the app is enforced.
//
// The protocols and ports it permits are the ones the peer's grant for the app
// carried as of the last packet filter change, which [connector.refreshGrants]
// keeps up to date, so an edited grant takes effect on the peer's next flow
// rather than at the next re-registration.
func (c *connector) realIPForTransitIPConnection(p *packet.Parsed) (netip.Addr, transitIPVerdict) {
	c.mu.Lock()
	defer c.mu.Unlock()
	aa, ok := c.lookupAppAddrBySrcIPAndTransitIPLocked(p.Src.Addr(), p.Dst.Addr())
	if !ok {
		return netip.Addr{}, transitIPUnmapped
	}
	if !protoPortRangesAllow(aa.ports, p) {
		return netip.Addr{}, transitIPDenied
	}
	return aa.addr, transitIPAllowed
}

// transitIPInPool reports whether tip is within the transit IP pool of its
// address family that this connector is configured with.
func (c *connector) transitIPInPool(tip netip.Addr) bool {
	ipSets := c.getIPSets()
	if tip.Is4() {
		return ipSets.v4Transit != nil && ipSets.v4Transit.Contains(tip)
	}
	return ipSets.v6Transit != nil && ipSets.v6Transit.Contains(tip)
}

func (c *connector) destIsDisallowed(dst netip.Addr) bool {
	if routelimits.IsDisallowed(dst) || c.destinationInPools(dst) {
		return true
	}
	// TODO(tailscale/corp#50542): remove this condition when we have a configurable check
	return dst.IsPrivate()
}

// destinationInPool reports whether dst is within one of the magic or transit IP pools,
// of its address family, that this connector is configured with. Forwarding to such
// an address would route back into conn25's own mapping layer rather than out to an app.
func (c *connector) destinationInPools(dst netip.Addr) bool {
	ipSets := c.getIPSets()
	magic, transit := ipSets.v6Magic, ipSets.v6Transit
	if dst.Unmap().Is4() {
		magic, transit = ipSets.v4Magic, ipSets.v4Transit
	}
	return (magic != nil && magic.Contains(dst)) || (transit != nil && transit.Contains(dst))
}

// linkLocalAllow returns true if the provided packet has a Dst that is in
// the configured transit IP range for this connector, false otherwise.
//
// It only exempts the packet from the filter's blanket drop of link-local
// destinations; it does not accept it. Acceptance is
// [connector.ingressAllow]'s decision, which a packet to a transit IP has to
// get through either way.
func (c *connector) linkLocalAllow(p packet.Parsed) (bool, string) {
	if c.transitIPInPool(p.Dst.Addr()) {
		return true, connectorTransitIPReason
	}
	return false, ""
}

// ingressAllow reports whether p, a packet arriving from a peer, may be
// accepted by this connector. It may if p is addressed to an address in a
// configured transit IP pool and carries a protocol the datapath can map.
//
// Accepting here is not a decision that the packet reaches the app.
// The datapath drops what the grant does not permit, and tells the sender why
// with a TSMP rejection; see [datapathHandler.HandlePacketFromWireGuard].
func (c *connector) ingressAllow(p packet.Parsed) (bool, string) {
	if !c.transitIPInPool(p.Dst.Addr()) || !isSupportedProtocol(p.IPProto) {
		return false, ""
	}
	return true, connectorPendingReason
}

// lookupAppAddrBySrcIPAndTransitIPLocked returns the mapping the peer at srcIP
// registered for transitIP, or (zero, false) if it registered none.
// c.mu must be held.
func (c *connector) lookupAppAddrBySrcIPAndTransitIPLocked(srcIP, transitIP netip.Addr) (appAddr, bool) {
	m, ok := c.transitIPs[srcIP]
	if !ok || m == nil {
		return appAddr{}, false
	}
	v, ok := m[transitIP]
	return v, ok
}

// grantRefresh is one mapping's worth of work for [connector.refreshGrants]:
// the entry to update, and the permissions to give it.
type grantRefresh struct {
	transitIP netip.Addr
	app       string
	// registration identifies the registration app was read from, so that a
	// concurrent re-registration is not overwritten. See
	// [connector.refreshGrants].
	registration *list.Element
	ports        views.Slice[tailcfg.ProtoPortRange]
}

// refreshGrants re-reads every registered mapping's grant and stores the
// protocols and ports it currently permits, so that an app grant edited after
// a peer registered takes effect on the peer's next flow rather than whenever
// the mapping happens to be re-registered.
//
// It reaches new flows only. The grant is enforced in
// [connector.realIPForTransitIPConnection], which the datapath consults only
// after missing in its flow table, so a flow the peer already has installed
// keeps reaching the app until that entry idles out.
// TODO(tailscale/corp#49815): evict the affected flows so that a narrowed or
// revoked grant stops traffic already in progress.
//
// peerCaps returns the capabilities a peer currently has to this node; it is
// [tailscale.com/ipn/ipnext.NodeBackend.PeerCaps] in production. A peer whose
// grant for the app has gone away, or whose grant no longer parses, is left
// with no permitted ranges rather than having its mapping deleted. Both deny
// the peer, but an emptied mapping denies it as the ACL drop it is, whereas a
// deleted one reads as unmapped and has the datapath answer with the
// re-registration TSMP, sending the peer round a registration it can only
// lose. Expiry reclaims the emptied mapping in the usual way.
//
// Traffic the app is already sending back to the peer is unaffected, since it
// does not pass through the connector's mappings.
// It works one peer at a time, so that c.mu, which the datapath takes for
// every inbound packet, is never held across a peerCaps call nor for longer
// than one peer's mappings take to walk.
func (c *connector) refreshGrants(peerCaps func(netip.Addr) tailcfg.PeerCapMap) {
	c.mu.Lock()
	peers := slices.Collect(maps.Keys(c.transitIPs))
	c.mu.Unlock()
	if len(peers) == 0 {
		// The common case on a node that is not serving as a connector. This
		// runs on every packet filter change, which on a large tailnet is
		// every peer addition, so it has to stay cheap when there is nothing
		// to do.
		return
	}

	for _, peerIP := range peers {
		work := c.grantRefreshesFor(peerIP)
		if len(work) == 0 {
			// Every mapping this peer had expired or was replaced since we
			// listed the peers.
			continue
		}
		// One capability lookup per peer rather than one per mapping. A peer's
		// grants cover all of its apps, so the map the first mapping needs is
		// the map the rest of them need too.
		caps := peerCaps(peerIP)
		for i, w := range work {
			ports, hasCap, err := appProtoPortRanges(caps, w.app)
			if err != nil {
				// Registration refuses a grant it cannot parse rather than
				// acting on a partial reading of it; a grant that stops
				// parsing gets the same treatment, which here means permitting
				// nothing.
				c.logf("conn25: connector: unparseable grant for app %q from peer %v, permitting nothing: %v", w.app, peerIP, err)
			}
			if err != nil || !hasCap {
				ports = views.Slice[tailcfg.ProtoPortRange]{}
			}
			work[i].ports = ports
		}
		c.applyGrantRefreshes(peerIP, work)
	}
}

// grantRefreshesFor returns the work needed to refresh every mapping the peer
// at peerIP has registered.
func (c *connector) grantRefreshesFor(peerIP netip.Addr) []grantRefresh {
	c.mu.Lock()
	defer c.mu.Unlock()
	peerMap := c.transitIPs[peerIP]
	work := make([]grantRefresh, 0, len(peerMap))
	for transitIP, aa := range peerMap {
		work = append(work, grantRefresh{
			transitIP:    transitIP,
			app:          aa.app,
			registration: aa.expiryEntry,
		})
	}
	return work
}

// applyGrantRefreshes stores the permissions in refreshes against the mappings
// of the peer at peerIP, skipping any whose mapping has since gone away or
// been re-registered.
func (c *connector) applyGrantRefreshes(peerIP netip.Addr, refreshes []grantRefresh) {
	c.mu.Lock()
	defer c.mu.Unlock()
	peerMap, ok := c.transitIPs[peerIP]
	if !ok {
		return
	}
	for _, w := range refreshes {
		aa, ok := peerMap[w.transitIP]
		if !ok {
			continue
		}
		if aa.expiryEntry != w.registration {
			// The peer re-registered while we were reading its capabilities,
			// so the mapping already holds a grant read at least as recently
			// as ours. Each registration allocates a fresh expiry entry, so an
			// unequal pointer is what that looks like.
			continue
		}
		aa.ports = w.ports
		peerMap[w.transitIP] = aa
	}
}

// expireTransitIPs expires entries in the connector's transitIPs map that are
// past their expiry time.
// While the client keeps track of the datapath flow table and makes sure not
// to expire state for flows that are in use, the connector just expires
// peer+transitIP -> dstIP state at minimum 1 hour [connectorTransitIPExpiry]
// after it is registered.
// If a client tries to use a mapping that is expired the connector will send a
// TSMP error and the client will reregister the mapping.
// If this causes too much reregistry we can extend the expiry time or we may
// have to track flows or similar.
func (c *connector) expireTransitIPs(now time.Time) int {
	removed := 0

	// doChunk takes the chunk size and returns the number of removed entries and
	// whether there's still work to do.
	// Used to allow other goroutines a chance to grab the mutex while we work.
	doChunk := func(n int) (int, bool) {
		nRemoved := 0
		c.mu.Lock()
		defer c.mu.Unlock()
		for i := 0; i < n; i++ {
			front := c.expiryQueue.Front()
			if front == nil {
				return nRemoved, true
			}
			e := front.Value.(*transitIPExpiryEntry)
			if now.Sub(e.createdAt) < connectorTransitIPExpiry {
				// the list is ordered by createdAt there will be no entries to expire after this
				return nRemoved, true
			}
			c.expiryQueue.Remove(front)
			peerMap, ok := c.transitIPs[e.peerIP]
			if !ok {
				continue
			}
			delete(peerMap, e.transitIP)
			nRemoved++
			if len(peerMap) == 0 {
				delete(c.transitIPs, e.peerIP)
			}
		}
		return nRemoved, false
	}

	// handle at most 100,000 entries, don't just keep going if we have an
	// unexpectedly large number of expiries, we will handle the backlog over time.
	for i := 0; i < 1000; i++ {
		nRemoved, finished := doChunk(100)
		removed += nRemoved
		if finished {
			break
		}
	}
	return removed
}

func (c *connector) startExpirySweeper(ctx context.Context) {
	ticker, tickerCh := c.clock.NewTicker(5 * time.Minute)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tickerCh:
				c.expireTransitIPs(c.clock.Now())
			}
		}
	}()
}

// reset clears all internal state of [connector], that are not configuration
// passed into it.
func (c *connector) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.transitIPs = make(map[netip.Addr]map[netip.Addr]appAddr)
	c.expiryQueue = list.New()
	// old tokens should no longer verify
	c.tokenSecret = newTokenSecret()
}
