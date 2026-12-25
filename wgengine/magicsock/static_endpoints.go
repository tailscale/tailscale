// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/net/tsaddr"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/views"
	"tailscale.com/util/testenv"
)

// Static endpoints given by DNS name, in the config file or in
// TS_DEBUG_PRETENDPOINT.
//
// The names are looked up when the node gets a key, when the network comes
// up or changes, when the names change, when a packet is sent to a peer with
// no direct path, and on a slow timer. Only one round of lookups runs at a
// time, and no lock is held while it waits for DNS.
//
// A lookup may go through Tailscale's own DNS, with 100.100.100.100 as the
// system resolver. Those queries are handled in this process and may be
// forwarded over the tunnel. No lock is held during a lookup, each round has a
// timeout, and a failed lookup keeps the old addresses.

// StaticEndpointName is a user-configured static endpoint given as a DNS
// name and a port.
type StaticEndpointName struct {
	Host string
	Port uint16
}

const (
	// staticLookupTimeout bounds one round of lookups.
	staticLookupTimeout = 10 * time.Second
	// staticLookupMinInterval is how soon after the start of a round a peer
	// without a direct path may start another one.
	staticLookupMinInterval = 30 * time.Second
	// staticLookupTimerInterval is the period of the fallback timer, which
	// covers nodes that send nothing and see no network changes.
	staticLookupTimerInterval = 5 * time.Minute
)

// staticLookupFunc looks up the IP addresses of host.
type staticLookupFunc = func(ctx context.Context, host string) ([]netip.Addr, error)

// staticNameState is the state of the static endpoints given by DNS name.
// Fields are guarded by Conn.mu unless noted otherwise.
type staticNameState struct {
	names    views.Slice[StaticEndpointName] // config names, then envNames
	envNames []StaticEndpointName            // from TS_DEBUG_PRETENDPOINT; immutable
	resolved map[string][]netip.Addr         // last good addresses by host
	resolve  staticLookupFunc                // nil means net.DefaultResolver
	running  bool                            // a lookup goroutine is running
	again    bool                            // run another round after this one
	timer    *time.Timer                     // fallback timer, or nil

	haveNames atomic.Bool  // names is non-empty; read without Conn.mu
	lastRound atomic.Int64 // mono.Time the last round started, or 0; no Conn.mu
}

// SetStaticEndpointResolverForTest replaces the DNS resolver used for static
// endpoints given by name.
func (c *Conn) SetStaticEndpointResolverForTest(resolve func(ctx context.Context, host string) ([]netip.Addr, error)) {
	testenv.AssertInTest()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.staticNames.resolve = resolve
}

// staticEndpointsLocked returns the static endpoints to advertise: the
// configured IP:port values, then the addresses of the names. IP:port entries
// of TS_DEBUG_PRETENDPOINT are not included.
//
// c.mu must be held.
func (c *Conn) staticEndpointsLocked() []netip.AddrPort {
	eps := c.staticEndpoints.AsSlice()
	for _, n := range c.staticNames.names.All() {
		for _, ip := range c.staticNames.resolved[n.Host] {
			if ep := netip.AddrPortFrom(ip, n.Port); !slices.Contains(eps, ep) {
				eps = append(eps, ep)
			}
		}
	}
	return eps
}

// staticEndpointSetLocked returns staticEndpointsLocked in sorted order, for
// comparing sets.
//
// c.mu must be held.
func (c *Conn) staticEndpointSetLocked() []netip.AddrPort {
	eps := c.staticEndpointsLocked()
	slices.SortFunc(eps, netip.AddrPort.Compare)
	return slices.Compact(eps)
}

// canLookupStaticLocked reports whether there is anything to look up and the
// Conn is in a state to do it.
//
// c.mu must be held.
func (c *Conn) canLookupStaticLocked() bool {
	return !c.closed && !c.networkDown() && !c.privateKey.IsZero() && c.staticNames.names.Len() > 0
}

// startStaticLookupLocked starts a round of lookups. If one is already
// running and fresh is true, another round follows it, because the running one
// may have started before whatever the caller is reacting to.
//
// c.mu must be held.
func (c *Conn) startStaticLookupLocked(fresh bool) {
	s := &c.staticNames
	if !c.canLookupStaticLocked() {
		return
	}
	if s.running {
		s.again = s.again || fresh
		return
	}
	s.running = true
	s.lastRound.Store(int64(mono.Now()))
	go c.runStaticLookups()
}

// runStaticLookups runs rounds of lookups until no more are wanted.
//
// c.mu must NOT be held.
func (c *Conn) runStaticLookups() {
	s := &c.staticNames
	c.mu.Lock()
	defer c.mu.Unlock()
	defer func() {
		s.running = false
		s.again = false
		c.muCond.Broadcast()
	}()
	for c.canLookupStaticLocked() {
		s.again = false
		s.lastRound.Store(int64(mono.Now()))
		var hosts []string
		for _, n := range s.names.All() {
			if !slices.Contains(hosts, n.Host) {
				hosts = append(hosts, n.Host)
			}
		}
		resolve := s.resolve
		if resolve == nil {
			resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			}
		}

		c.mu.Unlock()
		ctx, cancel := context.WithTimeout(c.connCtx, staticLookupTimeout)
		var wg sync.WaitGroup
		for _, host := range hosts {
			// Apply each result as it arrives, so that a slow name does
			// not delay the others.
			wg.Go(func() {
				addrs, err := resolve(ctx, host)
				c.applyStaticLookup(host, addrs, err)
			})
		}
		wg.Wait()
		cancel()
		c.mu.Lock()

		if !s.again {
			return
		}
	}
}

// applyStaticLookup records the result of looking up host and, if that changed
// the set of static endpoints, triggers an endpoint update.
//
// c.mu must NOT be held.
func (c *Conn) applyStaticLookup(host string, addrs []netip.Addr, err error) {
	// A partial answer (for example A succeeds and AAAA times out) counts as
	// success, so the missing family is dropped until a later round.
	var usable []netip.Addr
	for _, ip := range addrs {
		ip = ip.Unmap()
		// Never advertise a Tailscale IP: peers would have to reach us
		// through Tailscale to reach us.
		if ip.IsGlobalUnicast() && !tsaddr.IsTailscaleIP(ip) {
			usable = append(usable, ip)
		}
	}
	slices.SortFunc(usable, netip.Addr.Compare)
	usable = slices.Compact(usable)

	c.mu.Lock()
	s := &c.staticNames
	configured := slices.ContainsFunc(s.names.AsSlice(), func(n StaticEndpointName) bool { return n.Host == host })
	if c.closed || !configured {
		c.mu.Unlock()
		return
	}
	if err != nil || len(usable) == 0 {
		c.mu.Unlock()
		c.logf("magicsock: static endpoint %q: no usable address, keeping the previous one (error: %v)", host, err)
		return
	}
	before := c.staticEndpointSetLocked()
	if s.resolved == nil {
		s.resolved = make(map[string][]netip.Addr)
	}
	s.resolved[host] = usable
	changed := !slices.Equal(before, c.staticEndpointSetLocked())
	c.mu.Unlock()

	if changed {
		c.logf("magicsock: static endpoint %q is now %v", host, usable)
		c.ReSTUN("static-endpoint-resolved")
	}
}

// refreshStaticNamesNoDirectPath is called when sending to a peer that has no
// direct path, or whose direct path is no longer trusted, in case our own
// address has changed. It is on the send path, so it takes no lock and costs
// one atomic load if no names are configured.
func (c *Conn) refreshStaticNamesNoDirectPath(now mono.Time) {
	s := &c.staticNames
	if !s.haveNames.Load() {
		return
	}
	last := s.lastRound.Load()
	if last != 0 && now.Sub(mono.Time(last)) < staticLookupMinInterval {
		return
	}
	if !s.lastRound.CompareAndSwap(last, int64(now)) {
		return
	}
	go func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.startStaticLookupLocked(false)
	}()
}

// RefreshStaticEndpointNames looks up the static endpoint names again. It is
// called after a network change, once DNS has been reconfigured, and does not
// block on DNS.
func (c *Conn) RefreshStaticEndpointNames() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.startStaticLookupLocked(true)
}

// updateStaticTimerLocked starts or stops the fallback timer to match the
// current state.
//
// c.mu must be held.
func (c *Conn) updateStaticTimerLocked() {
	s := &c.staticNames
	switch want := c.canLookupStaticLocked(); {
	case want && s.timer == nil:
		s.timer = time.AfterFunc(staticLookupTimerInterval, c.onStaticTimer)
	case !want && s.timer != nil:
		s.timer.Stop()
		s.timer = nil
	}
}

func (c *Conn) onStaticTimer() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.staticNames.timer == nil {
		return // stopped while firing
	}
	c.startStaticLookupLocked(false)
	c.staticNames.timer.Reset(staticLookupTimerInterval)
}
