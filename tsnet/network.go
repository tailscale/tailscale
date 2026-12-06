// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/netipx"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/types/netmap"
	"tailscale.com/util/dnsname"
)

// ErrAmbiguousTailnet means multiple secondary tailnets claim the same DNS
// suffix. Use the individual [Server] to explicitly select an identity in that case.
var ErrAmbiguousTailnet = errors.New("destination belongs to multiple tailnets")

var errCompositionChanged = errors.New("tailnet composition changed during query")

var errPendingDNSOwner = errors.New("owning profile is awaiting restoration")
var errUnknownDNSOwner = errors.New("saved DNS ownership is not yet known")

type networkPendingClaim struct {
	unknown bool
	id      ipn.ProfileID
	claim   ipnlocal.ProfileNetworkClaim
}

// Network composes outbound connections and DNS across independent Tailscale
// identities in one process. Each Server retains its own keys, packet filter,
// control connection, DNS resolver and WireGuard engine. Network does not bridge
// tailnets, configure host networking, or change the lifecycle of its servers.
//
// The primary server owns default DNS, including its configured filtering
// resolvers. Secondary servers supply split DNS and MagicDNS. Queries and
// connections selected for a secondary never fall back to another identity or
// the host network. DNS names retain their selected identity through dialing,
// even when two tailnets use the same IP address.
//
// Network is experimental and is safe for concurrent use. It is a userspace
// building block for multi-tailnet clients, not multi-profile tailscaled support.
type Network struct {
	pending   []networkPendingClaim // host restart guards, immutable per snapshot
	members   []*networkMember      // immutable; primary first
	preferred atomic.Pointer[Server]
	isCurrent func() bool // optional owner-supplied membership/lifetime validation
}

// The backend anchor and DNS authority currently share the first member, but
// have distinct roles. IP preference is selected independently. These private
// names make the policy explicit without introducing another selection API.
func (n *Network) anchor() *networkMember       { return n.members[0] }
func (n *Network) dnsAuthority() *networkMember { return n.members[0] }

func (n *Network) checkCurrent() error {
	if n.isCurrent != nil && !n.isCurrent() {
		return errCompositionChanged
	}
	return nil
}

type networkMember struct {
	server          *Server
	snapshot        func() *ipnlocal.NetworkSnapshot // atomic-only reader, safe in packet hooks
	mu              sync.Mutex
	secondaryPolicy networkPolicy
	policy          networkPolicy // last running policy; retained while a server is offline
	lastMap         *netmap.NetworkMap
	dnsUnknown      bool // legacy primary default authority not yet authenticated
}

type networkPolicy struct {
	defaultRoute bool
	magic        dnsname.FQDN
	routes       []dnsname.FQDN
	hosts        []dnsname.FQDN
	search       []dnsname.FQDN
}

// NewNetwork starts the supplied servers without waiting for authentication.
// The caller owns their configuration, authentication and Close calls. A server
// may appear only once. Servers using an OS TUN device are not supported.
//
// Stop a server to fail its queries closed. To intentionally remove a tailnet's
// DNS ownership, construct a new Network without that server.
func NewNetwork(primary *Server, secondary ...*Server) (*Network, error) {
	return newNetwork(nil, primary, secondary...)
}

// newNetwork preserves ownership for servers retained across membership changes.
// Sharing members keeps their synchronized caches available to both in-flight
// queries on the old snapshot and queries on the new snapshot. Detached servers
// are omitted; a newly attached runtime starts with fresh ownership.
func newNetwork(previous *Network, primary *Server, secondary ...*Server) (*Network, error) {
	servers := append([]*Server{primary}, secondary...)
	seen := map[*Server]bool{}
	for _, s := range servers {
		if s == nil || seen[s] {
			return nil, errors.New("tsnet.NewNetwork: servers must be non-nil and distinct")
		}
		if s.Tun != nil && !s.hostMode {
			return nil, errors.New("tsnet.NewNetwork: OS TUN devices are not supported")
		}
		seen[s] = true
	}
	n := new(Network)
	for _, s := range servers {
		if err := s.Start(); err != nil {
			return nil, fmt.Errorf("tsnet.NewNetwork: %w", err)
		}
		var member *networkMember
		if previous != nil {
			for _, m := range previous.members {
				if m.server == s {
					member = m
					break
				}
			}
		}
		if member == nil {
			member = &networkMember{server: s, snapshot: s.lb.NetworkSnapshotReader()}
		}
		n.members = append(n.members, member)
	}
	n.policies()
	n.preferred.Store(primary)
	return n, nil
}

func networkPolicyFromNetmap(nm *netmap.NetworkMap) networkPolicy {
	p := networkPolicy{search: searchDomainsFromNetmap(nm), defaultRoute: len(nm.DNS.Resolvers) > 0}
	if s := nm.MagicDNSSuffix(); s != "" {
		p.magic, _ = dnsname.ToFQDN(strings.ToLower(s))
		if p.magic != "" && p.magic != "." {
			p.routes = append(p.routes, p.magic)
			// Native MagicDNS serves PTRs for the Tailscale address ranges too.
			p.routes = append(p.routes, "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa.")
			for i := 64; i <= 127; i++ {
				p.routes = append(p.routes, dnsname.FQDN(fmt.Sprintf("%d.100.in-addr.arpa.", i)))
			}
		}
	}
	for _, r := range nm.DNS.ExtraRecords {
		if d, err := dnsname.ToFQDN(strings.ToLower(r.Name)); err == nil && d != "." {
			addSearchDomain(&p.hosts, d)
		}
	}
	for suffix, resolvers := range nm.DNS.Routes {
		if d, err := dnsname.ToFQDN(strings.ToLower(suffix)); err == nil {
			if d == "." {
				p.defaultRoute = p.defaultRoute || len(resolvers) > 0
			} else {
				addSearchDomain(&p.routes, d)
			}
		}
	}
	return p
}

func networkPolicyFromClaim(claim ipnlocal.ProfileNetworkClaim) networkPolicy {
	p := networkPolicy{defaultRoute: claim.DefaultDNS}
	if claim.Magic != "" {
		p.magic, _ = dnsname.ToFQDN(strings.ToLower(claim.Magic))
	}
	for _, fields := range []struct {
		from []string
		to   *[]dnsname.FQDN
	}{{claim.Domains, &p.routes}, {claim.Hosts, &p.hosts}, {claim.Search, &p.search}} {
		for _, value := range fields.from {
			if d, err := dnsname.ToFQDN(strings.ToLower(value)); err == nil && d != "." {
				addSearchDomain(fields.to, d)
			}
		}
	}
	return p
}

// restoreClaim seeds an unpublished member until it receives its own control
// map. The reader remains atomic-only for packet hooks, and live preferences
// still control DNS acceptance and intentional stop behavior.
func (m *networkMember) restoreClaim(claim ipnlocal.ProfileNetworkClaim, known bool) {
	read := m.snapshot
	if snapshot := read(); snapshot != nil && snapshot.NetMap != nil {
		return
	}
	m.policy = networkPolicyFromClaim(claim)
	m.dnsUnknown = !claim.DNSKnown
	if !claim.DNSKnown {
		// Older records did not save primary default authority. Absence of that
		// field must not silently opt an unavailable filtering resolver out.
		m.policy.defaultRoute = true
	}
	m.secondaryPolicy = secondaryDNSPolicy(m.policy)
	routes := slices.Clone(claim.Routes)
	if !known {
		routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	}
	var builder netipx.IPSetBuilder
	for _, prefix := range routes {
		builder.AddPrefix(prefix)
	}
	set, _ := builder.IPSet()
	type restoredSnapshot struct{ source, result *ipnlocal.NetworkSnapshot }
	var cached atomic.Pointer[restoredSnapshot]
	m.snapshot = func() *ipnlocal.NetworkSnapshot {
		live := read()
		if live == nil || live.NetMap != nil {
			return live
		}
		if old := cached.Load(); old != nil && old.source == live {
			return old.result
		}
		snapshot := *live
		if known || snapshot.WantRunning {
			snapshot.Routes, snapshot.RouteSet = routes, set
		}
		cached.Store(&restoredSnapshot{source: live, result: &snapshot})
		return &snapshot
	}
}

// dnsPolicies uses one ownership algorithm for active and pending members.
// Saved defaults never override the primary. Native MagicDNS provenance is
// preserved separately from arbitrary routes beneath the ts.net umbrella.
func (n *Network) dnsPolicies() []networkPolicy {
	return n.dnsPoliciesFrom(n.policies())
}

func (n *Network) dnsPoliciesFrom(policies []networkPolicy) []networkPolicy {
	for _, pending := range n.pending {
		p := secondaryDNSPolicy(networkPolicyFromClaim(pending.claim))
		p.defaultRoute = false
		policies = append(policies, p)
	}
	return policies
}

func (n *Network) policies() []networkPolicy {
	snapshots := make([]*ipnlocal.NetworkSnapshot, len(n.members))
	for i, m := range n.members {
		snapshots[i] = m.snapshot()
	}
	return n.policiesFrom(snapshots)
}
func (n *Network) policiesFrom(snapshots []*ipnlocal.NetworkSnapshot) []networkPolicy {
	out := make([]networkPolicy, len(n.members))
	authority := n.dnsAuthority()
	for i, m := range n.members {
		m.mu.Lock()
		snapshot := snapshots[i]
		m.updatePolicy(snapshot)
		out[i] = m.policy
		if m != authority {
			out[i] = m.secondaryPolicy
		}
		if snapshot == nil || !snapshot.DNSAccepted || (m == authority && m.server.hostMode && !snapshot.WantRunning) {
			out[i] = networkPolicy{}
		}
		m.mu.Unlock()
	}
	return out
}

// updatePolicy requires m.mu. Immutable netmap identity keeps policy ordering
// stable and avoids parsing DNS metadata on every claim persistence check.
func (m *networkMember) updatePolicy(snapshot *ipnlocal.NetworkSnapshot) {
	if snapshot != nil && snapshot.NetMap != nil && snapshot.NetMap != m.lastMap {
		m.policy = networkPolicyFromNetmap(snapshot.NetMap)
		m.secondaryPolicy = secondaryDNSPolicy(m.policy)
		m.lastMap = snapshot.NetMap
	}
}

func policyOwnsName(p networkPolicy, name dnsname.FQDN) bool {
	for _, d := range p.routes {
		if d.Contains(name) {
			return true
		}
	}
	for _, host := range p.hosts {
		if host == name {
			return true
		}
	}
	return false
}

// primaryDNSAuthority excludes the cross-tailnet ts.net forwarding umbrella.
// Each attached tailnet owns its own private suffix beneath that umbrella.
// Actual primary zones, exact records and its own MagicDNS remain authoritative.
func primaryDNSAuthority(p networkPolicy, name dnsname.FQDN) bool {
	if p.magic != "" && p.magic.Contains(name) {
		return true
	}
	for _, d := range p.routes {
		if d != "ts.net." && d.Contains(name) {
			return true
		}
	}
	for _, host := range p.hosts {
		if host == name {
			return true
		}
	}
	return false
}

// Secondary DNS may add private zones, but may not claim a public suffix or
// smuggle unrelated names into system DNS using individual extra records.
func secondaryDNSPolicy(p networkPolicy) networkPolicy {
	var routes []dnsname.FQDN
	for _, d := range p.routes {
		zone := d.WithoutTrailingDot()
		suffix, _ := publicsuffix.PublicSuffix(zone)
		if zone != suffix {
			routes = append(routes, d)
		}
	}
	p.routes = routes
	if !slices.Contains(routes, p.magic) {
		p.magic = ""
	}
	var search []dnsname.FQDN
	for _, d := range p.search {
		for _, route := range routes {
			if route.Contains(d) {
				search = append(search, d)
				break
			}
		}
	}
	p.search = search
	var hosts []dnsname.FQDN
	for _, h := range p.hosts {
		for _, d := range routes {
			if d.Contains(h) {
				hosts = append(hosts, h)
				break
			}
		}
	}
	p.hosts = hosts
	return p
}

// networkDNSOwner returns the most specific DNS owner, with the primary winning
// equal suffixes and owning its entire MagicDNS namespace. Secondary defaults
// never participate. Equal secondary claims fail closed rather than depending
// on attachment order.
func networkDNSOwner(name dnsname.FQDN, policies []networkPolicy) (int, error) {
	if primaryDNSAuthority(policies[0], name) {
		return 0, nil
	}
	if policyOwnsName(policies[0], name) {
		// The primary's ts.net umbrella still owns all other names. Only an
		// explicitly attached member's native MagicDNS suffix is an exception;
		// arbitrary secondary split routes or records cannot bypass it.
		best, size, ambiguous := 0, 0, false
		for i, p := range policies[1:] {
			if p.magic != "" && p.magic.Contains(name) {
				if len(p.magic) == size {
					ambiguous = true
				}
				if len(p.magic) > size {
					best, size, ambiguous = i+1, len(p.magic), false
				}
			}
		}
		if ambiguous {
			return 0, ErrAmbiguousTailnet
		}
		return best, nil
	}
	best, size, ambiguous := 0, 0, false
	for i, p := range policies {
		match := 0
		for _, d := range p.routes {
			if d.Contains(name) && len(d) > match {
				match = len(d)
			}
		}
		for _, h := range p.hosts {
			if h == name {
				match = len(name) + 1
				break
			}
		}
		if match > size {
			best, size, ambiguous = i, match, false
		} else if match > 0 && match == size && i != best && best != 0 {
			ambiguous = true
		}
	}
	if ambiguous {
		return 0, ErrAmbiguousTailnet
	}
	return best, nil
}

// QueryDNS executes an absolute wire-format DNS query through the owning
// tailnet's native resolver. Primary filtering and secondary app-connector DNS
// run unchanged inside their respective backends. Errors and negative answers
// are returned without trying another tailnet or a public resolver.
func (n *Network) QueryDNS(ctx context.Context, name string, qtype dnsmessage.Type) ([]byte, error) {
	fqdn, err := dnsname.ToFQDN(strings.ToLower(name))
	if err != nil {
		return nil, err
	}
	owner, err := n.dnsOwner(fqdn, qtype)
	if err != nil {
		return nil, err
	}
	return n.queryDNS(ctx, owner, fqdn, qtype)
}

func (n *Network) queryDNS(ctx context.Context, owner int, name dnsname.FQDN, qtype dnsmessage.Type) ([]byte, error) {
	return n.queryDNSWith(ctx, owner, name, qtype, func(ctx context.Context, s *Server) ([]byte, error) {
		bs, _, err := s.lb.QueryDNS(ctx, name.WithTrailingDot(), qtype)
		return bs, err
	})
}

func (n *Network) queryDNSWith(ctx context.Context, owner int, name dnsname.FQDN, qtype dnsmessage.Type, query func(context.Context, *Server) ([]byte, error)) ([]byte, error) {
	if err := n.checkCurrent(); err != nil {
		return nil, err
	}
	s := n.members[owner].server
	ctx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(s.shutdownCtx, cancel)
	defer cancel()
	defer stopCancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.awaitRunning(ctx); err != nil {
		return nil, err
	}
	bs, err := query(ctx, s)
	if err != nil {
		return nil, err
	}
	if err := n.checkCurrent(); err != nil {
		return nil, err
	}
	current, err := n.dnsOwner(name, qtype)
	if err != nil || current != owner || s.lb.State() != ipn.Running || s.shutdownCtx.Err() != nil {
		return nil, errors.New("tailnet DNS ownership changed during query")
	}
	return bs, nil
}

// LookupIP resolves host across the attached tailnets. Dotted names are
// absolute. Short names try primary search domains, then secondary search
// domains, then the bare name on the primary. Only an authoritative negative
// answer advances to the next search domain; failures do not change identities.
// The network must be "ip", "ip4" or "ip6".
//
// Prefer [Network.Dial] for connections: it preserves the DNS-selected identity,
// while dialing a returned IP alone can be ambiguous across tailnets.
func (n *Network) LookupIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	_, ips, err := n.lookupIP(ctx, network, host)
	if err == nil {
		err = n.checkCurrent()
	}
	if err != nil {
		return nil, err
	}
	return ips, err
}

func (n *Network) lookupIP(ctx context.Context, network, host string) (int, []netip.Addr, error) {
	if network != "ip" && network != "ip4" && network != "ip6" {
		return 0, nil, fmt.Errorf("unsupported address network %q", network)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if (network == "ip4" && ip.Is6()) || (network == "ip6" && ip.Is4()) || ip.Zone() != "" {
			return 0, nil, fmt.Errorf("address does not match network %s", network)
		}
		owner, err := n.ipOwner(ip)
		return owner, []netip.Addr{ip}, err
	}
	policies := n.dnsPolicies()
	var search []dnsname.FQDN
	if !strings.Contains(host, ".") {
		for _, p := range policies {
			for _, d := range p.search {
				addSearchDomain(&search, d)
			}
		}
	}
	names, err := searchCandidates(host, search)
	if err != nil {
		return 0, nil, err
	}
	var last candidateResult
	for _, name := range names {
		owner, err := n.dnsOwner(name, dnsmessage.TypeA)
		if err != nil {
			return 0, nil, err
		}
		r := dnsResolver{queryDNS: func(ctx context.Context, name dnsname.FQDN, qtype dnsmessage.Type) ([]byte, bool, error) {
			bs, err := n.queryDNS(ctx, owner, name, qtype)
			return bs, true, err // never use ambient host DNS
		}}
		last = r.lookupCandidate(ctx, network, name, name.WithTrailingDot())
		if len(last.ips) > 0 {
			return owner, last.ips, nil
		}
		if !last.notFound {
			return owner, nil, last.asError(host)
		}
	}
	return 0, nil, last.asError(host)
}

// NetworkRoute describes a candidate without exposing Server credentials.
type NetworkRoute struct {
	Member    int           `json:"member"`
	ProfileID ipn.ProfileID `json:"profileId"`
	Prefix    netip.Prefix  `json:"prefix"`
	Running   bool          `json:"running"`
}

// NetworkIPRoute includes all explicit claims so callers can display overlaps.
// An empty Candidates list means the primary's normal dialing policy applies.
type NetworkIPRoute struct {
	Selected   NetworkRoute   `json:"selected"`
	Candidates []NetworkRoute `json:"candidates"`
}

// SetPreferredServer selects an attached identity for conflicting literal IPs.
// Primary DNS ownership and name-bound connections do not change.
func (n *Network) SetPreferredServer(s *Server) error {
	for _, m := range n.members {
		if m.server == s {
			n.preferred.Store(s)
			return nil
		}
	}
	return errors.New("preferred server must be attached")
}

// IPRoute reports accepted routes covering ip. The preferred server wins if it
// claims the address; otherwise the primary wins, followed by longest-prefix
// matching and attachment order. Offline claims are retained in backend snapshots
// so stopping a preferred network does not silently select another identity.
func (n *Network) IPRoute(ip netip.Addr) NetworkIPRoute {
	ip = ip.Unmap()
	anchor := n.anchor().server
	result := NetworkIPRoute{Selected: NetworkRoute{Member: 0, ProfileID: anchor.lb.CurrentProfile().ID(), Running: anchor.lb.State() == ipn.Running}}
	preferred := n.preferred.Load()
	best := -1
	for i, m := range n.members {
		var prefix netip.Prefix
		running := m.server.lb.State() == ipn.Running && m.server.shutdownCtx.Err() == nil
		if running {
			if p, ok := m.server.lb.PeerForIP(ip); ok && p.Route.Bits() > 0 {
				prefix = p.Route
			}
		} else if snapshot := m.snapshot(); snapshot != nil {
			for _, p := range snapshot.Routes {
				if p.Contains(ip) && (!prefix.IsValid() || p.Bits() > prefix.Bits()) {
					prefix = p
				}
			}
		}
		if !prefix.IsValid() {
			continue
		}
		candidate := NetworkRoute{i, m.server.lb.CurrentProfile().ID(), prefix, running}
		result.Candidates = append(result.Candidates, candidate)
		if best < 0 || m.server == preferred || (n.members[result.Selected.Member].server != preferred && (i == 0 || (result.Selected.Member != 0 && prefix.Bits() > best))) {
			result.Selected = candidate
			best = prefix.Bits()
		}
	}
	return result
}
func (n *Network) ipOwner(ip netip.Addr) (int, error) { return n.IPRoute(ip).Selected.Member, nil }

// NetworkOverlap describes a potentially conflicting address range between two
// attached members. Member indexes map to constructor order, primary first.
type NetworkOverlap struct {
	Prefix   netip.Prefix     `json:"prefix"`
	Members  [2]int           `json:"members"`
	Profiles [2]ipn.ProfileID `json:"profiles"`
}

// Overlaps enumerates accepted address intersections for status/diagnostics.
// It runs on demand, not on the per-packet or DNS hot path.
func (n *Network) Overlaps() []NetworkOverlap {
	sets := make([]*netipx.IPSet, len(n.members))
	ids := make([]ipn.ProfileID, len(n.members))
	for i, m := range n.members {
		sets[i] = new(netipx.IPSet)
		if snapshot := m.snapshot(); snapshot != nil && snapshot.RouteSet != nil {
			sets[i] = snapshot.RouteSet
		}
		ids[i] = m.server.lb.CurrentProfile().ID()
	}
	var out []NetworkOverlap
	for i := range sets {
		for j := i + 1; j < len(sets); j++ {
			var b netipx.IPSetBuilder
			b.AddSet(sets[i])
			b.Intersect(sets[j])
			intersection, _ := b.IPSet()
			for _, p := range intersection.Prefixes() {
				out = append(out, NetworkOverlap{p, [2]int{i, j}, [2]ipn.ProfileID{ids[i], ids[j]}})
			}
		}
	}
	return out
}

// Dial connects using the identity that owns the destination's DNS suffix or
// literal IP route. It supports tcp, tcp4, tcp6, udp, udp4 and udp6. The primary
// handles destinations with no explicit owner. Conflicting IP claims use the
// preferred server and are reported by IPRoute and Overlaps. Names remain
// identity-bound regardless of preference.
func (n *Network) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	ipNetwork := "ip"
	switch network {
	case "tcp", "udp":
	case "tcp4", "udp4":
		ipNetwork = "ip4"
	case "tcp6", "udp6":
		ipNetwork = "ip6"
	default:
		return nil, fmt.Errorf("unsupported dial network %q", network)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	owner, ips, err := n.lookupIP(ctx, ipNetwork, host)
	if err != nil {
		return nil, err
	}
	s := n.members[owner].server
	var errs []error
	for _, ip := range ips {
		if owner != 0 {
			// Native peer HTTP DNS can cause an app connector to advertise a
			// route asynchronously. Wait for it, and never dial outside that
			// tailnet while the route is absent (including after withdrawal).
			if err := waitNetworkRoute(ctx, s, ip); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if err := n.checkCurrent(); err != nil {
			return nil, err
		}
		var c net.Conn
		var err error
		if owner == 0 {
			c, err = s.Dial(ctx, network, net.JoinHostPort(ip.String(), port))
		} else {
			// Call netstack directly: Server.Dial can otherwise switch to its
			// system dialer if a route is withdrawn after our check above.
			p, e := net.LookupPort(strings.TrimRight(network, "46"), port)
			if e != nil {
				return nil, e
			}
			dst := netip.AddrPortFrom(ip, uint16(p))
			if strings.HasPrefix(network, "tcp") {
				c, err = s.dialer.NetstackDialTCP(ctx, dst)
			} else {
				c, err = s.dialer.NetstackDialUDP(ctx, dst)
			}
		}
		if err == nil {
			if err := n.checkCurrent(); err != nil {
				c.Close()
				return nil, err
			}
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func waitNetworkRoute(ctx context.Context, s *Server, ip netip.Addr) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if s.lb.State() != ipn.Running || s.shutdownCtx.Err() != nil {
			return errors.New("owning tailnet is not running")
		}
		if p, ok := s.lb.PeerForIP(ip); ok && p.Route.Bits() > 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("no accepted tailnet route for %s: %w", ip, ctx.Err())
		case <-tick.C:
		}
	}
}
