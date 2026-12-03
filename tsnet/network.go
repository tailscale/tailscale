// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go4.org/netipx"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/net/dns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/netmap"
	"tailscale.com/util/dnsname"
)

// ErrAmbiguousTailnet means multiple secondary tailnets claim the same DNS
// suffix. Use the individual [Server] to explicitly select an identity in that case.
var ErrAmbiguousTailnet = errors.New("destination belongs to multiple tailnets")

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
	members   []*networkMember // immutable; primary first
	preferred atomic.Pointer[networkMember]
}

type networkMember struct {
	server            *Server // nil for unavailable saved profiles
	id                ipn.ProfileID
	created           time.Time
	mu                sync.Mutex
	policy            networkPolicy // last running policy; retained while a server is offline
	lastMap           *netmap.NetworkMap
	lastDNSConfig     *dns.Config
	policyQuarantined bool
	routes            []netip.Prefix      // last observed route ownership, retained while offline
	routedDNS         map[netip.Addr]bool // upstreams previously observed on an accepted route
}

type networkPolicy struct {
	magic  dnsname.FQDN
	routes []dnsname.FQDN
	hosts  []dnsname.FQDN
	search []dnsname.FQDN
}

// NewNetwork starts the supplied servers without waiting for authentication.
// The caller owns their configuration, authentication and Close calls. A server
// may appear only once. Servers using an OS TUN device are not supported.
//
// Stop a server to fail its queries closed. To intentionally remove a tailnet's
// DNS ownership, construct a new Network without that server.
func NewNetwork(primary *Server, secondary ...*Server) (*Network, error) {
	servers := append([]*Server{primary}, secondary...)
	seen := map[*Server]bool{}
	for _, s := range servers {
		if s == nil || seen[s] {
			return nil, errors.New("tsnet.NewNetwork: servers must be non-nil and distinct")
		}
		if s.Tun != nil {
			return nil, errors.New("tsnet.NewNetwork: OS TUN devices are not supported")
		}
		seen[s] = true
	}
	n := new(Network)
	for _, s := range servers {
		if err := s.Start(); err != nil {
			return nil, fmt.Errorf("tsnet.NewNetwork: %w", err)
		}
		n.members = append(n.members, &networkMember{server: s})
	}
	n.policies()
	n.preferred.Store(n.members[0])
	_ = n.Overlaps()
	return n, nil
}

func networkPolicyFromNetmap(nm *netmap.NetworkMap) networkPolicy {
	p := networkPolicy{search: searchDomainsFromNetmap(nm)}
	if s := nm.MagicDNSSuffix(); s != "" && nm.DNS.Proxied {
		p.magic, _ = dnsname.ToFQDN(strings.ToLower(s))
		if p.magic != "" && p.magic != "." {
			p.routes = append(p.routes, p.magic)
		}
	}
	for _, r := range nm.DNS.ExtraRecords {
		if r.Type != "" && r.Type != "A" && r.Type != "AAAA" {
			continue
		}
		if _, err := netip.ParseAddr(r.Value); err != nil {
			continue
		}
		if d, err := dnsname.ToFQDN(strings.ToLower(r.Name)); err == nil && d != "." {
			addSearchDomain(&p.hosts, d)
		}
	}
	for suffix := range nm.DNS.Routes {
		if d, err := dnsname.ToFQDN(strings.ToLower(suffix)); err == nil && d != "." {
			addSearchDomain(&p.routes, d)
		}
	}
	return p
}

func (n *Network) policies() []networkPolicy {
	out := make([]networkPolicy, len(n.members))
	for i, m := range n.members {
		m.mu.Lock()
		quarantined := !m.running()
		if m.server != nil && m.server.lb.State() == ipn.Running && m.server.shutdownCtx.Err() == nil {
			nm := m.server.lb.NetMapNoPeers()
			cfg := m.composedDNSConfig()
			if nm != nil && (nm != m.lastMap || cfg != m.lastDNSConfig || m.policyQuarantined != quarantined) {
				p := networkPolicyFromNetmap(nm)
				// The native config includes authorized split resolvers
				// installed by extensions, such as app connectors.
				if cfg != nil {
					for d, resolvers := range cfg.Routes {
						if len(resolvers) > 0 && d != "." {
							addSearchDomain(&p.routes, d)
						}
					}
				}
				if !quarantined {
					m.policy = p
				} else {
					// Unsupported prefs may withdraw claims. Preserve
					// both earlier and currently known ownership.
					for _, d := range p.routes {
						addSearchDomain(&m.policy.routes, d)
					}
					for _, d := range p.hosts {
						addSearchDomain(&m.policy.hosts, d)
					}
				}
				m.lastMap = nm
				m.lastDNSConfig = cfg
				m.policyQuarantined = quarantined
				m.rememberDNSRoutesLocked(nm, cfg)
			}
		} else {
			// Keep the compact policy while offline.
			m.lastMap, m.lastDNSConfig = nil, nil
		}
		out[i] = m.policy
		m.mu.Unlock()
	}
	return out
}

func (m *networkMember) composedDNSConfig() *dns.Config {
	if !m.server.appProfile {
		return nil
	}
	if manager, ok := m.server.sys.DNSManager.GetOK(); ok {
		return manager.Config()
	}
	return nil
}

// networkDNSOwner returns the most specific DNS owner, with the primary winning
// equal suffixes and owning its entire MagicDNS namespace. Secondary defaults
// never participate. Equal secondary claims fail closed rather than depending
// on attachment order.
func networkDNSOwner(name dnsname.FQDN, policies []networkPolicy) (int, error) {
	if policies[0].magic != "" && policies[0].magic.Contains(name) {
		return 0, nil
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
	owner, err := networkDNSOwner(fqdn, n.policies())
	if err != nil {
		return nil, err
	}
	return n.queryDNS(ctx, owner, fqdn, qtype)
}

func (n *Network) queryDNS(ctx context.Context, owner int, name dnsname.FQDN, qtype dnsmessage.Type) ([]byte, error) {
	bs, _, err := n.queryDNSWithResolvers(ctx, owner, name, qtype)
	return bs, err
}

func (n *Network) queryDNSWithResolvers(ctx context.Context, owner int, name dnsname.FQDN, qtype dnsmessage.Type) ([]byte, []*dnstype.Resolver, error) {
	m := n.members[owner]
	s := m.server
	if s == nil || (s.appProfile && !m.running()) {
		return nil, nil, errors.New("owning tailnet is unavailable")
	}
	ctx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(s.shutdownCtx, cancel)
	defer cancel()
	defer stopCancel()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := s.awaitRunning(ctx); err != nil {
		return nil, nil, err
	}
	cfg := m.composedDNSConfig()
	var bs []byte
	var resolvers []*dnstype.Resolver
	var err error
	if s.appProfile {
		bs, resolvers, err = s.lb.QueryComposedDNS(ctx, name.WithTrailingDot(), qtype, owner == 0, m.dnsUpstreamRoute)
	} else {
		bs, resolvers, err = s.lb.QueryDNS(ctx, name.WithTrailingDot(), qtype)
	}
	if err != nil {
		return nil, nil, err
	}
	current, err := networkDNSOwner(name, n.policies())
	currentConfig := m.composedDNSConfig()
	if err != nil || current != owner || !m.running() || (cfg != currentConfig && !cfg.Equal(currentConfig)) {
		return nil, nil, errors.New("tailnet DNS ownership changed during query")
	}
	return bs, resolvers, nil
}

func (m *networkMember) dnsUpstreamRoute(ip netip.Addr) (bool, error) {
	ip = ip.Unmap()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.running() {
		return false, errors.New("owning tailnet is unavailable")
	}
	if p, ok := m.server.lb.PeerForIP(ip); ok && p.Route.Bits() > 0 {
		if m.routedDNS == nil {
			m.routedDNS = make(map[netip.Addr]bool)
		}
		m.routedDNS[ip] = true
		return true, nil
	}
	if m.routedDNS[ip] || tsaddr.IsTailscaleIP(ip) {
		return false, errors.New("no accepted route to tailnet DNS upstream")
	}
	return false, nil
}

// m.mu is held. Remember routed upstream endpoints even before their first
// query so a later route withdrawal can't turn them into underlay DNS.
func (m *networkMember) rememberDNSRoutesLocked(nm *netmap.NetworkMap, cfg *dns.Config) {
	if !m.server.appProfile || nm == nil {
		return
	}
	rememberIP := func(ip netip.Addr) {
		ip = ip.Unmap()
		if p, ok := m.server.lb.PeerForIP(ip); ok && p.Route.Bits() > 0 {
			if m.routedDNS == nil {
				m.routedDNS = make(map[netip.Addr]bool)
			}
			m.routedDNS[ip] = true
		}
	}
	remember := func(resolvers []*dnstype.Resolver) {
		for _, rr := range resolvers {
			if rr == nil {
				continue
			}
			if ipp, ok := rr.IPPort(); ok {
				rememberIP(ipp.Addr())
				continue
			}
			if u, err := url.Parse(rr.Addr); err == nil {
				if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
					rememberIP(ip)
				}
			}
			for _, ip := range rr.BootstrapResolution {
				rememberIP(ip)
			}
		}
	}
	remember(nm.DNS.Resolvers)
	for _, resolvers := range nm.DNS.Routes {
		remember(resolvers)
	}
	if cfg != nil {
		remember(cfg.DefaultResolvers)
		for _, resolvers := range cfg.Routes {
			remember(resolvers)
		}
	}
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
	policies := n.policies()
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
		owner, err := networkDNSOwner(name, policies)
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
		if s != nil && m.server == s {
			n.preferred.Store(m)
			return nil
		}
	}
	return errors.New("preferred server must be attached")
}

// IPRoute reports accepted routes covering ip. The preferred server wins if it
// claims the address; otherwise the primary wins, followed by longest-prefix
// matching and attachment order. Offline claims are retained from diagnostics
// so stopping a preferred network does not silently select another identity.
func (n *Network) IPRoute(ip netip.Addr) NetworkIPRoute {
	ip = ip.Unmap()
	result := NetworkIPRoute{Selected: NetworkRoute{Member: 0, ProfileID: n.members[0].profileID(), Running: n.members[0].running()}}
	preferred := n.preferred.Load()
	best := -1
	for i, m := range n.members {
		var prefix netip.Prefix
		running := m.running()
		if running {
			if p, ok := m.server.lb.PeerForIP(ip); ok && p.Route.Bits() > 0 {
				prefix = p.Route
				m.mu.Lock()
				if !slices.Contains(m.routes, prefix) {
					m.routes = append(m.routes, prefix)
				}
				m.mu.Unlock()
			}
		} else {
			m.mu.Lock()
			m.refreshQuarantinedRoutesLocked()
			for _, p := range m.routes {
				if p.Contains(ip) && (!prefix.IsValid() || p.Bits() > prefix.Bits()) {
					prefix = p
				}
			}
			m.mu.Unlock()
		}
		if !prefix.IsValid() {
			continue
		}
		candidate := NetworkRoute{i, m.profileID(), prefix, running}
		result.Candidates = append(result.Candidates, candidate)
		if best < 0 || m == preferred || (n.members[result.Selected.Member] != preferred && (i == 0 || (result.Selected.Member != 0 && prefix.Bits() > best))) {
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
	// Selected is set when the global preference claims this entire intersection
	// or the primary participates. Otherwise the winner can vary within Prefix.
	Selected ipn.ProfileID `json:"selected,omitempty"`
}

// Overlaps enumerates accepted address intersections for status/diagnostics.
// It runs on demand, not on the per-packet or DNS hot path.
func (n *Network) Overlaps() []NetworkOverlap {
	sets := make([]*netipx.IPSet, len(n.members))
	ids := make([]ipn.ProfileID, len(n.members))
	for i, m := range n.members {
		m.mu.Lock()
		if m.running() {
			m.routes = m.server.lb.NetworkRoutes()
			m.rememberDNSRoutesLocked(m.server.lb.NetMapNoPeers(), m.composedDNSConfig())
		} else {
			m.refreshQuarantinedRoutesLocked()
		}
		var b netipx.IPSetBuilder
		for _, p := range m.routes {
			b.AddPrefix(p)
		}
		sets[i], _ = b.IPSet()
		ids[i] = m.profileID()
		m.mu.Unlock()
	}
	var out []NetworkOverlap
	for i := range sets {
		for j := i + 1; j < len(sets); j++ {
			var b netipx.IPSetBuilder
			b.AddSet(sets[i])
			b.Intersect(sets[j])
			intersection, _ := b.IPSet()
			for _, p := range intersection.Prefixes() {
				overlap := NetworkOverlap{Prefix: p, Members: [2]int{i, j}, Profiles: [2]ipn.ProfileID{ids[i], ids[j]}}
				for k, m := range n.members {
					if m == n.preferred.Load() {
						if sets[k].ContainsPrefix(p) {
							overlap.Selected = ids[k]
						} else if !sets[k].OverlapsPrefix(p) && sets[0].ContainsPrefix(p) {
							overlap.Selected = ids[0]
						}
						break
					}
				}
				out = append(out, overlap)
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
	return n.dial(ctx, network, address, nil)
}

func (n *Network) dial(ctx context.Context, network, address string, selected func(*networkMember)) (net.Conn, error) {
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
	var owner int
	var ips []netip.Addr
	var literalClaim bool
	if ip, err := netip.ParseAddr(host); err == nil && n.members[0].server.appProfile {
		ip = ip.Unmap()
		if (ipNetwork == "ip4" && ip.Is6()) || (ipNetwork == "ip6" && ip.Is4()) || ip.Zone() != "" {
			return nil, fmt.Errorf("address does not match network %s", network)
		}
		route := n.IPRoute(ip)
		if len(route.Candidates) == 0 && tsaddr.IsTailscaleIP(ip) {
			return nil, errors.New("no accepted route to Tailscale address")
		}
		owner, ips, literalClaim = route.Selected.Member, []netip.Addr{ip}, len(route.Candidates) > 0
	} else {
		owner, ips, err = n.lookupIP(ctx, ipNetwork, host)
		if err != nil {
			return nil, err
		}
	}
	m := n.members[owner]
	s := m.server
	if s == nil || (s.appProfile && !m.running()) {
		return nil, errors.New("owning tailnet is unavailable")
	}
	if selected != nil {
		selected(m)
	}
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
		var c net.Conn
		var err error
		tunnel := owner != 0 || literalClaim
		if s.appProfile && owner == 0 && !literalClaim {
			for _, candidate := range n.IPRoute(ip).Candidates {
				if candidate.Member == owner {
					tunnel = true
					break
				}
			}
		}
		if !tunnel {
			if s.appProfile {
				// An unclaimed primary destination uses the protected
				// underlay, never an exit route installed during the dial.
				c, err = s.dialer.SystemDial(ctx, network, net.JoinHostPort(ip.String(), port))
			} else {
				c, err = s.Dial(ctx, network, net.JoinHostPort(ip.String(), port))
			}
		} else {
			if owner == 0 {
				if err := waitNetworkRoute(ctx, s, ip); err != nil {
					errs = append(errs, err)
					continue
				}
			}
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
		if s.lb.State() != ipn.Running || s.shutdownCtx.Err() != nil || (s.appProfile && vpnPrefsError(s) != nil) {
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

func (m *networkMember) running() bool {
	s := m.server
	return s != nil && s.lb.State() == ipn.Running && s.shutdownCtx.Err() == nil && (!s.appProfile || vpnPrefsError(s) == nil)
}

// m.mu is held.
func (m *networkMember) refreshQuarantinedRoutesLocked() {
	if m.server == nil || !m.server.appProfile || m.server.lb.State() != ipn.Running || m.server.shutdownCtx.Err() != nil {
		return
	}
	for _, prefix := range m.server.lb.NetworkRoutes() {
		if !slices.Contains(m.routes, prefix) {
			m.routes = append(m.routes, prefix)
		}
	}
}

func (m *networkMember) profileID() ipn.ProfileID {
	if m.server == nil {
		return m.id
	}
	return m.server.lb.CurrentProfile().ID()
}

func memberWithClaims(id ipn.ProfileID, s *Server, c ipnlocal.ProfileNetworkClaims) *networkMember {
	created := c.Created
	if s != nil {
		created = s.lb.CurrentProfile().Created()
	}
	m := &networkMember{id: id, server: s, created: created, routes: slices.Clone(c.Routes),
		policy: networkPolicy{magic: c.Magic, routes: slices.Clone(c.DNSRoutes), hosts: slices.Clone(c.DNSHosts), search: slices.Clone(c.Search)}}
	if len(c.RoutedDNS) != 0 {
		m.routedDNS = make(map[netip.Addr]bool, len(c.RoutedDNS))
		for _, ip := range c.RoutedDNS {
			m.routedDNS[ip] = true
		}
	}
	return m
}

func (m *networkMember) claims() ipnlocal.ProfileNetworkClaims {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := ipnlocal.ProfileNetworkClaims{
		Created: m.created, Routes: slices.Clone(m.routes), Magic: m.policy.magic,
		DNSRoutes: slices.Clone(m.policy.routes), DNSHosts: slices.Clone(m.policy.hosts),
		Search: slices.Clone(m.policy.search),
	}
	for ip := range m.routedDNS {
		c.RoutedDNS = append(c.RoutedDNS, ip)
	}
	slices.Sort(c.DNSRoutes)
	slices.Sort(c.DNSHosts)
	slices.SortFunc(c.RoutedDNS, netip.Addr.Compare)
	return c
}
