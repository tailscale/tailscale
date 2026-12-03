// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package resolver implements a stub DNS resolver that can also serve
// records out of an internal local zone.
package resolver

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
	"tailscale.com/control/controlknobs"
	"tailscale.com/envknob"
	"tailscale.com/feature"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/health"
	"tailscale.com/net/dns/resolvconffile"
	"tailscale.com/net/netaddr"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
	"tailscale.com/syncs"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
	"tailscale.com/util/clientmetric"
	"tailscale.com/util/cloudenv"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/set"
	"tailscale.com/util/singleflight"
)

const dnsSymbolicFQDN = "magicdns.localhost-tailscale-daemon."

// maxResponseBytes is the maximum size of a response from a Resolver. The
// actual buffer size will be one larger than this so that we can detect
// truncation in a platform-agnostic way.
const maxResponseBytes = 4095

// defaultTTL is the TTL of positive responses from Resolver.
//
// It's short because the source of truth (the netmap-fed host maps)
// is local and in-memory, so re-queries are nearly free, while
// anything cached downstream (e.g. mDNSResponder on macOS) delays
// clients noticing node renames for the full TTL (tailscale/corp#45631).
const defaultTTL = 5 * time.Second

// negativeTTL is how long resolvers may cache the nonexistence of a
// name (or of records of the queried type) for domains we're
// authoritative for. It's advertised via the SOA record attached to
// the authority section of NXDOMAIN and no-data responses, per RFC
// 2308. Without it, some resolvers (notably mDNSResponder) seem to
// cache negative entries for a really long time, so a name queried
// shortly before a node rename doesn't start resolving for a while
// (tailscale/corp#45631).
const negativeTTL = 10 * time.Second

// timeNow is time.Now, except in tests.
var timeNow = time.Now

var (
	errNotQuery              = errors.New("not a DNS query")
	errNotOurName            = errors.New("not a Tailscale DNS name")
	errLocalResponseOutdated = errors.New("local DNS response predates a negative cache check")
)

type packet struct {
	bs     []byte
	family string         // either "tcp" or "udp"
	addr   netip.AddrPort // src for a request, dst for a response
}

// Config is a resolver configuration.
// Given a Config, queries are resolved in the following order:
// If the query is an exact match for an entry in LocalHosts, return that.
// Else if the query suffix matches an entry in LocalDomains, return NXDOMAIN.
// Else forward the query to the most specific matching entry in Routes.
// Else fall back to the host OS resolver, or return SERVFAIL if unavailable.
type Config struct {
	// True if [Prefs.CorpDNS] is true or --accept-dns=true was specified.
	// This should only be used for error handling and health reporting.
	AcceptDNS bool
	// Routes is a map of DNS name suffix to the resolvers to use for
	// queries within that suffix.
	// Queries only match the most specific suffix.
	// To register a "default route", add an entry for ".".
	Routes map[dnsname.FQDN][]*dnstype.Resolver
	// LocalHosts is a map of FQDNs to corresponding IPs.
	Hosts map[dnsname.FQDN][]netip.Addr
	// LocalDomains is a list of DNS name suffixes that should not be
	// routed to upstream resolvers.
	LocalDomains []dnsname.FQDN
	// SubdomainHosts is a set of FQDNs from Hosts that should also
	// resolve subdomain queries to the same IPs. If a query like
	// "sub.node.tailnet.ts.net" doesn't match Hosts directly, and
	// "node.tailnet.ts.net" is in SubdomainHosts, the query resolves
	// to the IPs for "node.tailnet.ts.net".
	SubdomainHosts set.Set[dnsname.FQDN]
}

// WriteToBufioWriter write a debug version of c for logs to w, omitting
// spammy stuff like *.arpa entries and replacing it with a total count.
func (c *Config) WriteToBufioWriter(w *bufio.Writer) {
	w.WriteString("{Routes:")
	WriteRoutes(w, c.Routes)
	fmt.Fprintf(w, " Hosts:%v LocalDomains:[", len(c.Hosts))
	space := false
	arpa := 0
	for _, d := range c.LocalDomains {
		if strings.HasSuffix(string(d), ".arpa.") {
			arpa++
			continue
		}
		if space {
			w.WriteByte(' ')
		}
		w.WriteString(string(d))
		space = true
	}
	w.WriteString("]")
	if arpa > 0 {
		fmt.Fprintf(w, "+%darpa", arpa)
	}
	if c := cloudenv.Get(); c != "" {
		fmt.Fprintf(w, ", cloud=%q", string(c))
	}
	w.WriteString("}")
}

// WriteIPPorts writes vv to w.
func WriteIPPorts(w *bufio.Writer, vv []netip.AddrPort) {
	w.WriteByte('[')
	var b []byte
	for i, v := range vv {
		if i > 0 {
			w.WriteByte(' ')
		}
		b = v.AppendTo(b[:0])
		w.Write(b)
	}
	w.WriteByte(']')
}

// WriteDNSResolver writes r to w.
func WriteDNSResolver(w *bufio.Writer, r *dnstype.Resolver) {
	io.WriteString(w, r.Addr)
	if len(r.BootstrapResolution) > 0 {
		w.WriteByte('(')
		var b []byte
		for _, ip := range r.BootstrapResolution {
			ip.AppendTo(b[:0])
			w.Write(b)
		}
		w.WriteByte(')')
	}
}

// WriteDNSResolvers writes resolvers to w.
func WriteDNSResolvers(w *bufio.Writer, resolvers []*dnstype.Resolver) {
	w.WriteByte('[')
	for i, r := range resolvers {
		if i > 0 {
			w.WriteByte(' ')
		}
		WriteDNSResolver(w, r)
	}
	w.WriteByte(']')
}

// WriteRoutes writes routes to w, omitting *.arpa routes and instead
// summarizing how many of them there were.
func WriteRoutes(w *bufio.Writer, routes map[dnsname.FQDN][]*dnstype.Resolver) {
	var kk []dnsname.FQDN
	arpa := 0
	for k := range routes {
		if strings.HasSuffix(string(k), ".arpa.") {
			arpa++
			continue
		}
		kk = append(kk, k)
	}
	slices.Sort(kk)
	w.WriteByte('{')
	for i, k := range kk {
		if i > 0 {
			w.WriteByte(' ')
		}
		w.WriteString(string(k))
		w.WriteByte(':')
		WriteDNSResolvers(w, routes[k])
	}
	w.WriteByte('}')
	if arpa > 0 {
		fmt.Fprintf(w, "+%darpa", arpa)
	}
}

// RoutesRequireNoCustomResolvers returns true if this resolver.Config only contains routes
// that do not specify a set of custom resolver(s), i.e. they can be resolved by the local
// upstream DNS resolver.
func (c *Config) RoutesRequireNoCustomResolvers() bool {
	for route, resolvers := range c.Routes {
		if route.WithoutTrailingDot() == "ts.net" {
			// Ignore the "ts.net" route here. It always specifies the corp resolvers but
			// its presence is not an issue, as ts.net will be a search domain.
			continue
		}
		if len(resolvers) != 0 {
			// Found a route with custom resolvers.
			return false
		}
	}
	// No routes other than ts.net have specified one or more resolvers.
	return true
}

// Resolver is a DNS resolver for nodes on the Tailscale network,
// associating them with domain names of the form <mynode>.<mydomain>.<root>.
// If it is asked to resolve a domain that is not of that form,
// it delegates to upstream nameservers if any are set.
type Resolver struct {
	logf               logger.Logf
	netMon             *netmon.Monitor  // non-nil
	dialer             *tsdial.Dialer   // non-nil
	health             *health.Tracker  // non-nil
	saveConfigForTests func(cfg Config) // used in tests to capture resolver config
	// forwarder forwards requests to upstream nameservers.
	forwarder *forwarder

	// Test hooks for host resolver fallback.
	hostStubResolvers func() ([]netip.AddrPort, error) // overrides stubResolversForOS
	hostNetResolver   *net.Resolver                    // overrides net.DefaultResolver
	hostFallbackGOOS  string                           // overrides runtime.GOOS

	// hostFallbackGroup singleflights host-resolver fallback queries per
	// (domain, qtype) so concurrent callers coalesce onto one upstream lookup
	// and a misconfigured OS resolver loop causes at most one upstream query
	// rather than CPU/FD runaway.
	hostFallbackGroup singleflight.Group[hostFallbackKey, hostFallbackResult]

	// closed signals all goroutines to stop.
	closed chan struct{}

	negativeCache negativeCache

	// mu guards the following fields from being updated while used.
	mu             syncs.Mutex
	localDomains   []dnsname.FQDN
	hostToIP       map[dnsname.FQDN][]netip.Addr
	ipToHost       map[netip.Addr]dnsname.FQDN
	subdomainHosts set.Set[dnsname.FQDN]
	magicHosts     MagicDNSHosts // or nil if none installed
}

// MagicDNSHosts is a live source of MagicDNS host records, installed
// via [Resolver.SetMagicDNSHosts].
//
// It replaces the per-node entries of [Config.Hosts]: instead of the
// caller pushing a full snapshot of every node's name and addresses
// into the resolver on every (possibly incremental) netmap change,
// the resolver pulls the answer for one name on demand from the
// caller's live indexes. [Config.Hosts] remains for control's
// DNS.ExtraRecords entries, which are few, and is consulted first.
//
// Implementations must be safe for concurrent use and cheap: the
// methods are called on the DNS query serving path. Name lookups are
// case-insensitive: the resolver passes lowercase names, but
// implementations must not rely on that.
//
// Short names ("foo") are only resolved if MagicDNS is enabled
// for the current tailnet.
type MagicDNSHosts interface {
	// LookupHost returns the IPs to answer for the node with the
	// given MagicDNS FQDN, and whether the name is known. It returns
	// all answerable IPs regardless of record type; the resolver
	// filters them by the query's type, and a known name with no IPs
	// of the query's family is "name exists, no records", not
	// NXDOMAIN.
	LookupHost(dnsname.FQDN) (ips []netip.Addr, ok bool)

	// LookupPTR returns the MagicDNS FQDN of the node that owns
	// the given Tailscale IP, and whether the IP is known.
	LookupPTR(netip.Addr) (_ dnsname.FQDN, ok bool)

	// SubdomainHost reports whether fqdn names a node with the
	// [tailcfg.NodeAttrDNSSubdomainResolve] attribute, whose
	// subdomains all resolve to the node's own addresses.
	SubdomainHost(dnsname.FQDN) bool
}

// SetMagicDNSHosts installs the live MagicDNS host source consulted
// by forward and reverse MagicDNS lookups that miss [Config.Hosts].
// It is expected to be called once, before the resolver serves
// queries.
func (r *Resolver) SetMagicDNSHosts(h MagicDNSHosts) {
	if !buildfeatures.HasDNS {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.magicHosts = h
}

// marshalLocalResponse serializes a local answer and records successfully
// marshaled authoritative NXDOMAINs so peer updates can invalidate stale OS
// negative caches. The SOA zone distinguishes authoritative negatives from
// other NXDOMAINs. This tracks names only, not positive A or AAAA answers;
// live MagicDNS host records remain the source of truth for those answers.
// If a cache check or reset occurred since generation was read, a negative
// answer returns errLocalResponseOutdated so the caller can resolve it again.
func (r *Resolver) marshalLocalResponse(name dnsname.FQDN, resp *response, generation uint64) ([]byte, error) {
	packet, err := marshalResponse(resp)
	if err == nil && resp.Header.RCode == dns.RCodeNameError && resp.SOAZone != "" {
		if !r.negativeCache.record(name, generation) {
			return nil, errLocalResponseOutdated
		}
	}
	return packet, err
}

type ForwardLinkSelector interface {
	// PickLink returns which network device should be used to query
	// the DNS server at the given IP.
	// The empty string means to use an unspecified default.
	PickLink(netip.Addr) (linkName string)
}

// New returns a new resolver.
// dialer and health must be non-nil.
func New(logf logger.Logf, linkSel ForwardLinkSelector, dialer *tsdial.Dialer, health *health.Tracker, knobs *controlknobs.Knobs) *Resolver {
	if dialer == nil {
		panic("nil Dialer")
	}
	if health == nil {
		panic("nil health")
	}
	netMon := dialer.NetMon()
	if netMon == nil {
		logf("nil netMon")
	}
	r := &Resolver{
		logf:     logger.WithPrefix(logf, "resolver: "),
		netMon:   netMon,
		closed:   make(chan struct{}),
		hostToIP: map[dnsname.FQDN][]netip.Addr{},
		ipToHost: map[netip.Addr]dnsname.FQDN{},
		dialer:   dialer,
		health:   health,
	}
	r.forwarder = newForwarder(r.logf, netMon, linkSel, dialer, health, knobs)
	return r
}

func (r *Resolver) TestOnlySetHook(hook func(Config)) { r.saveConfigForTests = hook }

// ProbeLocks acquires and releases the resolver's internal mutexes.
func (r *Resolver) ProbeLocks() {
	r.mu.Lock()
	r.mu.Unlock()

	if r.forwarder != nil {
		r.forwarder.probeLocks()
	}
}

func (r *Resolver) SetConfig(cfg Config) error {
	if !buildfeatures.HasDNS {
		return nil
	}
	if r.saveConfigForTests != nil {
		r.saveConfigForTests(cfg)
	}

	reverse := make(map[netip.Addr]dnsname.FQDN, len(cfg.Hosts))

	for host, ips := range cfg.Hosts {
		for _, ip := range ips {
			reverse[ip] = host
		}
	}

	r.forwarder.setRoutes(cfg.Routes, cfg.AcceptDNS)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.localDomains = cfg.LocalDomains
	r.hostToIP = cfg.Hosts
	r.ipToHost = reverse
	r.subdomainHosts = cfg.SubdomainHosts
	return nil
}

// CustomSchemeHandler takes a URI (retrieved from [dnstype.Resolver.Addr]) and
// returns an updated URI to use for the current query. The result is only valid
// for right now and may change over time.
type CustomSchemeHandler func(addr string) (newAddr string, err error)

// RegisterCustomScheme adds a [CustomSchemaHandler] that is called to provide
// an updated address to the forwarder when a [dnstype.Resolver.Addr] uses that
// scheme.
func (r *Resolver) RegisterCustomScheme(scheme string, h CustomSchemeHandler) error {
	return r.forwarder.RegisterCustomScheme(scheme, h)
}

// Close shuts down the resolver and ensures poll goroutines have exited.
// The Resolver cannot be used again after Close is called.
func (r *Resolver) Close() {
	if !buildfeatures.HasDNS {
		return
	}
	select {
	case <-r.closed:
		return
	default:
		// continue
	}
	close(r.closed)

	r.forwarder.Close()
}

// dnsQueryTimeout is not intended to be user-visible (the users
// DNS resolver will retry well before that), just put an upper
// bound on per-query resource usage.
const dnsQueryTimeout = 10 * time.Second

// UpstreamPolicy explicitly selects resolvers and transport for a composed DNS
// query. A nil resolver list leaves no upstream. Route reports whether an IP
// must use this resolver's netstack, including when an accepted route was lost.
// Peer API resolvers always require a route, independent of Route.
type UpstreamPolicy struct {
	Resolvers func(dnsname.FQDN) ([]*dnstype.Resolver, error)
	Route     func(netip.Addr) (bool, error)
}

func (r *Resolver) Query(ctx context.Context, bs []byte, family string, from netip.AddrPort) (*Response, error) {
	return r.QueryWithUpstreamPolicy(ctx, bs, family, from, nil)
}

// QueryWithUpstreamPolicy resolves local names normally, then forwards using
// policy when supplied. It never uses ambient resolvers with a policy.
func (r *Resolver) QueryWithUpstreamPolicy(ctx context.Context, bs []byte, family string, from netip.AddrPort, policy *UpstreamPolicy) (*Response, error) {
	if !buildfeatures.HasDNS {
		return nil, feature.ErrUnavailable
	}
	if policy != nil && (policy.Resolvers == nil || policy.Route == nil) {
		return nil, errors.New("incomplete DNS upstream policy")
	}
	metricDNSQueryLocal.Add(1)
	select {
	case <-r.closed:
		metricDNSQueryErrorClosed.Add(1)
		return nil, net.ErrClosed
	default:
	}

	out, err := r.respond(bs)
	if err == errNotOurName {
		ctx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
		defer cancel()
		if policy == nil {
			return r.forward(ctx, packet{bs, family, from})
		}
		responses := make(chan *Response, 1)
		defer close(responses)
		{
			name, _, err := nameFromQuery(bs)
			if err != nil {
				return nil, err
			}
			configured, err := policy.Resolvers(name)
			if err != nil {
				return nil, err
			}
			var upstream []resolverAndDelay
			var direct []*dnstype.Resolver
			for _, rr := range configured {
				if rr == nil {
					continue
				}
				if ipp, ok := rr.IPPort(); ok {
					tunnel, err := policy.Route(ipp.Addr())
					if err != nil || tunnel {
						// Upgrading a routed IP to a public DoH provider
						// would change its endpoint and potentially its network.
						upstream = append(upstream, resolverAndDelay{name: rr})
						continue
					}
				}
				direct = append(direct, rr)
			}
			upstream = append(upstream, resolversWithDelays(direct)...)
			r.forwarder.mu.Lock()
			schemes := r.forwarder.schemeCacheLocked()
			r.forwarder.mu.Unlock()
			upstream = applySchemes(r.logf, upstream, schemes)
			err = r.forwarder.forwardWithPolicy(ctx, packet{bs, family, from}, responses, policy, upstream)
			if err != nil {
				return nil, err
			}
			return <-responses, nil
		}
	}

	if err != nil {
		return nil, err
	}

	out = checkResponseSizeAndSetTC(out, bs, family, r.logf)
	return &Response{Bs: out}, nil
}

// QueryLocal resolves bs against only the local zone (Hosts, MagicDNSHosts,
// SubdomainHosts, and LocalDomains), without forwarding to upstream or host
// resolvers. It returns (nil, false, nil) if the query is not answered locally.
func (r *Resolver) QueryLocal(bs []byte, family string) (*Response, bool, error) {
	if !buildfeatures.HasDNS {
		return nil, false, feature.ErrUnavailable
	}
	select {
	case <-r.closed:
		return nil, false, net.ErrClosed
	default:
	}

	out, err := r.respond(bs)
	if err == errNotOurName {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out = checkResponseSizeAndSetTC(out, bs, family, r.logf)
	return &Response{Bs: out}, true, nil
}

// hostFallbackKey identifies a host-resolver fallback query for singleflighting.
// The key includes the wire query bytes after the 2-byte transaction ID so
// concurrent callers differing in QNAME casing (DNS 0x20), header flags (e.g.
// RD/CD), or EDNS options do not share a response whose question or flags would
// not match their request.
type hostFallbackKey struct {
	rawQuery string
	family   string
}

type hostFallbackResult struct {
	resp    *Response
	handled bool
}

// forward forwards a query that was not answered locally. If no configured or
// suffix route matches the queried name, it falls back to the host OS resolver.
func (r *Resolver) forward(ctx context.Context, pkt packet) (*Response, error) {
	if domain, _, err := nameFromQuery(pkt.bs); err == nil &&
		!hasRDNSBonjourPrefix(domain) &&
		!r.forwarder.hasRouteFor(domain) {
		key := hostFallbackKey{rawQuery: string(pkt.bs[2:]), family: pkt.family}
		// Clone pkt.bs before entering singleflight: if the first caller's
		// context is canceled and its buffer is reused while another caller
		// is still waiting, the singleflight goroutine must not read or
		// mutate (e.g. clampEDNSSize) the first caller's slice.
		sfPkt := pkt
		sfPkt.bs = bytes.Clone(pkt.bs)
		ch := r.hostFallbackGroup.DoChanContext(ctx, key, func(sfCtx context.Context) (hostFallbackResult, error) {
			resp, handled, err := r.fallbackToHostResolver(sfCtx, sfPkt)
			return hostFallbackResult{resp: resp, handled: handled}, err
		})
		select {
		case <-r.closed:
			return nil, net.ErrClosed
		case res := <-ch:
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if res.Val.handled {
				if res.Err != nil {
					return nil, res.Err
				}
				if res.Val.resp == nil {
					return nil, errors.New("nil host fallback response")
				}
				bs := bytes.Clone(res.Val.resp.Bs)
				if len(bs) >= 2 && len(pkt.bs) >= 2 {
					bs[0] = pkt.bs[0]
					bs[1] = pkt.bs[1]
				}
				bs = checkResponseSizeAndSetTC(bs, pkt.bs, pkt.family, r.logf)
				return &Response{Bs: bs, DoHMeta: res.Val.resp.DoHMeta}, nil
			}
		}
	}

	responses := make(chan *Response, 1)
	defer close(responses)
	if err := r.forwarder.forwardWithDestChan(ctx, pkt, responses); err != nil {
		return nil, err
	}
	return <-responses, nil
}

func isTailscaleServiceIP(ip netip.Addr) bool {
	return ip == tsaddr.TailscaleServiceIP() || ip == tsaddr.TailscaleServiceIPv6()
}

// fallbackToHostResolver resolves pkt using the host OS DNS resolver when no
// configured upstream route matches the query. It returns handled=false if no
// safe host resolver is available, allowing the caller to fall through to the
// forwarder's default SERVFAIL path.
func (r *Resolver) fallbackToHostResolver(ctx context.Context, pkt packet) (res *Response, handled bool, err error) {
	goos := cmp.Or(r.hostFallbackGOOS, runtime.GOOS)
	switch goos {
	case "windows", "android", "ios":
		resp := parseExitNodeQuery(pkt.bs)
		if resp == nil {
			return nil, false, nil
		}
		metricDNSQueryHostFallback.Add(1)
		out, err := handleExitNodeDNSQueryWithNetPkg(ctx, r.logf, r.hostNetResolver, resp)
		if err != nil {
			metricDNSQueryHostFallbackError.Add(1)
			if ctx.Err() != nil {
				return nil, true, err
			}
			sf, sfErr := servfailResponse(pkt)
			if sfErr != nil {
				return nil, true, err
			}
			return &Response{Bs: sf.bs}, true, nil
		}
		return &Response{Bs: out}, true, nil

	case "linux", "darwin", "freebsd", "openbsd", "illumos", "solaris":
		var ipps []netip.AddrPort
		var err error
		if r.hostStubResolvers != nil {
			ipps, err = r.hostStubResolvers()
		} else {
			var ips []netip.Addr
			ips, err = stubResolversForOS()
			if err == nil {
				ipps = make([]netip.AddrPort, 0, len(ips))
				for _, ip := range ips {
					if ip.IsValid() {
						ipps = append(ipps, netip.AddrPortFrom(ip, 53))
					}
				}
			}
		}
		if err != nil {
			r.logf("host resolver fallback: %v", err)
			return nil, false, nil
		}
		var dnstypeResolvers []*dnstype.Resolver
		for _, ipp := range ipps {
			if !ipp.IsValid() || isTailscaleServiceIP(ipp.Addr()) {
				continue
			}
			dnstypeResolvers = append(dnstypeResolvers, &dnstype.Resolver{
				Addr: ipp.String(),
			})
		}
		if len(dnstypeResolvers) == 0 {
			return nil, false, nil
		}
		metricDNSQueryHostFallback.Add(1)
		resolvers := resolversWithDelays(dnstypeResolvers)
		responses := make(chan *Response, 1)
		defer close(responses)
		if err := r.forwarder.forwardWithDestChanNoHealth(ctx, pkt, responses, resolvers...); err != nil {
			metricDNSQueryHostFallbackError.Add(1)
			return nil, true, err
		}
		return <-responses, true, nil

	default:
		return nil, false, nil
	}
}

// GetUpstreamResolvers returns the resolvers that would be used to resolve
// the given FQDN.
func (r *Resolver) GetUpstreamResolvers(name dnsname.FQDN) []*dnstype.Resolver {
	if !buildfeatures.HasDNS {
		return nil
	}
	return r.forwarder.GetUpstreamResolvers(name)
}

// HasConfiguredRouteFor reports whether a configured split or global (".")
// DNS route matches name. Ambient cloud-host fallback resolvers are
// excluded. See [forwarder.HasConfiguredRouteFor].
func (r *Resolver) HasConfiguredRouteFor(name dnsname.FQDN) bool {
	if !buildfeatures.HasDNS {
		return false
	}
	return r.forwarder.HasConfiguredRouteFor(name)
}

// parseExitNodeQuery parses a DNS request packet.
// It returns nil if it's malformed or lacking a question.
func parseExitNodeQuery(q []byte) *response {
	p := dnsParserPool.Get().(*dnsParser)
	defer dnsParserPool.Put(p)
	p.zeroParser()
	defer p.zeroParser()
	if err := p.parseQuery(q); err != nil {
		return nil
	}
	return p.response()
}

// HandlePeerDNSQuery handles a DNS query that arrived from a peer
// via the peerapi's DoH server. This is used when the local
// node is being an exit node or an app connector.
//
// The provided allowName callback is whether a DNS query for a name
// (as found by parsing q) is allowed.
//
// In most (all?) cases, err will be nil. A bogus DNS query q will
// still result in a response DNS packet (saying there's a failure)
// and a nil error.
// TODO: figure out if we even need an error result.
func (r *Resolver) HandlePeerDNSQuery(ctx context.Context, q []byte, from netip.AddrPort, allowName func(name string) bool) (res []byte, err error) {
	if !buildfeatures.HasDNS {
		return nil, feature.ErrUnavailable
	}
	metricDNSExitProxyQuery.Add(1)
	ch := make(chan *Response, 1)

	resp := parseExitNodeQuery(q)
	if resp == nil {
		return nil, errors.New("bad query")
	}
	name := resp.Question.Name.String()
	if !allowName(name) {
		metricDNSExitProxyErrorName.Add(1)
		resp.Header.RCode = dns.RCodeRefused
		return marshalResponse(resp)
	}

	switch runtime.GOOS {
	default:
		return nil, errors.New("unsupported exit node OS")
	case "windows", "android":
		return handleExitNodeDNSQueryWithNetPkg(ctx, r.logf, nil, resp)
	case "darwin":
		// /etc/resolv.conf is a lie and only says one upstream DNS
		// but for now that's probably good enough. Later we'll
		// want to blend in everything from scutil --dns.
		fallthrough
	case "linux", "freebsd", "openbsd", "illumos", "solaris", "ios":
		nameserver, err := stubResolverForOS()
		if err != nil {
			r.logf("stubResolverForOS: %v", err)
			metricDNSExitProxyErrorResolvConf.Add(1)
			return nil, err
		}
		// TODO: more than 1 resolver from /etc/resolv.conf?

		var resolvers []resolverAndDelay
		switch nameserver {
		case tsaddr.TailscaleServiceIP(), tsaddr.TailscaleServiceIPv6():
			// If resolv.conf says 100.100.100.100, it's coming right back to us anyway
			// so avoid the loop through the kernel and just do what we
			// would've done anyway. By not passing any resolvers, the forwarder
			// will use its default ones from our DNS config.
		case netip.Addr{}:
			// Likewise, if the platform has no resolv.conf, just use our defaults.
		default:
			resolvers = []resolverAndDelay{{
				name: &dnstype.Resolver{Addr: net.JoinHostPort(nameserver.String(), "53")},
			}}
		}

		err = r.forwarder.forwardWithDestChan(ctx, packet{q, "tcp", from}, ch, resolvers...)
		if err != nil {
			metricDNSExitProxyErrorForward.Add(1)
			return nil, err
		}
	}
	select {
	case p, ok := <-ch:
		if ok {
			return p.Bs, nil
		}
		panic("unexpected close chan")
	default:
		panic("unexpected unreadable chan")
	}
}

var debugExitNodeDNSNetPkg = envknob.RegisterBool("TS_DEBUG_EXIT_NODE_DNS_NET_PKG")

// handleExitNodeDNSQueryWithNetPkg takes a DNS query message in q and
// return a reply (for the ExitDNS DoH service) using the net package's
// native APIs.
//
// If resolver is nil, the net.Resolver zero value is used.
//
// response contains the pre-serialized response, which notably
// includes the original question and its header.
func handleExitNodeDNSQueryWithNetPkg(ctx context.Context, logf logger.Logf, resolver *net.Resolver, resp *response) (res []byte, err error) {
	if !buildfeatures.HasDNS {
		return nil, feature.ErrUnavailable
	}
	logf = logger.WithPrefix(logf, "exitNodeDNSQueryWithNetPkg: ")
	if resp.Question.Class != dns.ClassINET {
		return nil, errors.New("unsupported class")
	}

	r := resolver
	if r == nil {
		r = new(net.Resolver)
	}
	name := resp.Question.Name.String()

	handleError := func(err error) (res []byte, _ error) {
		if isGoNoSuchHostError(err) {
			if debugExitNodeDNSNetPkg() {
				logf(`converting Go "no such host" error to a NXDOMAIN: %v`, err)
			}
			resp.Header.RCode = dns.RCodeNameError
			return marshalResponse(resp)
		}

		if debugExitNodeDNSNetPkg() {
			logf("returning error: %v", err)
		}
		// TODO: map other errors to RCodeServerFailure?
		// Or I guess our caller should do that?
		return nil, err
	}

	resp.Header.RCode = dns.RCodeSuccess // unless changed below

	switch resp.Question.Type {
	case dns.TypeA, dns.TypeAAAA:
		network := "ip4"
		if resp.Question.Type == dns.TypeAAAA {
			network = "ip6"
		}
		if debugExitNodeDNSNetPkg() {
			logf("resolving %s %q", network, name)
		}
		ips, err := r.LookupIP(ctx, network, name)
		if err != nil {
			return handleError(err)
		}
		for _, stdIP := range ips {
			if ip, ok := netip.AddrFromSlice(stdIP); ok {
				resp.IPs = append(resp.IPs, ip.Unmap())
			}
		}
	case dns.TypeTXT:
		if debugExitNodeDNSNetPkg() {
			logf("resolving TXT %q", name)
		}
		strs, err := r.LookupTXT(ctx, name)
		if err != nil {
			return handleError(err)
		}
		resp.TXT = strs
	case dns.TypePTR:
		ipStr, ok := unARPA(name)
		if !ok {
			// TODO: is this RCodeFormatError?
			return nil, errors.New("bogus PTR name")
		}
		if debugExitNodeDNSNetPkg() {
			logf("resolving PTR %q", ipStr)
		}
		addrs, err := r.LookupAddr(ctx, ipStr)
		if err != nil {
			return handleError(err)
		}
		if len(addrs) > 0 {
			resp.Name, _ = dnsname.ToFQDN(addrs[0])
		}
	case dns.TypeCNAME:
		if debugExitNodeDNSNetPkg() {
			logf("resolving CNAME %q", name)
		}
		cname, err := r.LookupCNAME(ctx, name)
		if err != nil {
			return handleError(err)
		}
		resp.CNAME = cname
	case dns.TypeSRV:
		if debugExitNodeDNSNetPkg() {
			logf("resolving SRV %q", name)
		}
		// Thanks, Go: "To accommodate services publishing SRV
		// records under non-standard names, if both service
		// and proto are empty strings, LookupSRV looks up
		// name directly."
		_, srvs, err := r.LookupSRV(ctx, "", "", name)
		if err != nil {
			return handleError(err)
		}
		resp.SRVs = srvs
	case dns.TypeNS:
		if debugExitNodeDNSNetPkg() {
			logf("resolving NS %q", name)
		}
		nss, err := r.LookupNS(ctx, name)
		if err != nil {
			return handleError(err)
		}
		resp.NSs = nss
	default:
		return nil, fmt.Errorf("unsupported record type %v", resp.Question.Type)
	}
	return marshalResponse(resp)
}

func isGoNoSuchHostError(err error) bool {
	if de, ok := err.(*net.DNSError); ok {
		return de.IsNotFound
	}
	return false
}

type resolvConfCache struct {
	mod  time.Time
	size int64
	ips  []netip.Addr
	// TODO: inode/dev?
}

// resolvConfCacheValue contains the most recent stat metadata and parsed
// version of /etc/resolv.conf.
var resolvConfCacheValue syncs.AtomicValue[resolvConfCache]

var errEmptyResolvConf = errors.New("resolv.conf has no nameservers")

// stubResolversForOS returns the IP addresses of all nameservers in
// /etc/resolv.conf. Callers must not mutate the returned slice.
//
// It may return (nil, nil) to mean that the platform has no resolv.conf.
func stubResolversForOS() ([]netip.Addr, error) {
	if runtime.GOOS == "ios" {
		return nil, nil // no resolv.conf on iOS
	}
	fi, err := os.Stat(resolvconffile.Path)
	if err != nil {
		return nil, err
	}
	cur := resolvConfCache{
		mod:  fi.ModTime(),
		size: fi.Size(),
	}
	if c, ok := resolvConfCacheValue.LoadOk(); ok && c.mod.Equal(cur.mod) && c.size == cur.size {
		return c.ips, nil
	}
	conf, err := resolvconffile.ParseFile(resolvconffile.Path)
	if err != nil {
		return nil, err
	}
	if len(conf.Nameservers) == 0 {
		return nil, errEmptyResolvConf
	}
	cur.ips = conf.Nameservers
	resolvConfCacheValue.Store(cur)
	return cur.ips, nil
}

// stubResolverForOS returns the IP address of the first nameserver in
// /etc/resolv.conf.
//
// It may also return the netip.Addr zero value and a nil error to mean
// that the platform has no resolv.conf.
func stubResolverForOS() (ip netip.Addr, err error) {
	ips, err := stubResolversForOS()
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, err
	}
	return ips[0], nil
}

// resolveLocal returns an IP for the given domain, if domain is in
// the local hosts map and has an IP corresponding to the requested
// typ (A, AAAA, ALL).
// Returns dns.RCodeRefused to indicate that the local map is not
// authoritative for domain.
func (r *Resolver) resolveLocal(domain dnsname.FQDN, typ dns.Type) (netip.Addr, dns.RCode) {
	metricDNSResolveLocal.Add(1)
	// Reject .onion domains per RFC 7686.
	if dnsname.HasSuffix(domain.WithoutTrailingDot(), ".onion") {
		metricDNSResolveLocalErrorOnion.Add(1)
		return netip.Addr{}, dns.RCodeNameError
	}

	// We return a symbolic domain if someone does a reverse lookup on the
	// DNS endpoint. To round out this special case, we also do the inverse
	// (returning the endpoint IP if someone looks up the symbolic domain).
	if domain == dnsSymbolicFQDN {
		switch typ {
		case dns.TypeA:
			return tsaddr.TailscaleServiceIP(), dns.RCodeSuccess
		case dns.TypeAAAA:
			return tsaddr.TailscaleServiceIPv6(), dns.RCodeSuccess
		}
	}
	// Special-case: 4via6 DNS names.
	if ip, ok := r.resolveViaDomain(domain, typ); ok {
		return ip, dns.RCodeSuccess
	}

	r.mu.Lock()
	hosts := r.hostToIP
	localDomains := r.localDomains
	subdomainHosts := r.subdomainHosts
	magicHosts := r.magicHosts
	r.mu.Unlock()

	addrs, found := hosts[domain]
	if !found && magicHosts != nil {
		addrs, found = magicHosts.LookupHost(domain)
	}
	if !found {
		for parent := domain.Parent(); parent != ""; parent = parent.Parent() {
			if subdomainHosts.Contains(parent) {
				addrs, found = hosts[parent]
				break
			}
			if magicHosts != nil && magicHosts.SubdomainHost(parent) {
				addrs, found = magicHosts.LookupHost(parent)
				break
			}
		}
	}
	if !found {
		for _, suffix := range localDomains {
			if suffix.Contains(domain) {
				// We are authoritative for the queried domain.
				metricDNSResolveLocalErrorMissing.Add(1)
				return netip.Addr{}, dns.RCodeNameError
			}
		}
		// Not authoritative, signal that forwarding is advisable.
		metricDNSResolveLocalErrorRefused.Add(1)
		return netip.Addr{}, dns.RCodeRefused
	}

	// Refactoring note: this must happen after we check suffixes,
	// otherwise we will respond with NOTIMP to requests that should be forwarded.
	//
	// DNS semantics subtlety: when a DNS name exists, but no records
	// are available for the requested record type, we must return
	// RCodeSuccess with no data, not NXDOMAIN.
	switch typ {
	case dns.TypeA:
		for _, ip := range addrs {
			if ip.Is4() {
				metricDNSResolveLocalOKA.Add(1)
				return ip, dns.RCodeSuccess
			}
		}
		metricDNSResolveLocalNoA.Add(1)
		return netip.Addr{}, dns.RCodeSuccess
	case dns.TypeAAAA:
		for _, ip := range addrs {
			if ip.Is6() {
				metricDNSResolveLocalOKAAAA.Add(1)
				return ip, dns.RCodeSuccess
			}
		}
		metricDNSResolveLocalNoAAAA.Add(1)
		return netip.Addr{}, dns.RCodeSuccess
	case dns.TypeALL:
		// Answer with whatever we've got.
		// It could be IPv4, IPv6, or a zero addr.
		// TODO: Return all available resolutions (A and AAAA, if we have them).
		if len(addrs) == 0 {
			metricDNSResolveLocalNoAll.Add(1)
			return netip.Addr{}, dns.RCodeSuccess
		}
		metricDNSResolveLocalOKAll.Add(1)
		return addrs[0], dns.RCodeSuccess

	// Leave some record types explicitly unimplemented.
	// These types relate to recursive resolution or special
	// DNS semantics and might be implemented in the future.
	case dns.TypeNS, dns.TypeSOA, dns.TypeAXFR, dns.TypeHINFO:
		metricDNSResolveNotImplType.Add(1)
		return netip.Addr{}, dns.RCodeNotImplemented

	// For everything except for the few types above that are explicitly not implemented, return no records.
	// This is what other DNS systems do: always return NOERROR
	// without any records whenever the requested record type is unknown.
	// You can try this with:
	//   dig -t TYPE9824 example.com
	// and note that NOERROR is returned, despite that record type being made up.
	default:
		metricDNSResolveNoRecordType.Add(1)
		// The name exists, but no records exist of the requested type.
		return netip.Addr{}, dns.RCodeSuccess
	}
}

// resolveViaDomain synthesizes an IP address for quad-A DNS requests of the form
// `<IPv4-address-with-hypens-instead-of-dots>-via-<siteid>[.*]`.
// For example: "192-168-1-2-via-7" or "192-168-1-2-via-7.foo.ts.net."
//
// This exists as a convenient mapping into Tailscales 'Via Range'.
//
// It returns a zero netip.Addr and true to indicate a successful response with
// an empty answers section if the specified domain is a valid Tailscale 4via6
// domain, but the request type is neither quad-A nor ALL.
func (r *Resolver) resolveViaDomain(dnsName dnsname.FQDN, typ dns.Type) (netip.Addr, bool) {
	fqdn := string(dnsName.WithoutTrailingDot())
	switch typ {
	case dns.TypeA, dns.TypeAAAA, dns.TypeALL:
		// For Type A requests, we should return a successful response
		// with an empty answer section rather than an NXDomain
		// if the specified domain is a valid Tailscale 4via6 domain.
		//
		// Therefore, we should continue and parse the domain name first
		// before deciding whether to return an IPv6 address,
		// a zero (invalid) netip.Addr and true to indicate a successful empty response,
		// or a zero netip.Addr and false to indicate that it is not a Tailscale 4via6 domain.
	default:
		return netip.Addr{}, false
	}
	if len(fqdn) < len("0-0-0-0-via-0") {
		return netip.Addr{}, false // too short to be valid
	}

	if !strings.Contains(fqdn, "-via-") {
		return netip.Addr{}, false // not a 4via6 domain
	}
	firstLabel, domain, _ := strings.Cut(fqdn, ".") // "192-168-1-2-via-7"
	if !(domain == "" || dnsname.HasSuffix(domain, "ts.net") || dnsname.HasSuffix(domain, "tailscale.net")) {
		return netip.Addr{}, false
	}
	v4hyphens, suffix, ok := strings.Cut(firstLabel, "-via-")
	if !ok {
		return netip.Addr{}, false
	}
	siteID := suffix
	ip4Str := strings.ReplaceAll(v4hyphens, "-", ".")

	ip4, err := netip.ParseAddr(ip4Str)
	if err != nil {
		return netip.Addr{}, false // badly formed, don't respond
	}

	prefix, err := strconv.ParseUint(siteID, 0, 32)
	if err != nil {
		return netip.Addr{}, false // badly formed, don't respond
	}

	if typ == dns.TypeA {
		return netip.Addr{}, true // the name exists, but cannot be resolved to an IPv4 address
	}

	// MapVia will never error when given an IPv4 netip.Prefix.
	out, _ := tsaddr.MapVia(uint32(prefix), netip.PrefixFrom(ip4, ip4.BitLen()))
	return out.Addr(), true
}

// resolveReverse returns the unique domain name that maps to the given address.
func (r *Resolver) resolveLocalReverse(name dnsname.FQDN) (dnsname.FQDN, dns.RCode) {
	var ip netip.Addr
	var ok bool
	switch {
	case strings.HasSuffix(name.WithTrailingDot(), rdnsv4Suffix):
		ip, ok = rdnsNameToIPv4(name)
	case strings.HasSuffix(name.WithTrailingDot(), rdnsv6Suffix):
		ip, ok = rdnsNameToIPv6(name)
	}
	if !ok {
		// This isn't a well-formed in-addr.arpa or ip6.arpa name, but
		// who knows what upstreams might do, try kicking it up to
		// them. We definitely won't handle it.
		return "", dns.RCodeRefused
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// If the requested IP is part of the IPv6 4-to-6 range, it might
	// correspond to an IPv4 address (assuming IPv4 is enabled).
	if ip4, ok := tsaddr.Tailscale6to4(ip); ok {
		fqdn, code := r.fqdnForIPLocked(ip4, name)
		if code == dns.RCodeSuccess {
			return fqdn, code
		}
	}
	return r.fqdnForIPLocked(ip, name)
}

// r.mu must be held.
func (r *Resolver) fqdnForIPLocked(ip netip.Addr, name dnsname.FQDN) (dnsname.FQDN, dns.RCode) {
	// If someone curiously does a reverse lookup on the DNS IP, we
	// return a domain that helps indicate that Tailscale is using
	// this IP for a special purpose and it is not a node on their
	// tailnet.
	if ip == tsaddr.TailscaleServiceIP() || ip == tsaddr.TailscaleServiceIPv6() {
		return dnsSymbolicFQDN, dns.RCodeSuccess
	}

	ret, ok := r.ipToHost[ip]
	if !ok && r.magicHosts != nil {
		ret, ok = r.magicHosts.LookupPTR(ip)
	}
	if !ok {
		for _, suffix := range r.localDomains {
			if suffix.Contains(name) {
				// We are authoritative for this chunk of IP space.
				return "", dns.RCodeNameError
			}
		}
		// Not authoritative, signal that forwarding is advisable.
		return "", dns.RCodeRefused
	}
	return ret, dns.RCodeSuccess
}

type response struct {
	Header   dns.Header
	Question dns.Question

	// Name is the response to a PTR query.
	Name dnsname.FQDN

	// IP and IPs are the responses to an A, AAAA, or ALL query.
	// Either/both/neither can be populated.
	IP  netip.Addr
	IPs []netip.Addr

	// TXT is the response to a TXT query.
	// Each one is its own RR with one string.
	TXT []string

	// CNAME is the response to a CNAME query.
	CNAME string

	// SRVs are the responses to a SRV query.
	SRVs []*net.SRV

	// NSs are the responses to an NS query.
	NSs []*net.NS

	// SOAZone, if non-empty, is the zone we're authoritative for
	// that contains Question's name. marshalResponse attaches its
	// SOA record to the authority section so that resolvers bound
	// their negative caching to negativeTTL, per RFC 2308. It must
	// only be set on negative responses: NXDOMAIN, or success with
	// no records of the queried type.
	SOAZone dnsname.FQDN
}

var dnsParserPool = &sync.Pool{
	New: func() any {
		return new(dnsParser)
	},
}

// dnsParser parses DNS queries using x/net/dns/dnsmessage.
// These structs are pooled with dnsParserPool.
type dnsParser struct {
	Header   dns.Header
	Question dns.Question

	parser dns.Parser
}

func (p *dnsParser) response() *response {
	return &response{Header: p.Header, Question: p.Question}
}

// zeroParser clears parser so it doesn't retain its most recently
// parsed DNS query's []byte while it's sitting in a sync.Pool.
// It's not useful to keep anyway: the next Start will do the same.
func (p *dnsParser) zeroParser() { p.parser = dns.Parser{} }

// parseQuery parses the query in given packet into p.Header and
// p.Question.
func (p *dnsParser) parseQuery(query []byte) error {
	defer p.zeroParser()
	p.zeroParser()
	var err error
	p.Header, err = p.parser.Start(query)
	if err != nil {
		return err
	}
	if p.Header.Response {
		return errNotQuery
	}
	p.Question, err = p.parser.Question()
	return err
}

// marshalARecord serializes an A record into an active builder.
// The caller may continue using the builder following the call.
func marshalARecord(name dns.Name, ip netip.Addr, builder *dns.Builder) error {
	var answer dns.AResource

	answerHeader := dns.ResourceHeader{
		Name:  name,
		Type:  dns.TypeA,
		Class: dns.ClassINET,
		TTL:   uint32(defaultTTL / time.Second),
	}
	ipbytes := ip.As4()
	copy(answer.A[:], ipbytes[:])
	return builder.AResource(answerHeader, answer)
}

// marshalAAAARecord serializes an AAAA record into an active builder.
// The caller may continue using the builder following the call.
func marshalAAAARecord(name dns.Name, ip netip.Addr, builder *dns.Builder) error {
	var answer dns.AAAAResource

	answerHeader := dns.ResourceHeader{
		Name:  name,
		Type:  dns.TypeAAAA,
		Class: dns.ClassINET,
		TTL:   uint32(defaultTTL / time.Second),
	}
	ipbytes := ip.As16()
	copy(answer.AAAA[:], ipbytes[:])
	return builder.AAAAResource(answerHeader, answer)
}

func marshalIP(name dns.Name, ip netip.Addr, builder *dns.Builder) error {
	if ip.Is4() {
		return marshalARecord(name, ip, builder)
	}
	if ip.Is6() {
		return marshalAAAARecord(name, ip, builder)
	}
	return nil
}

// marshalPTRRecord serializes a PTR record into an active builder.
// The caller may continue using the builder following the call.
func marshalPTRRecord(queryName dns.Name, name dnsname.FQDN, builder *dns.Builder) error {
	var answer dns.PTRResource
	var err error

	answerHeader := dns.ResourceHeader{
		Name:  queryName,
		Type:  dns.TypePTR,
		Class: dns.ClassINET,
		TTL:   uint32(defaultTTL / time.Second),
	}
	answer.PTR, err = dns.NewName(name.WithTrailingDot())
	if err != nil {
		return err
	}
	return builder.PTRResource(answerHeader, answer)
}

func marshalTXT(queryName dns.Name, txts []string, builder *dns.Builder) error {
	for _, txt := range txts {
		if err := builder.TXTResource(dns.ResourceHeader{
			Name:  queryName,
			Type:  dns.TypeTXT,
			Class: dns.ClassINET,
			TTL:   uint32(defaultTTL / time.Second),
		}, dns.TXTResource{
			TXT: []string{txt},
		}); err != nil {
			return err
		}
	}
	return nil
}

func marshalCNAME(queryName dns.Name, cname string, builder *dns.Builder) error {
	if cname == "" {
		return nil
	}
	name, err := dns.NewName(cname)
	if err != nil {
		return err
	}
	return builder.CNAMEResource(dns.ResourceHeader{
		Name:  queryName,
		Type:  dns.TypeCNAME,
		Class: dns.ClassINET,
		TTL:   uint32(defaultTTL / time.Second),
	}, dns.CNAMEResource{
		CNAME: name,
	})
}

func marshalNS(queryName dns.Name, nss []*net.NS, builder *dns.Builder) error {
	for _, ns := range nss {
		name, err := dns.NewName(ns.Host)
		if err != nil {
			return err
		}
		err = builder.NSResource(dns.ResourceHeader{
			Name:  queryName,
			Type:  dns.TypeNS,
			Class: dns.ClassINET,
			TTL:   uint32(defaultTTL / time.Second),
		}, dns.NSResource{NS: name})
		if err != nil {
			return err
		}
	}
	return nil
}

func marshalSRV(queryName dns.Name, srvs []*net.SRV, builder *dns.Builder) error {
	for _, s := range srvs {
		srvName, err := dns.NewName(s.Target)
		if err != nil {
			return err
		}
		err = builder.SRVResource(dns.ResourceHeader{
			Name:  queryName,
			Type:  dns.TypeSRV,
			Class: dns.ClassINET,
			TTL:   uint32(defaultTTL / time.Second),
		}, dns.SRVResource{
			Target:   srvName,
			Priority: s.Priority,
			Port:     s.Port,
			Weight:   s.Weight,
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// marshalSOA serializes zone's SOA record into the authority section
// of an active builder, which must have had StartAuthorities called.
// Its only purpose is communicating negativeTTL to caching resolvers
// (RFC 2308), so all fields other than the TTLs are placeholders.
func marshalSOA(zone dnsname.FQDN, builder *dns.Builder) error {
	name, err := dns.NewName(zone.WithTrailingDot())
	if err != nil {
		return err
	}
	return builder.SOAResource(dns.ResourceHeader{
		Name:  name,
		Type:  dns.TypeSOA,
		Class: dns.ClassINET,
		TTL:   uint32(negativeTTL / time.Second),
	}, dns.SOAResource{
		NS:   name,
		MBox: name,
		// A serial should only change when the zone data does,
		// but nothing consumes ours (no secondaries, no zone
		// transfers), and the current time is at least monotonic
		// and cheap. Unix seconds fit in the uint32 until 2106.
		Serial:  uint32(timeNow().Unix()),
		Refresh: uint32(negativeTTL / time.Second),
		Retry:   uint32(negativeTTL / time.Second),
		Expire:  uint32(negativeTTL / time.Second),
		MinTTL:  uint32(negativeTTL / time.Second),
	})
}

// marshalResponse serializes the DNS response into a new buffer.
func marshalResponse(resp *response) ([]byte, error) {
	resp.Header.Response = true
	resp.Header.Authoritative = true
	if resp.Header.RecursionDesired {
		resp.Header.RecursionAvailable = true
	}

	builder := dns.NewBuilder(nil, resp.Header)

	// TODO(bradfitz): I'm not sure why this wasn't enabled
	// before, but for now (2021-12-09) enable it at least when
	// there's more than 1 record (which was never the case
	// before), where it really helps.
	if len(resp.IPs) > 1 {
		builder.EnableCompression()
	}

	isSuccess := resp.Header.RCode == dns.RCodeSuccess

	if resp.Question.Type != 0 || isSuccess {
		err := builder.StartQuestions()
		if err != nil {
			return nil, err
		}

		err = builder.Question(resp.Question)
		if err != nil {
			return nil, err
		}
	}

	// Only successful responses contain answers.
	if !isSuccess {
		if resp.SOAZone != "" {
			if err := builder.StartAuthorities(); err != nil {
				return nil, err
			}
			if err := marshalSOA(resp.SOAZone, &builder); err != nil {
				return nil, err
			}
		}
		return builder.Finish()
	}

	err := builder.StartAnswers()
	if err != nil {
		return nil, err
	}

	switch resp.Question.Type {
	case dns.TypeA, dns.TypeAAAA, dns.TypeALL:
		if err := marshalIP(resp.Question.Name, resp.IP, &builder); err != nil {
			return nil, err
		}
		for _, ip := range resp.IPs {
			if err := marshalIP(resp.Question.Name, ip, &builder); err != nil {
				return nil, err
			}
		}
	case dns.TypePTR:
		err = marshalPTRRecord(resp.Question.Name, resp.Name, &builder)
	case dns.TypeTXT:
		err = marshalTXT(resp.Question.Name, resp.TXT, &builder)
	case dns.TypeCNAME:
		err = marshalCNAME(resp.Question.Name, resp.CNAME, &builder)
	case dns.TypeSRV:
		err = marshalSRV(resp.Question.Name, resp.SRVs, &builder)
	case dns.TypeNS:
		err = marshalNS(resp.Question.Name, resp.NSs, &builder)
	}
	if err != nil {
		return nil, err
	}

	if resp.SOAZone != "" {
		if err := builder.StartAuthorities(); err != nil {
			return nil, err
		}
		if err := marshalSOA(resp.SOAZone, &builder); err != nil {
			return nil, err
		}
	}

	return builder.Finish()
}

const (
	rdnsv4Suffix = ".in-addr.arpa."
	rdnsv6Suffix = ".ip6.arpa."
)

// hasRDNSBonjourPrefix reports whether name has a Bonjour Service Prefix..
//
// https://tools.ietf.org/html/rfc6763 lists
// "five special RR names" for Bonjour service discovery:
//
//	 b._dns-sd._udp.<domain>.
//	db._dns-sd._udp.<domain>.
//	 r._dns-sd._udp.<domain>.
//	dr._dns-sd._udp.<domain>.
//	lb._dns-sd._udp.<domain>.
func hasRDNSBonjourPrefix(name dnsname.FQDN) bool {
	s := name.WithTrailingDot()
	base, rest, ok := strings.Cut(s, ".")
	if !ok {
		return false // shouldn't happen
	}
	switch base {
	case "b", "db", "r", "dr", "lb":
	default:
		return false
	}

	return strings.HasPrefix(rest, "_dns-sd._udp.")
}

// rawNameToLower converts a raw DNS name to a string, lowercasing it.
func rawNameToLower(name []byte) string {
	var sb strings.Builder
	sb.Grow(len(name))

	for _, b := range name {
		if 'A' <= b && b <= 'Z' {
			b = b - 'A' + 'a'
		}
		sb.WriteByte(b)
	}

	return sb.String()
}

// ptrNameToIPv4 transforms a PTR name representing an IPv4 address to said address.
// Such names are IPv4 labels in reverse order followed by .in-addr.arpa.
// For example,
//
//	4.3.2.1.in-addr.arpa
//
// is transformed to
//
//	1.2.3.4
func rdnsNameToIPv4(name dnsname.FQDN) (ip netip.Addr, ok bool) {
	s := strings.TrimSuffix(name.WithTrailingDot(), rdnsv4Suffix)
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	if !ip.Is4() {
		return netip.Addr{}, false
	}
	b := ip.As4()
	return netaddr.IPv4(b[3], b[2], b[1], b[0]), true
}

// ptrNameToIPv6 transforms a PTR name representing an IPv6 address to said address.
// Such names are dot-separated nibbles in reverse order followed by .ip6.arpa.
// For example,
//
//	b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.
//
// is transformed to
//
//	2001:db8::567:89ab
func rdnsNameToIPv6(name dnsname.FQDN) (ip netip.Addr, ok bool) {
	var b [32]byte
	var ipb [16]byte

	s := strings.TrimSuffix(name.WithTrailingDot(), rdnsv6Suffix)
	// 32 nibbles and 31 dots between them.
	if len(s) != 63 {
		return netip.Addr{}, false
	}

	// Dots and hex digits alternate.
	prevDot := true
	// i ranges over name backward; j ranges over b forward.
	for i, j := len(s)-1, 0; i >= 0; i-- {
		thisDot := (s[i] == '.')
		if prevDot == thisDot {
			return netip.Addr{}, false
		}
		prevDot = thisDot

		if !thisDot {
			// This is safe assuming alternation.
			// We do not check that non-dots are hex digits: hex.Decode below will do that.
			b[j] = s[i]
			j++
		}
	}

	_, err := hex.Decode(ipb[:], b[:])
	if err != nil {
		return netip.Addr{}, false
	}

	return netip.AddrFrom16(ipb), true
}

// respondReverse returns a DNS response to a PTR query.
// It is assumed that resp.Question is populated by respond before this is called.
// authoritativeZoneFor returns the zone from the configured local
// domains that contains name, or "" if none does.
func (r *Resolver) authoritativeZoneFor(name dnsname.FQDN) dnsname.FQDN {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, suffix := range r.localDomains {
		if suffix.Contains(name) {
			return suffix
		}
	}
	return ""
}

func (r *Resolver) respondReverse(query []byte, name dnsname.FQDN, resp *response, generation uint64) ([]byte, error) {
	if hasRDNSBonjourPrefix(name) {
		metricDNSReverseMissBonjour.Add(1)
		return nil, errNotOurName
	}

	resp.Name, resp.Header.RCode = r.resolveLocalReverse(name)
	if resp.Header.RCode == dns.RCodeRefused {
		metricDNSReverseMissOther.Add(1)
		return nil, errNotOurName
	}
	if resp.Header.RCode == dns.RCodeNameError {
		resp.SOAZone = r.authoritativeZoneFor(name)
	}

	metricDNSMagicDNSSuccessReverse.Add(1)
	return r.marshalLocalResponse(name, resp, generation)
}

// respond returns a DNS response to query if it can be resolved locally.
// Otherwise, it returns errNotOurName.
func (r *Resolver) respond(query []byte) ([]byte, error) {
	for {
		packet, err := r.respondOnce(query)
		if err != errLocalResponseOutdated {
			return packet, err
		}
		// A peer update checked the negative history while this query was
		// resolving. Retry so we don't return an NXDOMAIN it could not see.
	}
}

func (r *Resolver) respondOnce(query []byte) ([]byte, error) {
	if !buildfeatures.HasDNS {
		return nil, feature.ErrUnavailable
	}
	parser := dnsParserPool.Get().(*dnsParser)
	defer dnsParserPool.Put(parser)

	// ParseQuery is sufficiently fast to run on every DNS packet.
	// This is considerably simpler than extracting the name by hand
	// to shave off microseconds in case of delegation.
	err := parser.parseQuery(query)
	// We will not return this error: it is the sender's fault.
	if err != nil {
		if errors.Is(err, dns.ErrSectionDone) {
			metricDNSErrorParseNoQ.Add(1)
			r.logf("parseQuery(%02x): no DNS questions", query)
		} else {
			metricDNSErrorParseQuery.Add(1)
			r.logf("parseQuery(%02x): %v", query, err)
		}
		resp := parser.response()
		resp.Header.RCode = dns.RCodeFormatError
		return marshalResponse(resp)
	}
	rawName := parser.Question.Name.Data[:parser.Question.Name.Length]
	name, err := dnsname.ToFQDN(rawNameToLower(rawName))
	if err != nil {
		metricDNSErrorNotFQDN.Add(1)
		// DNS packet unexpectedly contains an invalid FQDN.
		resp := parser.response()
		resp.Header.RCode = dns.RCodeFormatError
		return marshalResponse(resp)
	}

	generation := r.negativeCache.queryGeneration()
	// Always try to handle reverse lookups; delegate inside when not found.
	// This way, queries for existent nodes do not leak,
	// but we behave gracefully if non-Tailscale nodes exist in CGNATRange.
	if parser.Question.Type == dns.TypePTR {
		return r.respondReverse(query, name, parser.response(), generation)
	}

	ip, rcode := r.resolveLocal(name, parser.Question.Type)
	if rcode == dns.RCodeRefused {
		return nil, errNotOurName // sentinel error return value: it requests forwarding
	}

	resp := parser.response()
	resp.Header.RCode = rcode
	resp.IP = ip
	switch {
	case rcode == dns.RCodeNameError:
		resp.SOAZone = r.authoritativeZoneFor(name)
	case rcode == dns.RCodeSuccess && !ip.IsValid():
		switch parser.Question.Type {
		case dns.TypeA, dns.TypeAAAA, dns.TypeALL:
			// The name exists but has no records of the queried
			// type (e.g. an AAAA query for an IPv4-only node).
			resp.SOAZone = r.authoritativeZoneFor(name)
		}
	}
	metricDNSMagicDNSSuccessName.Add(1)
	return r.marshalLocalResponse(name, resp, generation)
}

// unARPA maps from "4.4.8.8.in-addr.arpa." to "8.8.4.4", etc.
func unARPA(a string) (ipStr string, ok bool) {
	const suf4 = ".in-addr.arpa."
	if s, ok := strings.CutSuffix(a, suf4); ok {
		// Parse and reverse octets.
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() {
			return "", false
		}
		a4 := ip.As4()
		return netaddr.IPv4(a4[3], a4[2], a4[1], a4[0]).String(), true
	}
	const suf6 = ".ip6.arpa."
	if len(a) == len("e.0.0.2.0.0.0.0.0.0.0.0.0.0.0.0.b.0.8.0.a.0.0.4.0.b.8.f.7.0.6.2.ip6.arpa.") &&
		strings.HasSuffix(a, suf6) {
		var hx [32]byte
		var a16 [16]byte
		for i := range hx {
			hx[31-i] = a[i*2]
			if a[i*2+1] != '.' {
				return "", false
			}
		}
		hex.Decode(a16[:], hx[:])
		return netip.AddrFrom16(a16).Unmap().String(), true
	}
	return "", false

}

var (
	metricDNSQueryLocal             = clientmetric.NewCounter("dns_query_local")
	metricDNSQueryErrorClosed       = clientmetric.NewCounter("dns_query_local_error_closed")
	metricDNSQueryHostFallback      = clientmetric.NewCounter("dns_query_host_fallback")
	metricDNSQueryHostFallbackError = clientmetric.NewCounter("dns_query_host_fallback_error")

	metricDNSErrorParseNoQ   = clientmetric.NewCounter("dns_query_respond_error_no_question")
	metricDNSErrorParseQuery = clientmetric.NewCounter("dns_query_respond_error_parse")
	metricDNSErrorNotFQDN    = clientmetric.NewCounter("dns_query_respond_error_not_fqdn")

	metricDNSMagicDNSSuccessName    = clientmetric.NewCounter("dns_query_magic_success_name")
	metricDNSMagicDNSSuccessReverse = clientmetric.NewCounter("dns_query_magic_success_reverse")

	metricDNSExitProxyQuery           = clientmetric.NewCounter("dns_exit_node_query")
	metricDNSExitProxyErrorName       = clientmetric.NewCounter("dns_exit_node_error_name")
	metricDNSExitProxyErrorForward    = clientmetric.NewCounter("dns_exit_node_error_forward")
	metricDNSExitProxyErrorResolvConf = clientmetric.NewCounter("dns_exit_node_error_resolvconf")

	metricDNSFwd                     = clientmetric.NewCounter("dns_query_fwd")
	metricDNSFwdDropBonjour          = clientmetric.NewCounter("dns_query_fwd_drop_bonjour")
	metricDNSFwdErrorName            = clientmetric.NewCounter("dns_query_fwd_error_name")
	metricDNSFwdErrorNoUpstream      = clientmetric.NewCounter("dns_query_fwd_error_no_upstream")
	metricDNSFwdSuccess              = clientmetric.NewCounter("dns_query_fwd_success")
	metricDNSFwdErrorContext         = clientmetric.NewCounter("dns_query_fwd_error_context")
	metricDNSFwdErrorContextGotError = clientmetric.NewCounter("dns_query_fwd_error_context_got_error")

	metricDNSFwdErrorType = clientmetric.NewCounter("dns_query_fwd_error_type")
	metricDNSFwdTruncated = clientmetric.NewCounter("dns_query_fwd_truncated")

	metricDNSFwdUDP             = clientmetric.NewCounter("dns_query_fwd_udp")       // on entry
	metricDNSFwdUDPWrote        = clientmetric.NewCounter("dns_query_fwd_udp_wrote") // sent UDP packet
	metricDNSFwdUDPDropSrc      = clientmetric.NewCounter("dns_query_fwd_udp_drop_src")
	metricDNSFwdUDPErrorWrite   = clientmetric.NewCounter("dns_query_fwd_udp_error_write")
	metricDNSFwdUDPErrorServer  = clientmetric.NewCounter("dns_query_fwd_udp_error_server")
	metricDNSFwdUDPErrorRefused = clientmetric.NewCounter("dns_query_fwd_udp_error_refused")
	metricDNSFwdUDPErrorTxID    = clientmetric.NewCounter("dns_query_fwd_udp_error_txid")
	metricDNSFwdUDPErrorRead    = clientmetric.NewCounter("dns_query_fwd_udp_error_read")
	metricDNSFwdUDPSuccess      = clientmetric.NewCounter("dns_query_fwd_udp_success")

	// metricDNSFwdUDPReadCtxDone counts reads that ended because the query
	// ended, either by losing a race or by running out its deadline. Those
	// reads used to be counted as upstream read failures. Counting them here
	// instead keeps them visible without blaming the upstream.
	metricDNSFwdUDPReadCtxDone = clientmetric.NewCounter("dns_query_fwd_udp_read_ctx_done")

	metricDNSFwdTCP             = clientmetric.NewCounter("dns_query_fwd_tcp")       // on entry
	metricDNSFwdTCPWrote        = clientmetric.NewCounter("dns_query_fwd_tcp_wrote") // sent TCP packet
	metricDNSFwdTCPErrorWrite   = clientmetric.NewCounter("dns_query_fwd_tcp_error_write")
	metricDNSFwdTCPErrorServer  = clientmetric.NewCounter("dns_query_fwd_tcp_error_server")
	metricDNSFwdTCPErrorRefused = clientmetric.NewCounter("dns_query_fwd_tcp_error_refused")
	metricDNSFwdTCPErrorTxID    = clientmetric.NewCounter("dns_query_fwd_tcp_error_txid")
	metricDNSFwdTCPErrorRead    = clientmetric.NewCounter("dns_query_fwd_tcp_error_read")
	metricDNSFwdTCPSuccess      = clientmetric.NewCounter("dns_query_fwd_tcp_success")

	metricDNSFwdDoH               = clientmetric.NewCounter("dns_query_fwd_doh")
	metricDNSFwdDoHErrorStatus    = clientmetric.NewCounter("dns_query_fwd_doh_error_status")
	metricDNSFwdDoHErrorCT        = clientmetric.NewCounter("dns_query_fwd_doh_error_content_type")
	metricDNSFwdDoHErrorTransport = clientmetric.NewCounter("dns_query_fwd_doh_error_transport")
	metricDNSFwdDoHErrorBody      = clientmetric.NewCounter("dns_query_fwd_doh_error_body")

	metricDNSResolveLocal             = clientmetric.NewCounter("dns_resolve_local")
	metricDNSResolveLocalErrorOnion   = clientmetric.NewCounter("dns_resolve_local_error_onion")
	metricDNSResolveLocalErrorMissing = clientmetric.NewCounter("dns_resolve_local_error_missing")
	metricDNSResolveLocalErrorRefused = clientmetric.NewCounter("dns_resolve_local_error_refused")
	metricDNSResolveLocalOKA          = clientmetric.NewCounter("dns_resolve_local_ok_a")
	metricDNSResolveLocalOKAAAA       = clientmetric.NewCounter("dns_resolve_local_ok_aaaa")
	metricDNSResolveLocalOKAll        = clientmetric.NewCounter("dns_resolve_local_ok_all")
	metricDNSResolveLocalNoA          = clientmetric.NewCounter("dns_resolve_local_no_a")
	metricDNSResolveLocalNoAAAA       = clientmetric.NewCounter("dns_resolve_local_no_aaaa")
	metricDNSResolveLocalNoAll        = clientmetric.NewCounter("dns_resolve_local_no_all")
	metricDNSResolveNotImplType       = clientmetric.NewCounter("dns_resolve_local_not_impl_type")
	metricDNSResolveNoRecordType      = clientmetric.NewCounter("dns_resolve_local_no_record_type")

	metricDNSReverseMissBonjour = clientmetric.NewCounter("dns_reverse_miss_bonjour")
	metricDNSReverseMissOther   = clientmetric.NewCounter("dns_reverse_miss_other")
)
