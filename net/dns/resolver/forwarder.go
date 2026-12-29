// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package resolver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	dns "golang.org/x/net/dns/dnsmessage"
	"tailscale.com/control/controlknobs"
	"tailscale.com/envknob"
	"tailscale.com/feature"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/health"
	"tailscale.com/net/dns/publicdns"
	"tailscale.com/net/dnscache"
	"tailscale.com/net/neterror"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netx"
	"tailscale.com/net/sockstats"
	"tailscale.com/net/tsdial"
	"tailscale.com/syncs"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"
	"tailscale.com/types/views"
	"tailscale.com/util/cloudenv"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/mak"
	"tailscale.com/util/race"
	"tailscale.com/version"
)

// headerBytes is the number of bytes in a DNS message header.
const headerBytes = 12

// dnsFlagTruncated is set in the flags word when the packet is truncated.
const dnsFlagTruncated = 0x200

// truncatedFlagSet returns true if the DNS packet signals that it has
// been truncated. False is also returned if the packet was too small
// to be valid.
func truncatedFlagSet(pkt []byte) bool {
	if len(pkt) < headerBytes {
		return false
	}
	return (binary.BigEndian.Uint16(pkt[2:4]) & dnsFlagTruncated) != 0
}

// setTCFlag sets the TC (truncated) flag in the DNS packet header.
// The packet must be at least headerBytes in length.
func setTCFlag(packet []byte) {
	if len(packet) < headerBytes {
		return
	}
	flags := binary.BigEndian.Uint16(packet[2:4])
	flags |= dnsFlagTruncated
	binary.BigEndian.PutUint16(packet[2:4], flags)
}

const (
	// dohIdleConnTimeout is how long to keep idle HTTP connections
	// open to DNS-over-HTTPS servers. 10 seconds is a sensible
	// default, as it's long enough to handle a burst of queries
	// coming in a row, but short enough to not keep idle connections
	// open for too long. In theory, idle connections could be kept
	// open for a long time without any battery impact as no traffic
	// is supposed to be flowing on them.
	// However, in practice, DoH servers will send TCP keepalives (e.g.
	// NextDNS sends them every ~10s). Handling these keepalives
	// wakes up the modem, and that uses battery. Therefore, we keep
	// the idle timeout low enough to allow idle connections to be
	// closed during an extended period with no DNS queries, killing
	// keepalive network activity.
	dohIdleConnTimeout = 10 * time.Second

	// dohTransportTimeout is how much of a head start to give a DoH query
	// that was upgraded from a well-known public DNS provider's IP before
	// normal UDP mode is attempted as a fallback.
	dohHeadStart = 500 * time.Millisecond

	// wellKnownHostBackupDelay is how long to artificially delay upstream
	// DNS queries to the "fallback" DNS server IP for a known provider
	// (e.g. how long to wait to query Google's 8.8.4.4 after 8.8.8.8).
	wellKnownHostBackupDelay = 200 * time.Millisecond

	// udpRaceTimeout is the timeout after which we will start a DNS query
	// over TCP while waiting for the UDP query to complete.
	udpRaceTimeout = 2 * time.Second
)

// defaultTCPQueryTimeout is the default timeout for a DNS query performed over TCP.
// It matches the default 5sec timeout of the 'dig' utility.
const defaultTCPQueryTimeout = 5 * time.Second

// rcodeHoldGrace is how long forwardWithDestChan holds an upstream REFUSED or
// SERVFAIL after every resolver has started, in case a healthier one answers.
// It matches udpRaceTimeout, since a resolver can't be treated as hung before
// its UDP query has had a chance to escalate to TCP.
//
// It's a var only so tests can shorten it.
var rcodeHoldGrace = udpRaceTimeout

// refusedCacheTTL is how long an upstream's REFUSED answer to a question
// suppresses sending that question to that upstream again. Without it, a
// client that retries a REFUSED answer in a tight loop drags tailscaled into
// an unthrottled retry storm against the refusing upstream, whose traffic
// starves everything else on the link (tailscale/tailscale#22162). The window
// is short because a REFUSED is often a policy decision that can change at
// any moment.
//
// It's a var only so tests can shorten it.
var refusedCacheTTL = 2 * time.Second

// refusedCacheMaxEntries bounds the size of the refusal cache. Entries are
// evicted lazily, so no goroutine is needed to keep the cache fresh.
const refusedCacheMaxEntries = 64

// txid identifies a DNS transaction.
//
// As the standard DNS Request ID is only 16 bits, we extend it:
// the lower 32 bits are the zero-extended bits of the DNS Request ID;
// the upper 32 bits are the CRC32 checksum of the first question in the request.
// This makes probability of txid collision negligible.
type txid uint64

// getTxID computes the txid of the given DNS packet.
func getTxID(packet []byte) txid {
	if len(packet) < headerBytes {
		return 0
	}

	dnsid := binary.BigEndian.Uint16(packet[0:2])
	// Previously, we hashed the question and combined it with the original txid
	// which was useful when concurrent queries were multiplexed on a single
	// local source port. We encountered some situations where the DNS server
	// canonicalizes the question in the response (uppercase converted to
	// lowercase in this case), which resulted in responses that we couldn't
	// match to the original request due to hash mismatches.
	return txid(dnsid)
}

func getRCode(packet []byte) dns.RCode {
	if len(packet) < headerBytes {
		// treat invalid packets as a refusal
		return dns.RCode(5)
	}
	// get bottom 4 bits of 3rd byte
	return dns.RCode(packet[3] & 0x0F)
}

// findOPTRecord finds and validates the EDNS OPT record at the end of a DNS packet.
// Returns the requested buffer size and a pointer to the OPT record bytes if valid,
// or (0, nil) if no valid OPT record is found.
// The OPT record must be at the very end of the packet with no option codes.
func findOPTRecord(packet []byte) (requestedSize uint16, opt []byte) {
	const optFixedBytes = 11 // size of an OPT record with no option codes
	const edns0Version = 0   // EDNS version number (currently only version 0 is defined)

	if len(packet) < headerBytes+optFixedBytes {
		return 0, nil
	}

	arCount := binary.BigEndian.Uint16(packet[10:12])
	if arCount == 0 {
		// OPT shows up in an AR, so there must be no OPT
		return 0, nil
	}

	// https://datatracker.ietf.org/doc/html/rfc6891#section-6.1.2
	opt = packet[len(packet)-optFixedBytes:]

	if opt[0] != 0 {
		// OPT NAME must be 0 (root domain)
		return 0, nil
	}
	if dns.Type(binary.BigEndian.Uint16(opt[1:3])) != dns.TypeOPT {
		// Not an OPT record
		return 0, nil
	}
	requestedSize = binary.BigEndian.Uint16(opt[3:5])
	// Ignore extended RCODE in opt[5]
	if opt[6] != edns0Version {
		// Be conservative and don't touch unknown versions.
		return 0, nil
	}
	// Ignore flags in opt[6:9]
	if binary.BigEndian.Uint16(opt[9:11]) != 0 {
		// RDLEN must be 0 (no variable length data). We're at the end of the
		// packet so this should be 0 anyway.
		return 0, nil
	}

	return requestedSize, opt
}

// clampEDNSSize attempts to limit the maximum EDNS response size. This is not
// an exhaustive solution, instead only easy cases are currently handled in the
// interest of speed and reduced complexity. Only OPT records at the very end of
// the message with no option codes are addressed.
// TODO: handle more situations if we discover that they happen often
func clampEDNSSize(packet []byte, maxSize uint16) {
	requestedSize, opt := findOPTRecord(packet)
	if opt == nil {
		return
	}

	if requestedSize <= maxSize {
		return
	}

	// Clamp the maximum size
	binary.BigEndian.PutUint16(opt[3:5], maxSize)
}

// getEDNSBufferSize extracts the EDNS buffer size from a DNS request packet.
// Returns (bufferSize, true) if a valid EDNS OPT record is found,
// or (0, false) if no EDNS OPT record is found or if there's an error.
func getEDNSBufferSize(packet []byte) (uint16, bool) {
	requestedSize, opt := findOPTRecord(packet)
	return requestedSize, opt != nil
}

// checkResponseSizeAndSetTC makes sure a response to a UDP query fits into the
// requestor's UDP payload size. If no EDNS OPT record is present in the
// request, the limit is 512 bytes per RFC 1035, section 4.2.1. If an EDNS OPT
// record is present, the limit is the advertised payload size, where values
// lower than 512 are treated as 512 per RFC 6891, section 6.2.3.
//
// Responses that fit are returned unchanged. Responses that exceed the limit
// are replaced by a minimal truncated response (see [truncateResponse]): the
// header with the TC flag set, the question section and, if the request
// carried EDNS, the response's OPT record. Setting only the TC flag while
// still sending the full, oversized message is not enough: the message no
// longer fits the requestor's buffer, so it may be dropped, fragmented, or cut
// in the middle of a record by an intermediate stub resolver.
func checkResponseSizeAndSetTC(response []byte, request []byte, family string, logf logger.Logf) []byte {
	const defaultUDPSize = 512 // default maximum UDP DNS packet size per RFC 1035

	// Only check for UDP queries; TCP can handle larger responses
	if family != "udp" {
		return response
	}

	if len(response) < headerBytes {
		return response
	}

	ednsSize, hasEDNS := getEDNSBufferSize(request)

	// Determine maximum allowed size
	maxSize := defaultUDPSize
	if hasEDNS {
		// RFC 6891, section 6.2.3: "Values lower than 512 MUST be
		// treated as equal to 512."
		maxSize = max(int(ednsSize), defaultUDPSize)
	}

	if len(response) <= maxSize {
		return response
	}

	return truncateResponse(response, hasEDNS, maxSize)
}

// truncateResponse returns a minimal response derived from response, with the
// TC flag set: the header, the question section and, if includeOPT is true and
// response carries one that fits into maxSize, the OPT pseudo-RR. The answer,
// authority and other additional records are dropped.
//
// This matches what other resolvers do when a message does not fit (e.g.
// Unbound when the answer RRset does not fit) and what RFC 6891, section 7
// requires of a truncated EDNS response ("The minimal response MUST be the DNS
// header, question section, and an OPT record. This MUST also occur when a
// truncated response (using the DNS header's TC bit) is returned."). Clients
// discard the rest of a truncated response anyway and retry over TCP (RFC 2181,
// section 9), so returning partial RRsets would only add risk.
//
// If response cannot be parsed, only its header is returned, with the TC flag
// set and all section counts zeroed.
func truncateResponse(response []byte, includeOPT bool, maxSize int) []byte {
	headerOnly := func() []byte {
		out := make([]byte, headerBytes)
		copy(out, response[:headerBytes])
		setTCFlag(out)
		// Zero QDCOUNT, ANCOUNT, NSCOUNT and ARCOUNT.
		clear(out[4:headerBytes])
		return out
	}

	var p dns.Parser
	h, err := p.Start(response)
	if err != nil {
		return headerOnly()
	}
	questions, err := p.AllQuestions()
	if err != nil {
		return headerOnly()
	}

	var (
		optHeader dns.ResourceHeader
		optBody   dns.OPTResource
		haveOPT   bool
	)
	if includeOPT {
		haveOPT = findResponseOPT(&p, &optHeader, &optBody)
	}

	build := func(withOPT bool) ([]byte, error) {
		hdr := h
		hdr.Truncated = true
		b := dns.NewBuilder(make([]byte, 0, maxSize), hdr)
		if err := b.StartQuestions(); err != nil {
			return nil, err
		}
		for _, q := range questions {
			if err := b.Question(q); err != nil {
				return nil, err
			}
		}
		if withOPT {
			if err := b.StartAdditionals(); err != nil {
				return nil, err
			}
			if err := b.OPTResource(optHeader, optBody); err != nil {
				return nil, err
			}
		}
		return b.Finish()
	}

	if haveOPT {
		if out, err := build(true); err == nil && len(out) <= maxSize {
			return out
		}
	}
	if out, err := build(false); err == nil && len(out) <= maxSize {
		return out
	}
	return headerOnly()
}

// findResponseOPT skips the answer and authority sections of the message p is
// positioned at (just after the question section) and looks for an OPT
// pseudo-RR in the additional section. It reports whether one was found and,
// if so, stores it in hdr and body. Parse errors (e.g. a message that was
// already cut short) are treated as "no OPT record".
func findResponseOPT(p *dns.Parser, hdr *dns.ResourceHeader, body *dns.OPTResource) bool {
	if err := p.SkipAllAnswers(); err != nil {
		return false
	}
	if err := p.SkipAllAuthorities(); err != nil {
		return false
	}
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			// Either dns.ErrSectionDone or a parse error.
			return false
		}
		if h.Type != dns.TypeOPT {
			if err := p.SkipAdditional(); err != nil {
				return false
			}
			continue
		}
		opt, err := p.OPTResource()
		if err != nil {
			return false
		}
		*hdr = h
		*body = opt
		return true
	}
}

// dnsForwarderFailing should be raised when the forwarder is unable to reach the
// upstream resolvers. This is a high severity warning as it results in "no internet".
// This warning must be cleared when the forwarder is working again.
//
// We allow for 5 second grace period to ensure this is not raised for spurious errors
// under the assumption that DNS queries are relatively frequent and a subsequent
// successful query will clear any one-off errors.
var dnsForwarderFailing = health.Register(&health.Warnable{
	Code:                "dns-forward-failing",
	Title:               "DNS unavailable",
	Severity:            health.SeverityMedium,
	DependsOn:           []*health.Warnable{health.NetworkStatusWarnable},
	Text:                health.StaticMessage("Tailscale can't reach the configured DNS servers. Internet connectivity may be affected."),
	ImpactsConnectivity: true,
	TimeToVisible:       15 * time.Second,
})

type route struct {
	Suffix    dnsname.FQDN
	Resolvers []resolverAndDelay
	// ambient marks cloud-host resolvers not configured by tailnet policy.
	// See [forwarder.HasConfiguredRouteFor].
	ambient bool
}

// resolverAndDelay is an upstream DNS resolver and a delay for how
// long to wait before querying it.
type resolverAndDelay struct {
	// name is the upstream resolver.
	name *dnstype.Resolver

	// startDelay is an amount to delay this resolver at
	// start. It's used when, say, there are four Google or
	// Cloudflare DNS IPs (two IPv4 + two IPv6) and we don't want
	// to race all four at once.
	startDelay time.Duration
}

// forwarder forwards DNS packets to a number of upstream nameservers.
type forwarder struct {
	logf       logger.Logf
	netMon     *netmon.Monitor     // always non-nil
	linkSel    ForwardLinkSelector // TODO(bradfitz): remove this when tsdial.Dialer absorbs it
	dialer     *tsdial.Dialer
	health     *health.Tracker // always non-nil
	verboseFwd bool            // if true, log all DNS forwarding

	// tcpQueryTimeout is the timeout for a DNS query performed over TCP.
	// It defaults to [defaultTCPQueryTimeout], but can be overridden by tests.
	tcpQueryTimeout time.Duration

	controlKnobs *controlknobs.Knobs // or nil

	ctx       context.Context    // good until Close
	ctxCancel context.CancelFunc // closes ctx

	mu syncs.Mutex // guards following

	dohClient map[string]*http.Client // urlBase -> client

	// routes are per-suffix resolvers to use, with
	// the most specific routes first.
	routes []route
	// cloudHostFallback are last resort resolvers to use if no per-suffix
	// resolver matches. These are only populated on cloud hosts where the
	// platform provides a well-known recursive resolver.
	//
	// That is, if we're running on GCP or AWS where there's always a well-known
	// IP of a recursive resolver, return that rather than having callers return
	// SERVFAIL. This fixes both normal 100.100.100.100 resolution when
	// /etc/resolv.conf is missing/corrupt, and the peerapi ExitDNS stub
	// resolver lookup.
	cloudHostFallback []resolverAndDelay

	// schemes are the collection of registered URI scheme names that
	// dynamically decide which resolver to use at the time of each query. The
	// key is the scheme (the portion before the first `:`) and the value is a
	// handler that determines where the current query should be sent.
	// Use schemeCacheLocked() to get the current contents that can continue to
	// be accessed once mu is released. This allows the (much more common)
	// resolver code path to avoid repeated locking and unlocking.
	// When modified, call invalidateSchemeCacheLocked() before unlocking mu.
	schemes map[string]CustomSchemeHandler
	// schemeCache is an immutable copy of schemes. Do not read directly,
	// use schemeCacheLocked() which will regenerate its contents as needed.
	schemeCache views.Map[string, CustomSchemeHandler]

	// refusedAnswers caches when a recent upstream REFUSED answer per
	// resolver and question expires, so that a client retrying a REFUSED
	// answer doesn't re-query the refusing upstream at an unthrottled
	// rate. Only the expiry is cached: the response served from the cache
	// is rebuilt from the querying client's own packet. Guarded by mu.
	//
	// See tailscale/tailscale#22162.
	refusedAnswers map[refusedCacheKey]time.Time

	// acceptDNS tracks the CorpDNS pref (--accept-dns)
	// This lets us skip health warnings if the forwarder receives inbound
	// queries directly - but we didn't configure it with any upstream resolvers.
	// That's an error, but not a health error if the user has disabled CorpDNS.
	acceptDNS bool
}

func (f *forwarder) probeLocks() {
	f.mu.Lock()
	f.mu.Unlock()
}

func newForwarder(logf logger.Logf, netMon *netmon.Monitor, linkSel ForwardLinkSelector, dialer *tsdial.Dialer, health *health.Tracker, knobs *controlknobs.Knobs) *forwarder {
	if !buildfeatures.HasDNS {
		return nil
	}
	if netMon == nil {
		panic("nil netMon")
	}
	f := &forwarder{
		logf:            logger.WithPrefix(logf, "forward: "),
		netMon:          netMon,
		linkSel:         linkSel,
		dialer:          dialer,
		health:          health,
		controlKnobs:    knobs,
		verboseFwd:      verboseDNSForward(),
		tcpQueryTimeout: defaultTCPQueryTimeout,
	}
	f.ctx, f.ctxCancel = context.WithCancel(context.Background())
	return f
}

func (f *forwarder) Close() error {
	f.ctxCancel()
	return nil
}

// resolversWithDelays maps from a set of DNS server names to a slice of a type
// that included a startDelay, upgrading any well-known DoH (DNS-over-HTTP)
// servers in the process, insert a DoH lookup first before UDP fallbacks.
func resolversWithDelays(resolvers []*dnstype.Resolver) []resolverAndDelay {
	rr := make([]resolverAndDelay, 0, len(resolvers)+2)

	type dohState uint8
	const addedDoH = dohState(1)
	const addedDoHAndDontAddUDP = dohState(2)

	// Add the known DoH ones first, starting immediately.
	didDoH := map[string]dohState{}
	for _, r := range resolvers {
		ipp, ok := r.IPPort()
		if !ok {
			continue
		}
		dohBase, dohOnly, ok := publicdns.DoHEndpointFromIP(ipp.Addr())
		if !ok || didDoH[dohBase] != 0 {
			continue
		}
		if dohOnly {
			didDoH[dohBase] = addedDoHAndDontAddUDP
		} else {
			didDoH[dohBase] = addedDoH
		}
		rr = append(rr, resolverAndDelay{name: &dnstype.Resolver{Addr: dohBase}})
	}

	type hostAndFam struct {
		host string // some arbitrary string representing DNS host (currently the DoH base)
		bits uint8  // either 32 or 128 for IPv4 vs IPv6s address family
	}
	done := map[hostAndFam]int{}
	for _, r := range resolvers {
		ipp, ok := r.IPPort()
		if !ok {
			// Pass non-IP ones through unchanged, without delay.
			// (e.g. DNS-over-ExitDNS when using an exit node)
			rr = append(rr, resolverAndDelay{name: r})
			continue
		}
		ip := ipp.Addr()
		var startDelay time.Duration
		if host, _, ok := publicdns.DoHEndpointFromIP(ip); ok {
			if didDoH[host] == addedDoHAndDontAddUDP {
				continue
			}
			// We already did the DoH query early. These
			// are for normal dns53 UDP queries.
			startDelay = dohHeadStart
			key := hostAndFam{host, uint8(ip.BitLen())}
			if done[key] > 0 {
				startDelay += wellKnownHostBackupDelay
			}
			done[key]++
		}
		rr = append(rr, resolverAndDelay{
			name:       r,
			startDelay: startDelay,
		})
	}
	return rr
}

var (
	cloudResolversOnce sync.Once
	cloudResolversLazy []resolverAndDelay
)

func cloudResolvers() []resolverAndDelay {
	cloudResolversOnce.Do(func() {
		if ip := cloudenv.Get().ResolverIP(); ip != "" {
			cloudResolver := []*dnstype.Resolver{{Addr: ip}}
			cloudResolversLazy = resolversWithDelays(cloudResolver)
		}
	})
	return cloudResolversLazy
}

// setRoutes sets the routes to use for DNS forwarding. It's called by
// Resolver.SetConfig on reconfig.
//
// The memory referenced by routesBySuffix should not be modified.
func (f *forwarder) setRoutes(routesBySuffix map[dnsname.FQDN][]*dnstype.Resolver, acceptDNS bool) {
	routes := make([]route, 0, len(routesBySuffix))

	cloudHostFallback := cloudResolvers()
	for suffix, rs := range routesBySuffix {
		if suffix == "." && len(rs) == 0 && len(cloudHostFallback) > 0 {
			routes = append(routes, route{
				Suffix:    suffix,
				Resolvers: cloudHostFallback,
				ambient:   true,
			})
		} else {
			routes = append(routes, route{
				Suffix:    suffix,
				Resolvers: resolversWithDelays(rs),
			})
		}
	}

	if cloudenv.Get().HasInternalTLD() && len(cloudHostFallback) > 0 {
		if _, ok := routesBySuffix["internal."]; !ok {
			routes = append(routes, route{
				Suffix:    "internal.",
				Resolvers: cloudHostFallback,
				ambient:   true,
			})
		}
	}

	// Sort from longest prefix to shortest.
	sort.Slice(routes, func(i, j int) bool {
		return routes[i].Suffix.NumLabels() > routes[j].Suffix.NumLabels()
	})

	f.mu.Lock()
	defer f.mu.Unlock()
	f.acceptDNS = acceptDNS
	f.routes = routes
	f.cloudHostFallback = cloudHostFallback
}

var stdNetPacketListener nettype.PacketListenerWithNetIP = nettype.MakePacketListenerWithNetIP(new(net.ListenConfig))

func (f *forwarder) packetListener(ip netip.Addr) (nettype.PacketListenerWithNetIP, error) {
	if f.linkSel == nil || initListenConfig == nil {
		return stdNetPacketListener, nil
	}
	linkName := f.linkSel.PickLink(ip)
	if linkName == "" {
		return stdNetPacketListener, nil
	}
	lc := new(net.ListenConfig)
	if err := initListenConfig(lc, f.netMon, linkName); err != nil {
		return nil, err
	}
	return nettype.MakePacketListenerWithNetIP(lc), nil
}

// getKnownDoHClientForProvider returns an HTTP client for a specific DoH
// provider named by its DoH base URL (like "https://dns.google/dns-query").
//
// The returned client race/Happy Eyeballs dials all IPs for urlBase (usually
// 4), as statically known by the publicdns package.
func (f *forwarder) getKnownDoHClientForProvider(urlBase string) (c *http.Client, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c, ok := f.dohClient[urlBase]; ok {
		return c, true
	}
	allIPs := publicdns.DoHIPsOfBase(urlBase)
	if len(allIPs) == 0 {
		return nil, false
	}
	return f.newDoHClientLocked(urlBase, urlBase, allIPs)
}

// getDoHClientForResolver returns an HTTP client for the DoH server described
// by r. Known public providers ([publicdns.DoHIPsOfBase]) work as before. For
// arbitrary providers — typically enterprise resolvers recovered from the
// OS's base configuration — the resolver must either carry a
// BootstrapResolution, or its URL host must be an IP literal (which needs no
// bootstrap): we cannot resolve the DoH server's own name through DNS without
// recursing through ourselves.
func (f *forwarder) getDoHClientForResolver(r *dnstype.Resolver) (c *http.Client, ok bool) {
	urlBase := r.Addr
	f.mu.Lock()
	defer f.mu.Unlock()
	key := dohClientCacheKey(urlBase, r.BootstrapResolution)
	if c, ok := f.dohClient[key]; ok {
		return c, true
	}
	allIPs := publicdns.DoHIPsOfBase(urlBase)
	if len(allIPs) == 0 {
		if len(r.BootstrapResolution) > 0 {
			allIPs = r.BootstrapResolution
		} else {
			// A URL whose host is an IP literal dials itself; no bootstrap
			// resolution is needed.
			u, err := url.Parse(urlBase)
			if err != nil {
				return nil, false
			}
			ip, err := netip.ParseAddr(u.Hostname())
			if err != nil {
				return nil, false
			}
			allIPs = []netip.Addr{ip}
		}
	}
	return f.newDoHClientLocked(key, urlBase, allIPs)
}

// dohClientCacheKey distinguishes cached clients: bootstrap results can change
// with the underlying network, unlike known public provider IPs.
func dohClientCacheKey(urlBase string, bootstrap []netip.Addr) string {
	if len(bootstrap) == 0 || len(publicdns.DoHIPsOfBase(urlBase)) > 0 {
		return urlBase
	}
	ips := make([]string, len(bootstrap))
	for i, ip := range bootstrap {
		ips[i] = ip.String()
	}
	return urlBase + "\x00" + strings.Join(ips, ",")
}

// newDoHClientLocked builds a DoH HTTP client that dials urlBase's host at
// the given IPs, caching the client under cacheKey (which differs from
// urlBase when bootstrap results vary). f.mu must be held.
func (f *forwarder) newDoHClientLocked(cacheKey, urlBase string, allIPs []netip.Addr) (c *http.Client, ok bool) {
	dohURL, err := url.Parse(urlBase)
	if err != nil {
		return nil, false
	}

	dialer := dnscache.Dialer(f.getDialerType(), &dnscache.Resolver{
		SingleHost:             dohURL.Hostname(),
		SingleHostStaticResult: allIPs,
		Logf:                   f.logf,
	})
	tlsConfig := &tls.Config{
		// Enforce TLS 1.3, as all of our supported DNS-over-HTTPS servers are compatible with it
		// (see tailscale.com/net/dns/publicdns/publicdns.go).
		MinVersion: tls.VersionTLS13,
	}
	c = &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			IdleConnTimeout:   dohIdleConnTimeout,
			// On mobile platforms TCP KeepAlive is disabled in the dialer,
			// ensure that we timeout if the connection appears to be hung.
			ResponseHeaderTimeout: 10 * time.Second,
			MaxIdleConnsPerHost:   1,
			DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
				if !strings.HasPrefix(netw, "tcp") {
					return nil, fmt.Errorf("unexpected network %q", netw)
				}
				return dialer(ctx, netw, addr)
			},
			TLSClientConfig: tlsConfig,
		},
	}
	if f.dohClient == nil {
		f.dohClient = map[string]*http.Client{}
	}
	f.dohClient[cacheKey] = c
	return c, true
}

const dohType = "application/dns-message"

// sendDoH sends packet as a DoH query to urlBase using client c.
func (f *forwarder) sendDoH(ctx context.Context, urlBase string, c *http.Client, packet []byte) (*Response, error) {
	ctx = sockstats.WithSockStats(ctx, sockstats.LabelDNSForwarderDoH, f.logf)
	metricDNSFwdDoH.Add(1)
	req, err := http.NewRequestWithContext(ctx, "POST", urlBase, bytes.NewReader(packet))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dohType)
	req.Header.Set("Accept", dohType)
	req.Header.Set("User-Agent", "tailscaled/"+version.Long())

	hres, err := c.Do(req)
	if err != nil {
		metricDNSFwdDoHErrorTransport.Add(1)
		return nil, err
	}
	defer hres.Body.Close()
	if hres.StatusCode != 200 {
		metricDNSFwdDoHErrorStatus.Add(1)
		if hres.StatusCode/100 == 5 {
			// Translate 5xx HTTP server errors into SERVFAIL DNS responses.
			return nil, fmt.Errorf("%w: %s", errServerFailure, hres.Status)
		}
		return nil, errors.New(hres.Status)
	}
	if ct := hres.Header.Get("Content-Type"); ct != dohType {
		metricDNSFwdDoHErrorCT.Add(1)
		return nil, fmt.Errorf("unexpected response Content-Type %q", ct)
	}
	res, err := io.ReadAll(hres.Body)
	// Check truncated flag regardless of error.
	if truncatedFlagSet(res) {
		metricDNSFwdTruncated.Add(1)
	}
	if err != nil {
		metricDNSFwdDoHErrorBody.Add(1)
		return nil, err
	}
	return &Response{
		Bs: res,
		DoHMeta: &DoHMetadata{
			RequestURL:     hres.Request.URL,
			ResponseHeader: hres.Header,
		},
	}, nil
}

var (
	verboseDNSForward = envknob.RegisterBool("TS_DEBUG_DNS_FORWARD_SEND")
	skipTCPRetry      = envknob.RegisterBool("TS_DNS_FORWARD_SKIP_TCP_RETRY")

	// For correlating log messages in the send() function; only used when
	// verboseDNSForward() is true.
	forwarderCount atomic.Uint64
)

// send sends packet to dst. It is best effort.
//
// send expects the reply to have the same txid as txidOut.
func (f *forwarder) send(ctx context.Context, fq *forwardQuery, rr resolverAndDelay) (ret *Response, err error) {
	if f.verboseFwd {
		id := forwarderCount.Add(1)
		domain, typ, _ := nameFromQuery(fq.packet)
		f.logf("forwarder.send(%q, %d, %v, %d) from %v [%d] ...", rr.name.Addr, fq.txid, typ, len(domain), fq.src, id)
		defer func() {
			var n int
			if ret != nil {
				n = len(ret.Bs)
			}
			f.logf("forwarder.send(%q, %d, %v, %d) from %v [%d] = %v, %v", rr.name.Addr, fq.txid, typ, len(domain), fq.src, id, n, err)
		}()
	}
	if strings.HasPrefix(rr.name.Addr, "http://") {
		if !buildfeatures.HasPeerAPIClient {
			return nil, feature.ErrUnavailable
		}
		res, err := f.sendDoH(ctx, rr.name.Addr, f.dialer.PeerAPIHTTPClient(), fq.packet)
		if err != nil {
			return nil, err
		}
		// Check response size and set TC flag if needed (only for UDP queries)
		res.Bs = checkResponseSizeAndSetTC(res.Bs, fq.packet, fq.family, f.logf)
		return res, nil
	}
	if strings.HasPrefix(rr.name.Addr, "https://") {
		// Known DoH providers (see tailscale.com/net/dns/publicdns) are dialed
		// at their well-known IPs. Arbitrary providers — typically enterprise
		// resolvers recovered from the OS's base DNS configuration — are only
		// usable when the resolver carries a bootstrap resolution, or when the
		// URL's host is an IP literal, since we cannot resolve the DoH
		// server's own name through DNS without recursing through ourselves.
		if hc, ok := f.getDoHClientForResolver(rr.name); ok {
			res, err := f.sendDoH(ctx, rr.name.Addr, hc, fq.packet)
			if err != nil {
				return nil, err
			}
			// Check response size and set TC flag if needed (only for UDP queries)
			res.Bs = checkResponseSizeAndSetTC(res.Bs, fq.packet, fq.family, f.logf)
			return res, nil
		}
		metricDNSFwdErrorType.Add(1)
		return nil, fmt.Errorf("cannot dial https:// resolver %q: no known IPs or bootstrap resolution", rr.name.Addr)
	}
	if strings.HasPrefix(rr.name.Addr, "tls://") {
		metricDNSFwdErrorType.Add(1)
		return nil, fmt.Errorf("tls:// resolvers not supported yet")
	}

	// If this upstream refused the same question recently, answer from that
	// refusal instead of querying it again, so a client retrying a REFUSED
	// answer cannot hammer the refusing upstream
	// (tailscale/tailscale#22162). The refusal enters the race like any
	// other resolver error, so a healthier resolver still answers first.
	// The response is built from the client's own query, so its QNAME
	// casing, flags and EDNS options are never another request's.
	if res, ok := f.cachedRefusal(fq, rr); ok {
		metricDNSFwdRefusedCached.Add(1)
		return nil, rcodeResponseError{dns.RCodeRefused, res}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	isUDPQuery := fq.family == "udp"
	skipTCP := skipTCPRetry() || (f.controlKnobs != nil && f.controlKnobs.DisableDNSForwarderTCPRetries.Load())

	// Print logs about retries if this was because of a truncated response.
	var explicitRetry atomic.Bool // true if truncated UDP response retried
	defer func() {
		if !explicitRetry.Load() {
			return
		}
		if err == nil {
			f.logf("forwarder.send(%q): successfully retried via TCP", rr.name.Addr)
		} else {
			f.logf("forwarder.send(%q): could not retry via TCP: %v", rr.name.Addr, err)
		}
	}()

	firstUDP := func(ctx context.Context) ([]byte, error) {
		resp, err := f.sendUDP(ctx, fq, rr)
		if err != nil {
			if rcodeErr, ok := errors.AsType[rcodeResponseError](err); ok {
				// An upstream REFUSED or SERVFAIL is a complete answer.
				// Return it as the race's result so the race doesn't wait
				// on a TCP retry. send converts it back to an error.
				return rcodeErr.res, nil
			}
			return nil, err
		}
		if !truncatedFlagSet(resp) {
			// Successful, non-truncated response; no retry.
			return resp, nil
		}

		// If this is a UDP query, return it regardless of whether the
		// response is truncated or not; the client can retry
		// communicating with tailscaled over TCP. There's no point
		// falling back to TCP for a truncated query if we can't return
		// the results to the client.
		if isUDPQuery {
			return resp, nil
		}

		if skipTCP {
			// Envknob or control knob disabled the TCP retry behaviour;
			// just return what we have.
			return resp, nil
		}

		// This is a TCP query from the client, and the UDP response
		// from the upstream DNS server is truncated; map this to an
		// error to cause our retry helper to immediately kick off the
		// TCP retry.
		explicitRetry.Store(true)
		return nil, truncatedResponseError{resp}
	}
	thenTCP := func(ctx context.Context) ([]byte, error) {
		// Report the disabled retry instead of waiting out the context.
		if skipTCP {
			return nil, errTCPRetryDisabled
		}

		return f.sendTCP(ctx, fq, rr)
	}

	// If the input query is TCP, then don't have a timeout between
	// starting UDP and TCP.
	timeout := udpRaceTimeout
	if !isUDPQuery {
		timeout = 0
	}

	// Kick off the race between the UDP and TCP queries.
	rh := race.New(timeout, firstUDP, thenTCP)
	resp, err := rh.Start(ctx)
	if err == nil {
		// firstUDP returns an upstream REFUSED or SERVFAIL as a result.
		// Convert it back to the soft error callers expect.
		switch rcode := getRCode(resp); rcode {
		case dns.RCodeServerFailure, dns.RCodeRefused:
			if rcode == dns.RCodeRefused {
				f.noteRefusal(fq, rr)
			}
			return nil, rcodeResponseError{rcode, resp}
		}
		// The response may have come from the TCP fallback (e.g. the
		// UDP query timed out); make sure it fits the UDP client too.
		resp = checkResponseSizeAndSetTC(resp, fq.packet, fq.family, f.logf)
		return &Response{Bs: resp}, nil
	}

	// If we got a truncated UDP response, return that instead of an error.
	if trErr, ok := errors.AsType[truncatedResponseError](err); ok {
		return &Response{Bs: trErr.res}, nil
	}
	// A refusal can also surface as an error when the race's other arm
	// failed first, e.g. when the UDP reply was lost and only the TCP retry
	// got the REFUSED answer.
	if rcodeErr, ok := errors.AsType[rcodeResponseError](err); ok && rcodeErr.rcode == dns.RCodeRefused {
		f.noteRefusal(fq, rr)
	}
	return nil, err
}

type truncatedResponseError struct {
	res []byte
}

func (tr truncatedResponseError) Error() string { return "response truncated" }

// rcodeResponseError is returned when an upstream DNS server responds with an
// rcode that is treated as a soft error (currently REFUSED and SERVFAIL). The
// response bytes are preserved so they can be returned to the client rather
// than synthesizing a new response.
type rcodeResponseError struct {
	rcode dns.RCode
	res   []byte
}

func (r rcodeResponseError) Error() string { return r.Unwrap().Error() }
func (r rcodeResponseError) Unwrap() error {
	switch r.rcode {
	case dns.RCodeRefused:
		return errRefused
	case dns.RCodeServerFailure:
		return errServerFailure
	}
	return nil
}

var errRefused = errors.New("response code indicates refusal")
var errServerFailure = errors.New("response code indicates server issue")
var errTxIDMismatch = errors.New("txid doesn't match")

// errTCPRetryDisabled is what the TCP arm of the race in send reports when TCP
// retries are disabled, so that a failed UDP query returns at once instead of
// waiting out its deadline.
var errTCPRetryDisabled = errors.New("no TCP retry: disabled by envknob or control knob")

// refusedCacheKey identifies an upstream's REFUSED answer: the resolver that
// refused, the question it refused, and whether the client asked for
// recursion. Recursion is part of the key because an upstream that refuses a
// recursive query may still answer the same question without recursion. The
// cached refusal is never replayed to the client — the response is rebuilt
// from the query at hand — so response-only fields like QNAME casing or EDNS
// options (e.g. a DNS COOKIE) don't need to be part of the key.
type refusedCacheKey struct {
	resolver string
	name     dnsname.FQDN
	qtype    dns.Type
	rd       bool
}

// cachedRefusal reports whether rr recently refused fq's question. If so, it
// returns a REFUSED response for fq: the current query's transaction ID,
// flags, QNAME casing and EDNS options (including any DNS COOKIE), never
// another request's response.
func (f *forwarder) cachedRefusal(fq *forwardQuery, rr resolverAndDelay) ([]byte, bool) {
	key, err := refusedCacheKeyOf(fq.packet, rr)
	if err != nil {
		return nil, false
	}
	f.mu.Lock()
	until, ok := f.refusedAnswers[key]
	f.mu.Unlock()
	if !ok || time.Now().After(until) {
		return nil, false
	}
	res, err := refusedResponseFromQuery(fq.packet)
	if err != nil {
		return nil, false
	}
	return res, true
}

// noteRefusal records that rr refused fq's question, so that further queries
// for that question aren't sent to rr for refusedCacheTTL.
func (f *forwarder) noteRefusal(fq *forwardQuery, rr resolverAndDelay) {
	key, err := refusedCacheKeyOf(fq.packet, rr)
	if err != nil {
		return
	}
	now := time.Now()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refusedAnswers == nil {
		f.refusedAnswers = make(map[refusedCacheKey]time.Time, 1)
	}
	// Evict lazily: expired entries first, then arbitrary ones to stay
	// within refusedCacheMaxEntries.
	for k, until := range f.refusedAnswers {
		if now.After(until) {
			delete(f.refusedAnswers, k)
		}
	}
	for len(f.refusedAnswers) >= refusedCacheMaxEntries {
		for k := range f.refusedAnswers {
			delete(f.refusedAnswers, k)
			break
		}
	}
	f.refusedAnswers[key] = now.Add(refusedCacheTTL)
}

// refusedCacheKeyOf returns the cache key for a refusal of the question in
// bs, which was asked of rr.
func refusedCacheKeyOf(bs []byte, rr resolverAndDelay) (refusedCacheKey, error) {
	var parser dns.Parser
	hdr, err := parser.Start(bs)
	if err != nil {
		return refusedCacheKey{}, err
	}
	if hdr.Response {
		return refusedCacheKey{}, errNotQuery
	}
	q, err := parser.Question()
	if err != nil {
		return refusedCacheKey{}, err
	}
	name, err := dnsname.ToFQDN(rawNameToLower(q.Name.Data[:q.Name.Length]))
	if err != nil {
		return refusedCacheKey{}, err
	}
	return refusedCacheKey{resolver: rr.name.Addr, name: name, qtype: q.Type, rd: hdr.RecursionDesired}, nil
}

// refusedResponseFromQuery returns a REFUSED reply for the query bs. The
// reply mirrors bs — its transaction ID, flags, question (with its original
// casing) and EDNS options (including any DNS COOKIE) — so it always answers
// the client's own request, never a cached response belonging to another.
func refusedResponseFromQuery(bs []byte) ([]byte, error) {
	var parser dns.Parser
	hdr, err := parser.Start(bs)
	if err != nil {
		return nil, err
	}
	if hdr.Response {
		return nil, errNotQuery
	}
	q, err := parser.Question()
	if err != nil {
		return nil, err
	}

	hdr.Response = true
	hdr.RecursionAvailable = hdr.RecursionDesired
	hdr.RCode = dns.RCodeRefused
	b := dns.NewBuilder(nil, hdr)
	b.StartQuestions()
	b.Question(q)
	// Echo the query's EDNS options back (RFC 6891), so the client's own
	// options — notably its DNS COOKIE — are returned rather than another
	// client's from a cached response. Queries carry neither answers nor
	// authorities, but the parser must traverse every section in order to
	// reach the additionals.
	parser.SkipAllQuestions()
	parser.SkipAllAnswers()
	parser.SkipAllAuthorities()
	for {
		rh, err := parser.AdditionalHeader()
		if err != nil {
			break
		}
		if rh.Type != dns.TypeOPT {
			parser.SkipAdditional()
			continue
		}
		opt, err := parser.OPTResource()
		if err != nil {
			break
		}
		b.StartAdditionals()
		b.OPTResource(rh, opt)
	}
	return b.Finish()
}

func (f *forwarder) sendUDP(ctx context.Context, fq *forwardQuery, rr resolverAndDelay) (ret []byte, err error) {
	ipp, ok := rr.name.IPPort()
	if !ok {
		metricDNSFwdErrorType.Add(1)
		return nil, fmt.Errorf("unrecognized resolver type %q", rr.name.Addr)
	}
	metricDNSFwdUDP.Add(1)
	ctx = sockstats.WithSockStats(ctx, sockstats.LabelDNSForwarderUDP, f.logf)

	conn, err := f.dialUDP(ctx, ipp)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	fq.closeOnCtxDone.Add(conn)
	defer fq.closeOnCtxDone.Remove(conn)

	if _, err := conn.WriteToUDPAddrPort(fq.packet, ipp); err != nil {
		if err := ctx.Err(); err != nil {
			// The query is already done (e.g. another upstream answered
			// first) and its cleanup closed conn, so this isn't an
			// upstream write failure. Don't count it as one.
			return nil, err
		}
		metricDNSFwdUDPErrorWrite.Add(1)
		return nil, err
	}
	metricDNSFwdUDPWrote.Add(1)

	// The 1 extra byte is to detect packet truncation.
	out := make([]byte, maxResponseBytes+1)

	// The conn is unconnected (see dialUDP), so datagrams can arrive from
	// any address, not just the resolver we queried. A reply must come
	// from the resolver's address and carry the transaction ID we sent.
	// Datagrams that are neither are dropped rather than acted on, so
	// neither a spoofed reply nor a single stray datagram can decide the
	// query. The loop ends when the conn is closed, which the query's
	// context cancellation does via fq.closeOnCtxDone.
	var n int
	for {
		var src netip.AddrPort
		var err error
		n, src, err = conn.ReadFromUDPAddrPort(out)
		if err != nil {
			if err := ctx.Err(); err != nil {
				metricDNSFwdUDPReadCtxDone.Add(1)
				return nil, err
			}
			if !neterror.PacketWasTruncated(err) {
				metricDNSFwdUDPErrorRead.Add(1)
				return nil, err
			}
			// Windows reports a datagram larger than out as a
			// truncation error, returning the bytes that fit in
			// out but no source address. Fall through and let the
			// txid check decide, since the source can't be checked.
		} else if src != ipp {
			// Not from the resolver we asked, so not a reply to
			// this query.
			metricDNSFwdUDPDropSrc.Add(1)
			continue
		}
		if n < headerBytes {
			f.logf("recv: packet too small (%d bytes)", n)
			continue
		}
		if getTxID(out[:n]) != fq.txid {
			metricDNSFwdUDPErrorTxID.Add(1)
			continue
		}
		break
	}
	truncated := n > maxResponseBytes
	if truncated {
		n = maxResponseBytes
	}
	out = out[:n]
	tcFlagAlreadySet := truncatedFlagSet(out)

	rcode := getRCode(out)

	// don't forward transient errors back to the client when the server fails
	switch rcode {
	case dns.RCodeServerFailure:
		f.logf("sendUDP: response code indicating server failure: %d", rcode)
		metricDNSFwdUDPErrorServer.Add(1)
		return nil, rcodeResponseError{dns.RCodeServerFailure, out}
	case dns.RCodeRefused:
		// treat REFUSED as a soft error so other resolvers in the race can respond
		f.logf("sendUDP: response code indicating refusal: %d", rcode)
		metricDNSFwdUDPErrorRefused.Add(1)
		return nil, rcodeResponseError{dns.RCodeRefused, out}
	}

	// Set the truncated bit if buffer was truncated during read and the flag isn't already set
	if truncated && !tcFlagAlreadySet {
		setTCFlag(out)

		// TODO(#2067): Remove any incomplete records? RFC 1035 section 6.2
		// states that truncation should head drop so that the authority
		// section can be preserved if possible. However, the UDP read with
		// a too-small buffer has already dropped the end, so that's the
		// best we can do.
	}

	out = checkResponseSizeAndSetTC(out, fq.packet, fq.family, f.logf)

	if truncatedFlagSet(out) {
		metricDNSFwdTruncated.Add(1)
	}

	clampEDNSSize(out, maxResponseBytes)
	metricDNSFwdUDPSuccess.Add(1)
	return out, nil
}

// dialUDP returns a UDP conn to ipp, over netstack if that's the only way to
// reach it. Same dispatch as [tsdial.Dialer.dialOneUser].
func (f *forwarder) dialUDP(ctx context.Context, ipp netip.AddrPort) (nettype.PacketConn, error) {
	if f.dialer.UseNetstackForIP != nil && f.dialer.UseNetstackForIP(ipp.Addr()) {
		if f.dialer.NetstackDialUDP == nil {
			return nil, errors.New("dialer not initialized correctly: no NetstackDialUDP")
		}
		conn, err := f.dialer.NetstackDialUDP(ctx, ipp)
		if err != nil {
			return nil, err
		}
		return &netstackPacketConn{Conn: conn, peer: ipp}, nil
	}

	ln, err := f.packetListener(ipp.Addr())
	if err != nil {
		return nil, err
	}

	// Name the family explicitly: netns looks for a "6" in this string to
	// choose between IP_BOUND_IF and IPV6_BOUND_IF on macOS, and "udp" would
	// give a v6 socket bound with the v4 option.
	udpFam := "udp4"
	if ipp.Addr().Is6() {
		udpFam = "udp6"
	}
	conn, err := ln.ListenPacket(ctx, udpFam, ":0")
	if err != nil {
		f.logf("ListenPacket failed: %v", err)
		return nil, err
	}
	return conn, nil
}

// netstackPacketConn presents a conn already connected to peer as a
// [nettype.PacketConn].
type netstackPacketConn struct {
	net.Conn
	peer netip.AddrPort
}

func (c *netstackPacketConn) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) {
	return c.Write(b)
}

// ReadFromUDPAddrPort returns how much of the datagram fit in b; gVisor drops
// the rest without erroring, as a kernel socket does.
func (c *netstackPacketConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, err := c.Read(b)
	return n, c.peer, err
}

var optDNSForwardUseRoutes = envknob.RegisterOptBool("TS_DEBUG_DNS_FORWARD_USE_ROUTES")

// ShouldUseRoutes reports whether the DNS resolver should consider routes when dialing
// upstream nameservers via TCP.
//
// If true, routes should be considered ([tsdial.Dialer.UserDial]), otherwise defer
// to the system routes ([tsdial.Dialer.SystemDial]).
//
// TODO(nickkhyl): Update [tsdial.Dialer] to reuse the bart.Table we create in net/tstun.Wrapper
// to avoid having two bart tables in memory, especially on iOS. Once that's done,
// we can get rid of the nodeAttr/control knob and always use UserDial for DNS.
//
// See tailscale/tailscale#12027.
func ShouldUseRoutes(knobs *controlknobs.Knobs) bool {
	if !buildfeatures.HasDNS {
		return false
	}
	switch runtime.GOOS {
	case "android", "ios":
		// On mobile platforms with lower memory limits (e.g., 50MB on iOS),
		// this behavior is still gated by the "user-dial-routes" nodecap.
		return knobs != nil && knobs.UserDialUseRoutes.Load()
	default:
		// On all other platforms, it is the default behavior,
		// but it can be overridden with the "TS_DEBUG_DNS_FORWARD_USE_ROUTES" env var.
		doNotUseRoutes := optDNSForwardUseRoutes().EqualBool(false)
		return !doNotUseRoutes
	}
}

func (f *forwarder) getDialerType() netx.DialFunc {
	if ShouldUseRoutes(f.controlKnobs) {
		return f.dialer.UserDial
	}
	return f.dialer.SystemDial
}

func (f *forwarder) sendTCP(ctx context.Context, fq *forwardQuery, rr resolverAndDelay) (ret []byte, err error) {
	ipp, ok := rr.name.IPPort()
	if !ok {
		metricDNSFwdErrorType.Add(1)
		return nil, fmt.Errorf("unrecognized resolver type %q", rr.name.Addr)
	}
	metricDNSFwdTCP.Add(1)
	ctx = sockstats.WithSockStats(ctx, sockstats.LabelDNSForwarderTCP, f.logf)

	// Specify the exact family to work around https://github.com/golang/go/issues/52264
	tcpFam := "tcp4"
	if ipp.Addr().Is6() {
		tcpFam = "tcp6"
	}

	ctx, cancel := context.WithTimeout(ctx, f.tcpQueryTimeout)
	defer cancel()

	conn, err := f.getDialerType()(ctx, tcpFam, ipp.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// Canceling ctx can't interrupt reads blocked in the runtime, so the
	// deadline has to go on the conn. ctx already carries
	// min(caller's deadline, f.tcpQueryTimeout).
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			// Best effort. The caller's ctx still bounds the read.
			f.logf("sendTCP: setting conn deadline: %v", err)
		}
	}

	fq.closeOnCtxDone.Add(conn)
	defer fq.closeOnCtxDone.Remove(conn)

	ctxOrErr := func(err2 error) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, err2
	}

	// Write the query to the server.
	query := make([]byte, len(fq.packet)+2)
	binary.BigEndian.PutUint16(query, uint16(len(fq.packet)))
	copy(query[2:], fq.packet)
	if _, err := conn.Write(query); err != nil {
		metricDNSFwdTCPErrorWrite.Add(1)
		return ctxOrErr(err)
	}

	metricDNSFwdTCPWrote.Add(1)

	// Read the header length back from the server
	var length uint16
	if err := binary.Read(conn, binary.BigEndian, &length); err != nil {
		metricDNSFwdTCPErrorRead.Add(1)
		return ctxOrErr(err)
	}

	// Now read the response
	out := make([]byte, length)
	n, err := io.ReadFull(conn, out)
	if err != nil {
		metricDNSFwdTCPErrorRead.Add(1)
		return ctxOrErr(err)
	}

	if n < int(length) {
		f.logf("sendTCP: packet too small (%d bytes)", n)
		return nil, io.ErrUnexpectedEOF
	}
	out = out[:n]
	txid := getTxID(out)
	if txid != fq.txid {
		metricDNSFwdTCPErrorTxID.Add(1)
		return nil, errTxIDMismatch
	}

	rcode := getRCode(out)

	// don't forward transient errors back to the client when the server fails
	switch rcode {
	case dns.RCodeServerFailure:
		f.logf("sendTCP: response code indicating server failure: %d", rcode)
		metricDNSFwdTCPErrorServer.Add(1)
		return nil, rcodeResponseError{dns.RCodeServerFailure, out}
	case dns.RCodeRefused:
		// treat REFUSED as a soft error so other resolvers in the race can respond
		f.logf("sendTCP: response code indicating refusal: %d", rcode)
		metricDNSFwdTCPErrorRefused.Add(1)
		return nil, rcodeResponseError{dns.RCodeRefused, out}
	}

	// TODO(andrew): do we need to do this?
	//clampEDNSSize(out, maxResponseBytes)
	metricDNSFwdTCPSuccess.Add(1)
	return out, nil
}

// applySchemes resolves any custom-scheme entries in rrs using the provided
// scheme handlers, returning the resulting slice. Entries whose handler returns
// an error or empty string are dropped. Entries with no registered scheme pass
// through unchanged. If schemes is nil, rrs is returned as-is.
func applySchemes(logf logger.Logf, rrs []resolverAndDelay, schemes views.Map[string, CustomSchemeHandler]) []resolverAndDelay {
	if schemes.IsNil() {
		return rrs
	}
	var result []resolverAndDelay
	for i, rr := range rrs {
		scheme, _, hasColon := strings.Cut(rr.name.Addr, ":")
		handler, isCustom := schemes.GetOk(scheme)
		if !hasColon || !isCustom {
			if result != nil {
				result = append(result, rr)
			}
			continue
		}
		// Avoid making a results slice in the common case where there
		// are no custom scheme resolvers.
		if result == nil {
			result = make([]resolverAndDelay, i, len(rrs))
			copy(result, rrs)
		}
		newAddr, err := handler(rr.name.Addr)
		if err != nil {
			logf("error from custom scheme handler, skipping resolver : %v", err)
		}
		if err != nil || newAddr == "" {
			continue
		}
		newResolver := *rr.name
		newResolver.Addr = newAddr
		result = append(result, resolverAndDelay{name: &newResolver, startDelay: rr.startDelay})
	}
	// If we didn't have any custom schemes, return the original rrs.
	if result == nil {
		return rrs
	}
	return result
}

// resolvers returns the resolvers to use for domain.
func (f *forwarder) resolvers(domain dnsname.FQDN) []resolverAndDelay {
	f.mu.Lock()
	routes := f.routes
	cloudHostFallback := f.cloudHostFallback
	schemes := f.schemeCacheLocked()
	f.mu.Unlock()

	for _, route := range routes {
		if route.Suffix != "." && !route.Suffix.Contains(domain) {
			continue
		}
		resolved := applySchemes(f.logf, route.Resolvers, schemes)
		// If scheme resolution filtered out all resolvers from a non-empty
		// route, fall through to the next matching route. If the resolvers
		// were configured to be empty allow resolved to be empty.
		if len(resolved) > 0 || len(route.Resolvers) == 0 {
			return resolved
		}
	}
	return cloudHostFallback // or nil if no fallback
}

// HasConfiguredRouteFor reports whether a configured split or global (".")
// DNS route matches name. Ambient cloud-host fallback resolvers are
// excluded.
func (f *forwarder) HasConfiguredRouteFor(name dnsname.FQDN) bool {
	f.mu.Lock()
	routes := f.routes
	f.mu.Unlock()
	for _, route := range routes {
		if route.ambient {
			continue
		}
		if route.Suffix == "." || route.Suffix.Contains(name) {
			return true
		}
	}
	return false
}

// hasRouteFor reports whether name matches any specific suffix route (including
// ambient cloud suffix routes such as GCP's "internal.") or a non-ambient
// global (".") route.
func (f *forwarder) hasRouteFor(name dnsname.FQDN) bool {
	f.mu.Lock()
	routes := f.routes
	f.mu.Unlock()
	for _, route := range routes {
		if route.Suffix == "." {
			if !route.ambient {
				return true
			}
			continue
		}
		if route.Suffix.Contains(name) {
			return true
		}
	}
	return false
}

// GetUpstreamResolvers returns the resolvers that would be used to resolve
// the given FQDN.
func (f *forwarder) GetUpstreamResolvers(name dnsname.FQDN) []*dnstype.Resolver {
	resolvers := f.resolvers(name)
	upstreamResolvers := make([]*dnstype.Resolver, 0, len(resolvers))
	for _, r := range resolvers {
		upstreamResolvers = append(upstreamResolvers, r.name)
	}
	return upstreamResolvers
}

// RegisterCustomScheme adds a [CustomSchemeHandler] that is called to provide
// an updated address when a [dnstype.Resolver.Addr] uses that scheme.
func (f *forwarder) RegisterCustomScheme(scheme string, h CustomSchemeHandler) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.schemes[scheme]; ok {
		return fmt.Errorf("scheme %q already registered", scheme)
	}
	f.invalidateSchemeCacheLocked()
	mak.Set(&f.schemes, scheme, h)
	return nil
}

// invalidateSchemeCacheLocked clears f.schemeCache so that it will be rebuilt
// on the next call to f.schemeCacheLocked().
func (f *forwarder) invalidateSchemeCacheLocked() {
	f.schemeCache = views.Map[string, CustomSchemeHandler]{}
}

// schemeCacheLocked returns an immutable copy of f.schemes that can be used
// after mu is unlocked.
func (f *forwarder) schemeCacheLocked() views.Map[string, CustomSchemeHandler] {
	if !f.schemeCache.IsNil() {
		return f.schemeCache
	}
	if f.schemes == nil {
		return f.schemeCache // returns a nil view
	}
	// Regenerate the cache
	f.schemeCache = views.MapOf(maps.Clone(f.schemes))
	return f.schemeCache
}

// forwardQuery is information and state about a forwarded DNS query that's
// being sent to 1 or more upstreams.
//
// In the case of racing against multiple equivalent upstreams
// (e.g. Google or CloudFlare's 4 DNS IPs: 2 IPv4 + 2 IPv6), this type
// handles racing them more intelligently than just blasting away 4
// queries at once.
type forwardQuery struct {
	txid   txid
	packet []byte
	family string // "tcp" or "udp"
	src    netip.AddrPort

	// closeOnCtxDone lets send register values to Close if the
	// caller's ctx expires. This avoids send from allocating its
	// own waiting goroutine to interrupt the ReadFrom, as memory
	// is tight on iOS and we want the number of pending DNS
	// lookups to be bursty without too much associated
	// goroutine/memory cost.
	closeOnCtxDone *closePool

	// TODO(bradfitz): add race delay state:
	// mu sync.Mutex
	// ...
}

// forwardWithDestChan forwards the query to all upstream nameservers
// and waits for the first response.
//
// It either sends to responseChan and returns nil, or returns a
// non-nil error (without sending to the channel).
//
// If resolvers is non-empty, it's used explicitly (notably, for exit
// node DNS proxy queries), otherwise f.resolvers is used.
func (f *forwarder) forwardWithDestChan(ctx context.Context, query packet, responseChan chan<- *Response, resolvers ...resolverAndDelay) error {
	return f.forwardWithDestChanOpts(ctx, query, responseChan, true, resolvers...)
}

// forwardWithDestChanNoHealth behaves like forwardWithDestChan without
// updating the dnsForwarderFailing health warnable. It is used for host OS
// resolver fallback queries that have no configured Tailscale DNS route.
func (f *forwarder) forwardWithDestChanNoHealth(ctx context.Context, query packet, responseChan chan<- *Response, resolvers ...resolverAndDelay) error {
	return f.forwardWithDestChanOpts(ctx, query, responseChan, false, resolvers...)
}

func (f *forwarder) forwardWithDestChanOpts(ctx context.Context, query packet, responseChan chan<- *Response, trackHealth bool, resolvers ...resolverAndDelay) error {
	metricDNSFwd.Add(1)
	domain, typ, err := nameFromQuery(query.bs)
	if err != nil {
		metricDNSFwdErrorName.Add(1)
		return err
	}

	// Guarantee that the ctx we use below is done when this function returns.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Drop DNS service discovery spam, primarily for battery life
	// on mobile.  Things like Spotify on iOS generate this traffic,
	// when browsing for LAN devices.  But even when filtering this
	// out, playing on Sonos still works.
	if hasRDNSBonjourPrefix(domain) {
		metricDNSFwdDropBonjour.Add(1)
		res, err := nxDomainResponse(query)
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting to send NXDOMAIN: %w", ctx.Err())
		case responseChan <- &Response{Bs: res.bs}:
			return nil
		}
	}

	if fl := fwdLogAtomic.Load(); fl != nil {
		fl.addName(string(domain))
	}

	clampEDNSSize(query.bs, maxResponseBytes)

	if len(resolvers) == 0 {
		resolvers = f.resolvers(domain)
		if len(resolvers) == 0 {
			// No upstream resolver for this name isn't a forwarder failure:
			// it's split DNS / a name we weren't asked to handle. Count it
			// rather than raising dnsForwarderFailing, which is reserved for
			// resolvers we found but couldn't reach. See tailscale/tailscale#19931.
			metricDNSFwdErrorNoUpstream.Add(1)
			f.logf("no upstream resolvers set, returning SERVFAIL")

			res, err := servfailResponse(query)
			if err != nil {
				return err
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("waiting to send SERVFAIL: %w", ctx.Err())
			case responseChan <- &Response{Bs: res.bs}:
				return nil
			}
		} else if trackHealth {
			f.health.SetHealthy(dnsForwarderFailing)
		}
	}

	fq := &forwardQuery{
		txid:           getTxID(query.bs),
		packet:         query.bs,
		family:         query.family,
		src:            query.addr,
		closeOnCtxDone: new(closePool),
	}
	defer func() {
		// cancel must run first. The close wakes a blocked reader with
		// net.ErrClosed, which sendUDP counts as an upstream read failure
		// unless ctx is already done.
		cancel()
		fq.closeOnCtxDone.Close()
	}()

	if f.verboseFwd {
		domainSha256 := sha256.Sum256([]byte(domain))
		domainSig := base64.RawStdEncoding.EncodeToString(domainSha256[:3])
		f.logf("request(%d, %v, %d, %s) %d...", fq.txid, typ, len(domain), domainSig, len(fq.packet))
	}

	resc := make(chan *Response, 1) // it's fine buffered or not
	errc := make(chan error, 1)     // it's fine buffered or not too
	raceStart := time.Now()         // when the startDelay of each resolver below starts running
	for i := range resolvers {
		go func(rr *resolverAndDelay) {
			if rr.startDelay > 0 {
				timer := time.NewTimer(rr.startDelay)
				select {
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return
				}
			}
			resb, err := f.send(ctx, fq, *rr)
			if err != nil {
				err = fmt.Errorf("resolving using %q: %w", rr.name.Addr, err)
				select {
				case errc <- err:
				case <-ctx.Done():
				}
				return
			}
			select {
			case resc <- resb:
			case <-ctx.Done():
			}
		}(&resolvers[i])
	}

	// heldErr is the error deliverHeldResponse answers from, and the error
	// returned when no response can be sent. A REFUSED never displaces another
	// error and any other error displaces a REFUSED, so heldErr is a REFUSED
	// only when every resolver refused.
	var heldErr error
	var numErr int

	noteErr := func(err error) {
		numErr++
		if heldErr == nil || (errors.Is(heldErr, errRefused) && !errors.Is(err, errRefused)) {
			heldErr = err
		}
	}

	// deliverSuccess gives the client an upstream's successful response.
	deliverSuccess := func(v *Response) error {
		select {
		case <-ctx.Done():
			metricDNSFwdErrorContext.Add(1)
			return fmt.Errorf("waiting to send response: %w", ctx.Err())
		case responseChan <- v:
			if f.verboseFwd {
				f.logf("response(%d, %v, %d) = %d, nil", fq.txid, typ, len(domain), len(v.Bs))
			}
			metricDNSFwdSuccess.Add(1)
			if trackHealth {
				f.health.SetHealthy(dnsForwarderFailing)
			}
			return nil
		}
	}

	// deliverHeldResponse gives the client the upstream response heldErr
	// carries, or a synthesized SERVFAIL when it carries none. Like
	// forwardWithDestChan, it either sends to responseChan and returns nil, or
	// returns heldErr without sending.
	deliverHeldResponse := func() error {
		var res *Response
		if rcodeErr, ok := errors.AsType[rcodeResponseError](heldErr); ok {
			res = &Response{Bs: rcodeErr.res}
		} else {
			r, err := servfailResponse(query)
			if err != nil {
				f.logf("building servfail response: %v", err)
				return heldErr
			}
			res = &Response{Bs: r.bs}
		}
		select {
		case <-ctx.Done():
			metricDNSFwdErrorContext.Add(1)
			metricDNSFwdErrorContextGotError.Add(1)
			var resolverAddrs []string
			for _, rr := range resolvers {
				resolverAddrs = append(resolverAddrs, rr.name.Addr)
			}
			if trackHealth && f.acceptDNS {
				f.health.SetUnhealthy(dnsForwarderFailing, health.Args{health.ArgDNSServers: strings.Join(resolverAddrs, ",")})
			}
		case responseChan <- res:
			if f.verboseFwd {
				f.logf("forwarder response(%d, %v, %d) = %d, %v", fq.txid, typ, len(domain), len(res.Bs), heldErr)
			}
			return nil
		}
		return heldErr
	}

	// holdC stays nil, and a nil channel never fires, until an rcode error
	// arrives with an upstream response to hold.
	var holdC <-chan time.Time

	for {
		select {
		case v := <-resc:
			return deliverSuccess(v)
		case err := <-errc:
			noteErr(err)
			if numErr == len(resolvers) {
				return deliverHeldResponse()
			}
			// Hold this upstream's response in case nothing better arrives.
			if _, ok := errors.AsType[rcodeResponseError](err); ok && holdC == nil {
				timer := time.NewTimer(rcodeHoldDelay(resolvers, time.Since(raceStart)))
				defer timer.Stop()
				holdC = timer.C
			}
		case <-holdC:
			// The select above may have picked the timer over an answer or an
			// error that was ready at the same time. Take those first.
			select {
			case v := <-resc:
				return deliverSuccess(v)
			default:
			}
		drain:
			for {
				select {
				case err := <-errc:
					noteErr(err)
				default:
					break drain
				}
			}
			return deliverHeldResponse()
		case <-ctx.Done():
			metricDNSFwdErrorContext.Add(1)
			if heldErr != nil {
				metricDNSFwdErrorContextGotError.Add(1)
				return heldErr
			}

			// If we haven't got an error or a successful response,
			// include all resolvers in the error message so we can
			// at least see what servers we're trying to query.
			var resolverAddrs []string
			for _, rr := range resolvers {
				resolverAddrs = append(resolverAddrs, rr.name.Addr)
			}
			if trackHealth && f.acceptDNS {
				f.health.SetUnhealthy(dnsForwarderFailing, health.Args{health.ArgDNSServers: strings.Join(resolverAddrs, ",")})
			}
			return fmt.Errorf("waiting for response or error from %v: %w", resolverAddrs, ctx.Err())
		}
	}
}

var initListenConfig func(_ *net.ListenConfig, _ *netmon.Monitor, tunName string) error

// rcodeHoldDelay returns how much longer to hold an upstream REFUSED or
// SERVFAIL before giving it to the client. The hold ends rcodeHoldGrace after
// the last resolver's startDelay. elapsed is how long ago the resolvers were
// started.
func rcodeHoldDelay(resolvers []resolverAndDelay, elapsed time.Duration) time.Duration {
	var lastStart time.Duration
	for _, rr := range resolvers {
		lastStart = max(lastStart, rr.startDelay)
	}
	return max(lastStart+rcodeHoldGrace-elapsed, 0)
}

// nameFromQuery extracts the normalized query name from bs.
func nameFromQuery(bs []byte) (dnsname.FQDN, dns.Type, error) {
	var parser dns.Parser

	hdr, err := parser.Start(bs)
	if err != nil {
		return "", 0, err
	}
	if hdr.Response {
		return "", 0, errNotQuery
	}

	q, err := parser.Question()
	if err != nil {
		return "", 0, err
	}

	n := q.Name.Data[:q.Name.Length]
	fqdn, err := dnsname.ToFQDN(rawNameToLower(n))
	if err != nil {
		return "", 0, err
	}
	return fqdn, q.Type, nil
}

// nxDomainResponse returns an NXDomain DNS reply for the provided request.
func nxDomainResponse(req packet) (res packet, err error) {
	p := dnsParserPool.Get().(*dnsParser)
	defer dnsParserPool.Put(p)

	if err := p.parseQuery(req.bs); err != nil {
		return packet{}, err
	}

	h := p.Header
	h.Response = true
	h.RecursionAvailable = h.RecursionDesired
	h.RCode = dns.RCodeNameError
	b := dns.NewBuilder(nil, h)
	// TODO(bradfitz): should we add an SOA record in the Authority
	// section too? (for the nxdomain negative caching TTL)
	// For which zone? Does iOS care?
	b.StartQuestions()
	b.Question(p.Question)
	res.bs, err = b.Finish()
	res.addr = req.addr
	return res, err
}

// servfailResponse returns a SERVFAIL error reply for the provided request.
func servfailResponse(req packet) (res packet, err error) {
	p := dnsParserPool.Get().(*dnsParser)
	defer dnsParserPool.Put(p)

	if err := p.parseQuery(req.bs); err != nil {
		return packet{}, err
	}

	h := p.Header
	h.Response = true
	h.Authoritative = true
	h.RCode = dns.RCodeServerFailure
	b := dns.NewBuilder(nil, h)
	b.StartQuestions()
	b.Question(p.Question)
	res.bs, err = b.Finish()
	res.addr = req.addr
	return res, err
}

// closePool is a dynamic set of io.Closers to close as a group.
// It's intended to be Closed at most once.
//
// The zero value is ready for use.
type closePool struct {
	mu     sync.Mutex
	m      map[io.Closer]bool
	closed bool
}

func (p *closePool) Add(c io.Closer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		c.Close()
		return
	}
	if p.m == nil {
		p.m = map[io.Closer]bool{}
	}
	p.m[c] = true
}

func (p *closePool) Remove(c io.Closer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	delete(p.m, c)
}

func (p *closePool) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	for c := range p.m {
		c.Close()
	}
	return nil
}

// DoHMetadata captures data about the HTTP
// request and response when a DNS request is
// forwarded to a DoH server, e.g. PeerAPI DoH for
// exit nodes or app connectors.
//
// As of 2026-09-24, the only known consumer is
// feature/conn25, which uses the data to track
// which app connector served a DNS request for
// a client, and to extract authorization tokens
// from the response headers, which it then uses
// in further communication with the connector.
type DoHMetadata struct {
	// RequestURL is the URL of the DoH request
	// that produced the response.
	// It is passed as a pointer to avoid allocations.
	// It should not be modified.
	RequestURL *url.URL
	// ResponseHeader is the DoH HTTP response headers.
	// It references the actual headers which may or may
	// not have been sent to the HTTP client.
	// It should not be modified.
	ResponseHeader http.Header
}

// Response is a DNS response in bytes, along with metadata
// from the DoH server that served it, if it was served
// by a DoH server.
type Response struct {
	// Bs is the wire-encoded DNS response.
	Bs []byte
	// DoHMeta is non-nil if the response came
	// from a DoH server, and nil otherwise.
	DoHMeta *DoHMetadata
}
