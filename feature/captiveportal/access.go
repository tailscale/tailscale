// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package captiveportal

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/net/dns"
	"tailscale.com/net/dns/resolver"
	"tailscale.com/net/netmon"
	"tailscale.com/net/routelimits"
	"tailscale.com/net/tsaddr"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/util/clientmetric"
	"tailscale.com/util/coalescedop"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/syspolicy/pkey"
)

const (
	// minPortalAddrTTL and maxPortalAddrTTL bound how long an address stays
	// in [portalAccess] after a DNS answer or a detection mentions it.
	minPortalAddrTTL = time.Minute
	maxPortalAddrTTL = 5 * time.Minute

	// maxPortalAddrs is how many addresses [portalAccess] tracks at most,
	// and maxPortalAddrsPerAnswer how many it takes from one DNS answer.
	maxPortalAddrs          = 256
	maxPortalAddrsPerAnswer = 16

	// portalVisitWindow is how long a visit to the captive portal lasts
	// after the last connection made to it.
	portalVisitWindow = 2 * time.Minute

	// maxLoggedOnLinkAddrs is how many on-link addresses that weren't
	// reached during a visit are logged.
	maxLoggedOnLinkAddrs = 16
)

var (
	// Each time a captive portal is detected, access to it starts,
	// or doesn't for one of the reasons below.
	metricAccessStarted     = clientmetric.NewCounter("captiveportal_access_started")
	metricAccessDisabled    = clientmetric.NewCounter("captiveportal_access_disabled")    // by a node attribute
	metricAccessDenied      = clientmetric.NewCounter("captiveportal_access_denied")      // by the always-on policy
	metricAccessUnsupported = clientmetric.NewCounter("captiveportal_access_unsupported") // by this node's configuration

	metricVisitStarted     = clientmetric.NewCounter("captiveportal_access_visit_started")
	metricVisitAudited     = clientmetric.NewCounter("captiveportal_access_visit_audited")
	metricVisitAuditFailed = clientmetric.NewCounter("captiveportal_access_visit_audit_failed")

	// Connections proxied outside the tunnel.
	metricConn       = clientmetric.NewCounter("captiveportal_access_conn")
	metricPortalConn = clientmetric.NewCounter("captiveportal_access_conn_portal") // to the login page's host
	metricOpenConns  = clientmetric.NewGauge("captiveportal_access_conns_open")

	// Addresses that the link's resolvers or a detection named.
	metricAddrAdded              = clientmetric.NewCounter("captiveportal_access_addr_added")
	metricAddrRejectedDisallowed = clientmetric.NewCounter("captiveportal_access_addr_rejected_disallowed")
	metricAddrRejectedNoFamily   = clientmetric.NewCounter("captiveportal_access_addr_rejected_no_address_family")
	metricAddrRejectedPeerRoute  = clientmetric.NewCounter("captiveportal_access_addr_rejected_peer_route")
	metricAddrRejectedLimit      = clientmetric.NewCounter("captiveportal_access_addr_rejected_limit")

	// Answers from the link's resolvers, and those of them
	// that named no address of the name they were asked about.
	metricAnswer        = clientmetric.NewCounter("captiveportal_access_answer")
	metricAnswerNoAddrs = clientmetric.NewCounter("captiveportal_access_answer_no_addrs")
)

// portalAccess lets this machine reach a detected captive portal while
// Tailscale DNS, an exit node or accepted subnet routes are in the way.
//
// While a captive portal is detected, only the host of its login page is
// resolved by the network link's own resolvers, and only this machine's TCP
// connections to its addresses are proxied outside the tunnel.
//
// While the captive portal is being visited, which is when connections are
// being made to it, any name that matches no tailnet DNS route is resolved
// by the link's resolvers, and connections to the addresses they return are
// proxied too, as logging in may involve other hosts.
type portalAccess struct {
	e *Extension

	// visitOp serializes and coalesces calls to [portalAccess.updateVisit].
	visitOp *coalescedop.CoalescedOp

	mu syncs.Mutex // held while starting, ending or changing the visit state
	// stop, if non-nil, undoes what startLocked did.
	stop       func()
	dnsManager *dns.Manager       // while started
	egress     directEgressSetter // while started
	portalURL  string             // of the login page
	visitTimer *time.Timer        // ends the visit; nil if not visiting
	// auditFailedAt is when recording a visit for audit last failed.
	auditFailedAt time.Time
	// notStartedReason is why startLocked last didn't start, for logging.
	notStartedReason string
	startedAt        time.Time // when startLocked last started
	visitStartedAt   time.Time
	visits           int // since startedAt

	addrsMu syncs.Mutex
	// active is whether addresses are being added.
	active bool
	// portalHost is the host of the login page, if it's not an IP address,
	// and portalPort its port.
	portalHost dnsname.FQDN
	portalPort uint16
	// visiting is whether the captive portal is being visited,
	// and lastVisit when a connection was last made to it.
	visiting  bool
	lastVisit time.Time
	// addrs are the addresses reached outside the tunnel.
	addrs map[netip.Addr]portalAddr
	// openConns are how many connections are being proxied to each address.
	// An address doesn't expire while it has any.
	openConns map[netip.Addr]int
	// stats count what happened since access started,
	// and visitStats since the visit did.
	stats, visitStats accessStats
	// onLink are the subnets of this machine's non-Tailscale interfaces
	// as of the start of the visit, and loggedOnLink the addresses in
	// them that weren't reached and have been logged.
	onLink       []netip.Prefix
	loggedOnLink map[netip.Addr]bool
}

// portalAddr is an address reached outside the tunnel.
type portalAddr struct {
	expiry time.Time // when it stops being one
	portal bool      // whether it is an address of the login page's host
}

// accessStats count connections and addresses, for logging.
type accessStats struct {
	conns       int // connections proxied
	portalConns int // of them, to the login page's host
	addrs       int // addresses added
	rejected    int // addresses not added
}

func (st accessStats) String() string {
	return fmt.Sprintf("%d connections proxied (%d to the login page's host), %d addresses added, %d rejected",
		st.conns, st.portalConns, st.addrs, st.rejected)
}

// directEgressSetter is implemented by [tailscale.com/wgengine/netstack.Impl].
type directEgressSetter interface {
	SetDirectEgressIPFunc(isIP func(netip.Addr) bool, onConn func(netip.AddrPort) (onClose func()))
}

// alwaysOnPolicy reports whether access to a captive portal is allowed by
// policy, and whether a visit to it must be recorded for audit. In always-on
// mode, it is only allowed as an exception.
func (a *portalAccess) alwaysOnPolicy() (allowed, audit bool) {
	policy := a.e.sb.Sys().PolicyClientOrDefault()
	if alwaysOn, _ := policy.GetBoolean(pkey.AlwaysOn, false); !alwaysOn {
		return true, false
	}
	if ok, _ := policy.GetBoolean(pkey.AlwaysOnAllowCaptivePortalLogin, false); ok {
		return true, true
	}
	ok, _ := policy.GetBoolean(pkey.AlwaysOnOverrideWithReason, false)
	return ok, ok
}

// state returns the [argPortalAccess] value for the current state:
// [portalAccessActive] during a visit, [portalAccessAvailable] if an address
// of the login page's host is reached outside the tunnel, or "" otherwise.
func (a *portalAccess) state() string {
	a.addrsMu.Lock()
	defer a.addrsMu.Unlock()
	if !a.active {
		return ""
	}
	if a.visiting {
		return portalAccessActive
	}
	for _, pa := range a.addrs {
		if pa.portal {
			return portalAccessAvailable
		}
	}
	return ""
}

// setPortal begins providing access to the captive portal with the given
// login page, unless disabled or not supported by this node's configuration,
// or updates the login page if it already does.
func (a *portalAccess) setPortal(ctx context.Context, portalURL string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ctx.Err() != nil {
		return // shutting down
	}
	started := false
	if a.stop == nil {
		reason := a.startLocked()
		if reason != "" {
			if reason != a.notStartedReason {
				a.e.logf("captive portal access: not started: %s", reason)
			}
			a.notStartedReason = reason
			return
		}
		a.notStartedReason = ""
		started = true
	}
	a.portalURL = portalURL

	var host dnsname.FQDN
	var ip netip.Addr
	var port uint16
	if u, err := url.Parse(portalURL); err == nil {
		if ip, err = netip.ParseAddr(u.Hostname()); err != nil {
			// Lowercase, as the forwarder matches names that way.
			host, _ = dnsname.ToFQDN(strings.ToLower(u.Hostname()))
		}
		port = 80
		if u.Scheme == "https" {
			port = 443
		}
		if p, err := strconv.ParseUint(u.Port(), 10, 16); err == nil {
			port = uint16(p)
		}
	}
	a.addrsMu.Lock()
	hostChanged := a.portalHost != host
	portChanged := a.portalPort != port
	a.portalHost = host
	a.portalPort = port
	visiting := a.visiting
	a.addrsMu.Unlock()

	if hostChanged || portChanged || started {
		// Not the URL itself, which may identify the user or the device.
		switch {
		case host != "":
			a.e.logf("captive portal access: login page is at %s port %d", host.WithoutTrailingDot(), port)
		case ip.IsValid():
			a.e.logf("captive portal access: login page is at %v port %d", ip, port)
		default:
			a.e.logf("captive portal access: login page is unknown; nothing is reached outside the tunnel")
		}
	}
	if ip.IsValid() {
		a.add(ip, maxPortalAddrTTL, true)
	}
	if hostChanged && !visiting {
		a.useLinkResolversLocked(false)
	}
	if host != "" {
		a.resolvePortalHost(ctx, host)
	}
}

// startLocked begins providing access,
// or returns the reason why it didn't.
func (a *portalAccess) startLocked() (notStartedReason string) {
	sys := a.e.sb.Sys()
	if sys.ControlKnobs().DisableCaptivePortalAccess.Load() {
		metricAccessDisabled.Add(1)
		return "disabled by a node attribute"
	}
	allowed, audit := a.alwaysOnPolicy()
	if !allowed {
		metricAccessDenied.Add(1)
		return "not allowed by the always-on policy"
	}
	dnsManager, ok := sys.DNSManager.GetOK()
	if !ok {
		metricAccessUnsupported.Add(1)
		return "no DNS manager"
	}
	var egress directEgressSetter
	if ns, ok := sys.Netstack.GetOK(); ok {
		egress, _ = ns.(directEgressSetter)
	}
	if egress == nil {
		metricAccessUnsupported.Add(1)
		return "no netstack"
	}

	metricAccessStarted.Add(1)
	a.e.logf("captive portal access: started (visits audited: %v)", audit)
	a.startedAt = time.Now()
	a.visits = 0
	a.dnsManager, a.egress = dnsManager, egress
	a.setActive(true)
	removeObserver := dnsManager.AddQueryResponseObserver(a.observeDNSResponse)
	egress.SetDirectEgressIPFunc(a.contains, a.noteConn)
	a.stop = func() {
		a.endVisitLocked()
		if err := dnsManager.SetLinkResolverUse(dns.LinkResolverUse{}); err != nil {
			a.e.logf("captive portal access: restoring resolvers: %v", err)
		}
		removeObserver()
		a.setActive(false)
		egress.SetDirectEgressIPFunc(nil, nil)
		// The link's resolvers may have lied about any name.
		if err := dnsManager.FlushCaches(); err != nil {
			a.e.logf("captive portal access: flushing DNS caches: %v", err)
		}
		a.addrsMu.Lock()
		stats := a.stats
		a.addrsMu.Unlock()
		a.e.logf("captive portal access: ended after %v: %d visits, %v",
			time.Since(a.startedAt).Round(time.Second), a.visits, stats)
	}
	return ""
}

// end stops providing access to the captive portal.
func (a *portalAccess) end() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stop != nil {
		a.stop()
		a.stop = nil
	}
}

// setActive sets whether addresses are being added,
// and forgets them all when they are not.
func (a *portalAccess) setActive(active bool) {
	a.addrsMu.Lock()
	defer a.addrsMu.Unlock()
	a.active = active
	if active {
		a.stats = accessStats{}
	} else {
		a.portalHost = ""
		a.portalPort = 0
		a.lastVisit = time.Time{}
		clear(a.addrs)
	}
}

// useLinkResolversLocked has the network link's resolvers resolve any name
// that matches no tailnet DNS route if visiting, or only the login page's
// host otherwise.
func (a *portalAccess) useLinkResolversLocked(visiting bool) {
	a.addrsMu.Lock()
	host := a.portalHost
	a.addrsMu.Unlock()

	use := dns.LinkResolverUse{AllNames: visiting}
	if host != "" && !visiting {
		use.Names = []dnsname.FQDN{host}
	}
	if err := a.dnsManager.SetLinkResolverUse(use); err != nil {
		a.e.logf("captive portal access: using link resolvers: %v", err)
	}
}

// resolvePortalHost resolves the host of the login page.
// The answers reach observeDNSResponse like those to any other query.
func (a *portalAccess) resolvePortalHost(ctx context.Context, host dnsname.FQDN) {
	name, err := dnsmessage.NewName(host.WithTrailingDot())
	if err != nil {
		return
	}
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{RecursionDesired: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: name, Type: typ, Class: dnsmessage.ClassINET})
		query, err := b.Finish()
		if err != nil {
			return
		}
		go a.dnsManager.Query(ctx, query, "tcp", netip.AddrPort{})
	}
}

// observeDNSResponse adds the addresses that the network link's resolvers
// returned for the name they were asked about. Unless the captive portal
// is being visited, that name must be the host of the login page.
func (a *portalAccess) observeDNSResponse(res *resolver.Response) {
	if !res.LinkResolver {
		return
	}
	var p dnsmessage.Parser
	if _, err := p.Start(res.Bs); err != nil {
		return
	}
	q, err := p.Question()
	if err != nil {
		return
	}
	if err := p.SkipAllQuestions(); err != nil {
		return
	}
	qname := strings.ToLower(q.Name.String())

	a.addrsMu.Lock()
	isPortalHost := a.portalHost != "" && qname == strings.ToLower(a.portalHost.WithTrailingDot())
	visiting := a.visiting
	a.addrsMu.Unlock()
	if !isPortalHost && !visiting {
		return
	}
	metricAnswer.Add(1)

	type addrRecord struct {
		owner string
		ip    netip.Addr
		ttl   time.Duration
	}
	var addrs []addrRecord
	cnames := make(map[string]string) // lowercase owner name to target
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			break
		}
		owner := strings.ToLower(h.Name.String())
		ttl := time.Duration(h.TTL) * time.Second
		switch h.Type {
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return
			}
			cnames[owner] = strings.ToLower(r.CNAME.String())
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return
			}
			addrs = append(addrs, addrRecord{owner, netip.AddrFrom4(r.A), ttl})
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return
			}
			addrs = append(addrs, addrRecord{owner, netip.AddrFrom16(r.AAAA), ttl})
		default:
			if err := p.SkipAnswer(); err != nil {
				return
			}
		}
	}

	// Only take the addresses of the name that was asked about,
	// which the resolver may have given as a chain of aliases.
	names := map[string]bool{qname: true}
	for name := qname; ; {
		target, ok := cnames[name]
		if !ok || names[target] {
			break
		}
		names[target] = true
		name = target
	}
	n := 0
	for _, r := range addrs {
		if names[r.owner] && n < maxPortalAddrsPerAnswer {
			a.add(r.ip, r.ttl, isPortalHost)
			n++
		}
	}
	if n == 0 {
		metricAnswerNoAddrs.Add(1)
		if isPortalHost && len(addrs) > 0 {
			a.e.logf("captive portal access: ignored an answer with %d addresses, none for the login page's host", len(addrs))
		}
	}
}

// add adds ip for ttl, bounded by [minPortalAddrTTL] and
// [maxPortalAddrTTL], if it may be reached outside the tunnel.
// The portal argument is whether ip is an address of the login page's host.
func (a *portalAccess) add(ip netip.Addr, ttl time.Duration, portal bool) {
	ip = ip.Unmap()
	rejected := a.whyNotEgressDirectly(ip)
	now := time.Now()
	expiry := now.Add(min(max(ttl, minPortalAddrTTL), maxPortalAddrTTL))

	a.addrsMu.Lock()
	if !a.active {
		a.addrsMu.Unlock()
		return
	}
	old, ok := a.addrs[ip]
	if rejected == nil && !ok && len(a.addrs) >= maxPortalAddrs {
		for other, pa := range a.addrs {
			if !now.Before(pa.expiry) && a.openConns[other] == 0 {
				delete(a.addrs, other)
			}
		}
		if len(a.addrs) >= maxPortalAddrs {
			rejected = &addrRejection{"too many addresses", metricAddrRejectedLimit}
		}
	}
	if rejected == nil {
		if a.addrs == nil {
			a.addrs = make(map[netip.Addr]portalAddr)
		}
		a.addrs[ip] = portalAddr{expiry: expiry, portal: portal || old.portal}
	}
	isNew := rejected == nil && (!ok || portal && !old.portal)
	for _, st := range []*accessStats{&a.stats, &a.visitStats} {
		switch {
		case rejected != nil:
			st.rejected++
		case isNew:
			st.addrs++
		}
	}
	a.addrsMu.Unlock()

	// Only the login page's addresses are logged,
	// as the others tell which sites this machine's user visits.
	switch {
	case rejected != nil:
		rejected.metric.Add(1)
		if portal {
			a.e.logf("captive portal access: login page address %v isn't reached outside the tunnel: %s", ip, rejected.reason)
		}
	case isNew:
		metricAddrAdded.Add(1)
		if portal {
			a.e.logf("captive portal access: login page address %v is reached outside the tunnel", ip)
			a.e.updateWarning()
		}
	}
}

// contains reports whether ip is reached outside the tunnel.
// Netstack calls it for the packets of this machine's TCP connections.
func (a *portalAccess) contains(ip netip.Addr) bool {
	a.addrsMu.Lock()
	pa, ok := a.addrs[ip]
	ok = ok && (time.Now().Before(pa.expiry) || a.openConns[ip] > 0)
	// Possibly a later page of the captive portal
	// that the browser was given by address.
	logOnLink := !ok && a.visiting && len(a.loggedOnLink) < maxLoggedOnLinkAddrs &&
		!a.loggedOnLink[ip] && containsAddr(a.onLink, ip)
	if logOnLink {
		a.loggedOnLink[ip] = true
	}
	a.addrsMu.Unlock()

	if logOnLink {
		a.e.logf("captive portal access: on-link address %v isn't reached outside the tunnel: not named by the link's resolvers", ip)
	}
	return ok
}

// noteConn starts a visit if dst is the login page's host and port,
// or extends the visit if dst is that host. Netstack calls it for each
// connection that it starts proxying, so stray packets, failed connections
// and idle ones don't count as a visit. Nor do connections that other
// software makes to another port of the same host, such as a gateway's.
//
// Netstack calls the returned func when the connection is closed.
func (a *portalAccess) noteConn(dst netip.AddrPort) (onClose func()) {
	ip := dst.Addr()
	now := time.Now()
	a.addrsMu.Lock()
	portal := a.addrs[ip].portal
	if a.openConns == nil {
		a.openConns = make(map[netip.Addr]int)
	}
	a.openConns[ip]++
	for _, st := range []*accessStats{&a.stats, &a.visitStats} {
		st.conns++
		if portal {
			st.portalConns++
		}
	}
	startVisit := portal && !a.visiting && dst.Port() == a.portalPort
	if portal && a.visiting || startVisit {
		a.lastVisit = now
	}
	a.addrsMu.Unlock()

	metricConn.Add(1)
	metricOpenConns.Add(1)
	if portal {
		metricPortalConn.Add(1)
	}
	if startVisit {
		a.visitOp.Do() // non-blocking; coalesced
	}
	return func() {
		metricOpenConns.Add(-1)
		a.addrsMu.Lock()
		defer a.addrsMu.Unlock()
		if a.openConns[ip]--; a.openConns[ip] <= 0 {
			delete(a.openConns, ip)
		}
	}
}

// updateVisit starts a visit to the captive portal if a connection was
// made to it within [portalVisitWindow], and ends the visit otherwise.
func (a *portalAccess) updateVisit() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stop == nil {
		return
	}
	a.addrsMu.Lock()
	remaining := portalVisitWindow - time.Since(a.lastVisit)
	if remaining <= 0 {
		// Under the same lock, so that noteConn either
		// extends the visit or starts the next one.
		a.visiting = false
	}
	a.addrsMu.Unlock()

	switch {
	case remaining <= 0:
		a.endVisitLocked()
	case a.visitTimer != nil:
		a.visitTimer.Reset(remaining)
	default:
		a.startVisitLocked(remaining)
	}
}

// startVisitLocked starts a visit that ends after d,
// unless more connections are made to the captive portal by then.
func (a *portalAccess) startVisitLocked(d time.Duration) {
	allowed, audit := a.alwaysOnPolicy()
	if !allowed {
		return
	}
	if audit {
		if !a.auditFailedAt.IsZero() && time.Since(a.auditFailedAt) < portalVisitWindow {
			return
		}
		details := fmt.Sprintf("logging in to a captive portal outside the tunnel: %s", a.portalURL)
		if err := a.e.host.AuditLogger()(tailcfg.AuditCaptivePortalLogin, details); err != nil {
			metricVisitAuditFailed.Add(1)
			a.e.logf("captive portal access: not starting a visit that can't be recorded for audit: %v", err)
			a.auditFailedAt = time.Now()
			return
		}
		metricVisitAudited.Add(1)
	}
	metricVisitStarted.Add(1)
	a.visits++
	a.visitStartedAt = time.Now()
	a.e.logf("captive portal access: visit started (audited: %v)", audit)

	var onLink []netip.Prefix
	if netMon, ok := a.e.sb.Sys().NetMon.GetOK(); ok {
		onLink = onLinkPrefixes(netMon.InterfaceState())
	}
	a.addrsMu.Lock()
	a.visiting = true
	a.visitStats = accessStats{}
	a.onLink = onLink
	a.loggedOnLink = make(map[netip.Addr]bool)
	a.addrsMu.Unlock()

	a.useLinkResolversLocked(true)
	a.visitTimer = time.AfterFunc(d, a.visitOp.Do)
	a.e.updateWarning()
}

// endVisitLocked ends the visit, if any, and forgets the addresses
// that aren't the login page's host's.
func (a *portalAccess) endVisitLocked() {
	if a.visitTimer == nil {
		return
	}
	a.visitTimer.Stop()
	a.visitTimer = nil

	a.addrsMu.Lock()
	a.visiting = false
	stats := a.visitStats
	for ip, pa := range a.addrs {
		if !pa.portal {
			delete(a.addrs, ip)
		}
	}
	a.addrsMu.Unlock()
	a.e.logf("captive portal access: visit ended after %v: %v",
		time.Since(a.visitStartedAt).Round(time.Second), stats)

	a.useLinkResolversLocked(false)
	// Setting it again closes the connections proxied during the visit,
	// other than those to the login page's host.
	a.egress.SetDirectEgressIPFunc(a.contains, a.noteConn)
	a.e.updateWarning()
}

// addrRejection is why an address may not be reached outside the tunnel.
type addrRejection struct {
	reason string
	metric *clientmetric.Metric
}

// whyNotEgressDirectly returns nil if ip, as named by the network link's
// resolvers, may be reached outside the tunnel. It may not if the link has
// no address of ip's family to reach it from. A peer's route to it wins,
// unless ip is on the link itself, where captive portals usually are.
func (a *portalAccess) whyNotEgressDirectly(ip netip.Addr) *addrRejection {
	if !ip.IsValid() || routelimits.IsDisallowed(ip) {
		return &addrRejection{"not an address to reach directly", metricAddrRejectedDisallowed}
	}
	var st *netmon.State
	if netMon, ok := a.e.sb.Sys().NetMon.GetOK(); ok {
		st = netMon.InterfaceState()
	}
	if st != nil && !hasAddrFamily(st, ip) {
		return &addrRejection{"the link has no address of its family", metricAddrRejectedNoFamily}
	}
	if !a.e.host.Profiles().CurrentPrefs().RouteAll() {
		return nil // peers' subnet routes aren't used
	}
	routesIP := func(p tailcfg.NodeView) bool { return hasRouteTo(p, ip) }
	if len(a.e.host.NodeBackend().AppendMatchingPeers(nil, routesIP)) == 0 {
		return nil
	}
	if containsAddr(onLinkPrefixes(st), ip) {
		return nil
	}
	return &addrRejection{"a peer routes it and it isn't on the link", metricAddrRejectedPeerRoute}
}

// hasAddrFamily reports whether one of this machine's non-Tailscale
// interfaces has a usable address of the same family as ip.
func hasAddrFamily(st *netmon.State, ip netip.Addr) bool {
	if ip.Is4() {
		return st.HaveV4
	}
	return st.HaveV6
}

// hasRouteTo reports whether peer routes ip, other than as an exit node.
func hasRouteTo(peer tailcfg.NodeView, ip netip.Addr) bool {
	for _, route := range peer.AllowedIPs().All() {
		if route.Bits() != 0 && route.Contains(ip) {
			return true
		}
	}
	return false
}

// onLinkPrefixes returns the subnets of this machine's non-Tailscale interfaces.
func onLinkPrefixes(st *netmon.State) []netip.Prefix {
	if st == nil {
		return nil
	}
	var ret []netip.Prefix
	for _, prefixes := range st.InterfaceIPs {
		for _, pfx := range prefixes {
			if !pfx.IsSingleIP() && !tsaddr.IsTailscaleIP(pfx.Addr()) && !pfx.Addr().IsLoopback() {
				ret = append(ret, pfx.Masked())
			}
		}
	}
	return ret
}

func containsAddr(prefixes []netip.Prefix, ip netip.Addr) bool {
	for _, pfx := range prefixes {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}
