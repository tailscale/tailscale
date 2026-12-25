// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package dnscache contains a minimal DNS cache that makes a bunch of
// assumptions that are only valid for us. Not recommended for general use.
package dnscache

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/feature"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/bakedroots"
	"tailscale.com/net/netx"
	"tailscale.com/syncs"
	"tailscale.com/types/logger"
	"tailscale.com/util/clientmetric"
	"tailscale.com/util/cloudenv"
	"tailscale.com/util/singleflight"
	"tailscale.com/util/testenv"
)

// HookSetCacheDir optionally points to the dnsresolvecache feature's
// function to configure the directory in which resolved IPs are
// persisted to disk. It is called by tailscaled at startup, if the
// feature is linked in.
var HookSetCacheDir feature.Hook[func(dir string, logf logger.Logf)]

// HookPersistResolution optionally points to the dnsresolvecache
// feature's function to record a successful DNS resolution of host
// to disk. The resolver argument is one of the "forward", "cloud",
// or "fallback" resolver source names. The feature defers the actual
// disk write until [HookHostVerified] confirms one of the
// resolution's IPs.
var HookPersistResolution feature.Hook[func(host, resolver string, ips []netip.Addr)]

// HookLookupDiskCache optionally points to the dnsresolvecache
// feature's function to load previously persisted IPs for host from
// disk. It is consulted only after regular DNS resolution has
// failed, before falling back to the DERP-based bootstrap DNS.
var HookLookupDiskCache feature.Hook[func(host string) ([]netip.Addr, bool)]

// HookHostVerified optionally points to the dnsresolvecache
// feature's function to record that a TLS connection to host, at the
// given remote IP, presented a certificate chain that is valid for
// host. That is checked independently of the connection's own TLS
// config, which may deliberately tolerate interception (as the
// control plane Noise connection does). The feature uses this to
// flush a pending resolution of host to disk only once one of its
// IPs has been cryptographically verified to be host.
var HookHostVerified feature.Hook[func(host string, ip netip.Addr)]

// Resolver source names, as passed to [HookPersistResolution] and
// used for deciding fallback behavior in Resolver.lookupIP.
const (
	srcForward  = "forward"  // Resolver.Forward (or the test hook)
	srcCloud    = "cloud"    // cloud host resolver (e.g. GCP metadata resolver)
	srcDisk     = "disk"     // dnsresolvecache disk cache of an earlier resolution
	srcFallback = "fallback" // Resolver.LookupIPFallback (DERP-based bootstrap DNS)
)

// ErrNoFallback is returned (possibly wrapped) by a
// [Resolver.LookupIPFallback] func to say that it doesn't handle the
// requested host, so the Resolver should return its original error
// without logging or counting a fallback attempt.
//
// net/dnsfallback returns it for any host that isn't one of Tailscale's
// own, as part of slowly retiring the DERP-based fallback DNS entirely.
// See https://github.com/tailscale/tailscale/issues/21028.
var ErrNoFallback = errors.New("no fallback DNS for host")

var (
	metricDiskFallbackHit    = clientmetric.NewCounter("dnscache_disk_fallback_hit")
	metricDiskFallbackMiss   = clientmetric.NewCounter("dnscache_disk_fallback_miss")
	metricDERPFallbackOK     = clientmetric.NewCounter("dnscache_derp_fallback_ok")
	metricDERPFallbackDialOK = clientmetric.NewCounter("dnscache_derp_fallback_dial_ok")
)

var zaddr netip.Addr

var single = &Resolver{
	Forward: &net.Resolver{PreferGo: preferGoResolver()},
}

func preferGoResolver() bool {
	// There does not appear to be a local resolver running
	// on iOS, and NetworkExtension is good at isolating DNS.
	// So do not use the Go resolver on macOS/iOS.
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		return false
	}

	// The local resolver is not available on Android.
	if runtime.GOOS == "android" {
		return false
	}

	// Otherwise, the Go resolver is fine and slightly preferred
	// since it's lighter, not using cgo calls & threads.
	return true
}

// Get returns a caching Resolver singleton.
func Get() *Resolver { return single }

// Resolver is a minimal DNS caching resolver.
//
// The TTL is always fixed for now. It's not intended for general use.
// Cache entries are never cleaned up so it's intended that this is
// only used with a fixed set of hostnames.
type Resolver struct {
	// Forward is the resolver to use to populate the cache.
	// If nil, net.DefaultResolver is used.
	Forward *net.Resolver

	// LookupIPForTest, if non-nil and in tests, handles requests instead
	// of the usual mechanisms.
	LookupIPForTest func(ctx context.Context, host string) ([]netip.Addr, error)

	// LookupIPFallback optionally provides a backup DNS mechanism
	// to use if Forward returns an error or no results.
	//
	// If it returns an error wrapping [ErrNoFallback], the Resolver
	// behaves as if LookupIPFallback were nil for that host and
	// returns the original error.
	LookupIPFallback func(ctx context.Context, host string) ([]netip.Addr, error)

	// TTL is how long to keep entries cached
	//
	// If zero, a default (currently 10 minutes) is used.
	TTL time.Duration

	// UseLastGood controls whether a cached entry older than TTL is used
	// if a refresh fails.
	UseLastGood bool

	// SingleHostStaticResult, if non-nil, is the static result of IPs that is returned
	// by Resolver.LookupIP for any hostname. When non-nil, SingleHost must also be
	// set with the expected name.
	SingleHostStaticResult []netip.Addr

	// SingleHost is the hostname that SingleHostStaticResult is for.
	// It is required when SingleHostStaticResult is present.
	SingleHost string

	// Logf optionally provides a log function to use for debug logs. If
	// not present, log.Printf will be used. The prefix "dnscache: " will
	// be added to all log messages printed with this logger.
	Logf logger.Logf

	sf singleflight.Group[string, ipRes]

	mu      syncs.Mutex
	ipCache map[string]ipCacheEntry
}

// ipRes is the type used by the Resolver.sf singleflight group.
type ipRes struct {
	ip, ip6 netip.Addr
	allIPs  []netip.Addr
}

type ipCacheEntry struct {
	ip            netip.Addr   // either v4 or v6
	ip6           netip.Addr   // nil if no v4 or no v6
	allIPs        []netip.Addr // 1+ v4 and/or v6
	expires       time.Time    // fresh until then; zero means expired (see expireIPCache)
	dialSucceeded bool         // whether a dial to this entry ever succeeded
}

func (r *Resolver) fwd() *net.Resolver {
	if r.Forward != nil {
		return r.Forward
	}
	return net.DefaultResolver
}

// dlogf logs a debug message if debug logging is enabled either globally via
// the TS_DEBUG_DNS_CACHE environment variable or via the per-Resolver
// configuration.
func (r *Resolver) dlogf(format string, args ...any) {
	logf := r.Logf
	if logf == nil {
		logf = log.Printf
	}

	if debug() || debugLogging.Load() {
		logf("dnscache: "+format, args...)
	}
}

// cloudHostResolver returns a Resolver for the current cloud hosting environment.
// It currently only supports Google Cloud.
func (r *Resolver) cloudHostResolver() (v *net.Resolver, ok bool) {
	switch runtime.GOOS {
	case "android", "ios", "darwin":
		return nil, false
	}
	ip := cloudenv.Get().ResolverIP()
	if ip == "" {
		return nil, false
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort(ip, "53"))
		},
	}, true
}

// unverifiedTTL is the maximum cache TTL for a newly resolved DNS entry before
// a dial or higher-level protocol handshake verifies that the IP actually
// serves the expected host. Once verified via [Resolver.MarkVerified], the
// entry is promoted to the full [Resolver.ttl]. This limits how long a
// captive-portal or sinkhole IP can remain cached even if a caller doesn't
// explicitly invalidate it, without adding periodic DNS lookups for healthy
// connections.
const unverifiedTTL = 30 * time.Second

func (r *Resolver) ttl() time.Duration {
	if r.TTL > 0 {
		return r.TTL
	}
	return 10 * time.Minute
}

// isUncacheableIP reports whether ip should not be cached (nor persisted to
// disk): private addresses (which are network-local, e.g. captive portals) and
// addresses that are never valid unicast targets (unspecified 0.0.0.0 / ::,
// multicast).
func isUncacheableIP(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast()
}

var debug = envknob.RegisterBool("TS_DEBUG_DNS_CACHE")

// debugLogging allows enabling debug logging at runtime, via
// SetDebugLoggingEnabled.
//
// This is a global variable instead of a per-Resolver variable because we
// create new Resolvers throughout the lifetime of the program (e.g. on every
// new Direct client, etc.). When we enable debug logs, though, we want to do
// so for every single created Resolver; we'd need to plumb a bunch of new code
// through all of the intermediate packages to accomplish the same behaviour as
// just using a global variable.
var debugLogging atomic.Bool

// SetDebugLoggingEnabled controls whether debug logging is enabled for this
// package.
//
// These logs are also printed when the TS_DEBUG_DNS_CACHE envknob is set, but
// we allow configuring this manually as well so that it can be changed at
// runtime.
func SetDebugLoggingEnabled(v bool) {
	debugLogging.Store(v)
}

// LookupIP returns the host's primary IP address (either IPv4 or
// IPv6, but preferring IPv4) and optionally its IPv6 address, if
// there is both IPv4 and IPv6.
//
// If err is nil, ip will be non-nil. The v6 address may be nil even
// with a nil error.
func (r *Resolver) LookupIP(ctx context.Context, host string) (ip, v6 netip.Addr, allIPs []netip.Addr, err error) {
	if r.SingleHostStaticResult != nil {
		if r.SingleHost != host {
			return zaddr, zaddr, nil, fmt.Errorf("dnscache: unexpected hostname %q doesn't match expected %q", host, r.SingleHost)
		}
		for _, naIP := range r.SingleHostStaticResult {
			if !ip.IsValid() && naIP.Is4() {
				ip = naIP
			}
			if !v6.IsValid() && naIP.Is6() {
				v6 = naIP
			}
			allIPs = append(allIPs, naIP)
		}
		if !ip.IsValid() && v6.IsValid() {
			ip = v6
		}
		r.dlogf("returning %d static results", len(allIPs))
		return
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		r.dlogf("%q is an IP", host)
		return ip, zaddr, []netip.Addr{ip}, nil
	}

	if ip, ip6, allIPs, ok := r.lookupIPCache(host); ok {
		r.dlogf("%q = %v (cached)", host, ip)
		return ip, ip6, allIPs, nil
	}

	ch := r.sf.DoChanContext(ctx, host, func(ctx context.Context) (ret ipRes, _ error) {
		ip, ip6, allIPs, err := r.lookupIP(ctx, host)
		if err != nil {
			return ret, err
		}
		return ipRes{ip, ip6, allIPs}, nil
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			if r.UseLastGood {
				if ip, ip6, allIPs, ok := r.lookupIPCacheExpired(host); ok {
					r.dlogf("%q using %v after error", host, ip)
					return ip, ip6, allIPs, nil
				}
			}
			r.dlogf("error resolving %q: %v", host, res.Err)
			return zaddr, zaddr, nil, res.Err
		}
		r := res.Val
		return r.ip, r.ip6, r.allIPs, nil
	case <-ctx.Done():
		r.dlogf("context done while resolving %q: %v", host, ctx.Err())
		return zaddr, zaddr, nil, ctx.Err()
	}
}

func (r *Resolver) lookupIPCache(host string) (ip, ip6 netip.Addr, allIPs []netip.Addr, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ent, ok := r.ipCache[host]; ok && ent.expires.After(time.Now()) {
		return ent.ip, ent.ip6, ent.allIPs, true
	}
	return zaddr, zaddr, nil, false
}

// expireIPCache marks host's cache entry, if any, as expired by zeroing
// its expires time, so the next lookup goes to the network. The entry
// remains available to [Resolver.UseLastGood].
func (r *Resolver) expireIPCache(host string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ent, ok := r.ipCache[host]; ok {
		ent.expires = time.Time{}
		r.ipCache[host] = ent
	}
}

// ExpireAll marks all cached DNS entries as expired so subsequent lookups
// revalidate against the network, while retaining entries for
// [Resolver.UseLastGood] fallback if a refresh fails.
func (r *Resolver) ExpireAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for host, ent := range r.ipCache {
		ent.expires = time.Time{}
		r.ipCache[host] = ent
	}
}

// MarkVerified records that host's cached entry has been verified (e.g. by a
// successful TLS or Noise handshake), promoting its TTL to the full
// [Resolver.TTL] and marking it eligible for [Resolver.UseLastGood] fallback.
func (r *Resolver) MarkVerified(host string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ent, ok := r.ipCache[host]; ok {
		ent.dialSucceeded = true
		if full := time.Now().Add(r.ttl()); full.After(ent.expires) {
			ent.expires = full
		}
		r.ipCache[host] = ent
	}
}

// Invalidate invalidates host's cache entry after a connection or protocol
// failure (such as a captive portal returning HTTP 302 or a failed TLS/Noise
// handshake). If the entry previously succeeded and was verified, it is only
// expired so it remains available for [Resolver.UseLastGood]; otherwise it is
// deleted so an unverified IP cannot stay cached or poison [Resolver.UseLastGood].
func (r *Resolver) Invalidate(host string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ent, ok := r.ipCache[host]
	if !ok {
		return
	}
	if ent.dialSucceeded {
		ent.expires = time.Time{}
		r.ipCache[host] = ent
	} else {
		delete(r.ipCache, host)
	}
}

func (r *Resolver) lookupIPCacheExpired(host string) (ip, ip6 netip.Addr, allIPs []netip.Addr, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ent, ok := r.ipCache[host]; ok {
		return ent.ip, ent.ip6, ent.allIPs, true
	}
	return zaddr, zaddr, nil, false
}

func (r *Resolver) lookupTimeoutForHost(host string) time.Duration {
	if r.UseLastGood {
		if _, _, _, ok := r.lookupIPCacheExpired(host); ok {
			// If we have some previous good value for this host,
			// don't give this DNS lookup much time. If we're in a
			// situation where the user's DNS server is unreachable
			// (e.g. their corp DNS server is behind a subnet router
			// that can't come up due to Tailscale needing to
			// connect to itself), then we want to fail fast and let
			// our caller (who set UseLastGood) fall back to using
			// the last-known-good IP address.
			return 3 * time.Second
		}
	}
	return 10 * time.Second
}

func (r *Resolver) lookupIP(ctx context.Context, host string) (ip, ip6 netip.Addr, allIPs []netip.Addr, err error) {
	if ip, ip6, allIPs, ok := r.lookupIPCache(host); ok {
		r.dlogf("%q found in cache as %v", host, ip)
		return ip, ip6, allIPs, nil
	}

	lookupCtx, lookupCancel := context.WithTimeout(ctx, r.lookupTimeoutForHost(host))
	defer lookupCancel()

	var ips []netip.Addr
	src := srcForward
	if r.LookupIPForTest != nil && testenv.InTest() {
		ips, err = r.LookupIPForTest(ctx, host)
	} else {
		ips, err = r.fwd().LookupNetIP(lookupCtx, "ip", host)
		if err != nil || len(ips) == 0 {
			if resolver, ok := r.cloudHostResolver(); ok {
				r.dlogf("resolving %q via cloud resolver", host)
				src = srcCloud
				ips, err = resolver.LookupNetIP(lookupCtx, "ip", host)
			}
		}
	}
	if buildfeatures.HasDNSResolveCache && (err != nil || len(ips) == 0) {
		if f, ok := HookLookupDiskCache.GetOk(); ok {
			if cached, ok := f(host); ok {
				r.dlogf("resolving %q from disk cache after error", host)
				metricDiskFallbackHit.Add(1)
				ips, err, src = cached, nil, srcDisk
			} else {
				metricDiskFallbackMiss.Add(1)
			}
		}
	}
	if (err != nil || len(ips) == 0) && r.LookupIPFallback != nil {
		lookupCtx, lookupCancel := context.WithTimeout(ctx, 30*time.Second)
		defer lookupCancel()
		fbIPs, fbErr := r.LookupIPFallback(lookupCtx, host)
		if !errors.Is(fbErr, ErrNoFallback) {
			if err != nil {
				r.dlogf("tried fallback resolver for %q due to error", host)
			} else {
				r.dlogf("tried fallback resolver for %q due to no returned IPs", host)
			}
			src = srcFallback
			ips, err = fbIPs, fbErr
			if err == nil && len(ips) > 0 {
				metricDERPFallbackOK.Add(1)
			}
		}
	}
	if err != nil {
		return netip.Addr{}, netip.Addr{}, nil, err
	}
	if len(ips) == 0 {
		return netip.Addr{}, netip.Addr{}, nil, fmt.Errorf("no IPs for %q found", host)
	}

	// Unmap everything; LookupNetIP can return mapped addresses (see #5698)
	for i := range ips {
		ips[i] = ips[i].Unmap()
	}

	have4 := false
	for _, ipa := range ips {
		if ipa.Is4() {
			if !have4 {
				ip6 = ip
				ip = ipa
				have4 = true
			}
		} else {
			if have4 {
				ip6 = ipa
			} else {
				ip = ipa
			}
		}
	}
	r.addIPCache(host, src, ip, ip6, ips, r.ttl())
	return ip, ip6, ips, nil
}

func (r *Resolver) addIPCache(host, src string, ip, ip6 netip.Addr, allIPs []netip.Addr, d time.Duration) {
	if isUncacheableIP(ip) {
		// Don't cache private addresses or non-unicast sinkhole targets
		// (e.g. 0.0.0.0, ::, multicast).
		// TODO: use DoH or DoT for the forwarding resolver?
		r.dlogf("%q resolved to uncacheable IP %v; using but not caching", host, ip)
		return
	}

	// Skip persisting disk-sourced results to avoid rewriting the
	// disk cache files with their own contents.
	if buildfeatures.HasDNSResolveCache && src != srcDisk {
		if f, ok := HookPersistResolution.GetOk(); ok {
			f(host, src, allIPs)
		}
	}

	r.dlogf("%q resolved to IP %v; caching", host, ip)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ipCache == nil {
		r.ipCache = make(map[string]ipCacheEntry)
	}
	// Clamp the initial TTL until a dial or higher-level handshake verifies
	// the entry via MarkVerified, unless we already verified these exact IPs.
	prev := r.ipCache[host]
	verified := prev.dialSucceeded && slices.Equal(prev.allIPs, allIPs)
	ttl := d
	if !verified && ttl > unverifiedTTL {
		ttl = unverifiedTTL
	}
	r.ipCache[host] = ipCacheEntry{
		ip:            ip,
		ip6:           ip6,
		allIPs:        allIPs,
		expires:       time.Now().Add(ttl),
		dialSucceeded: verified,
	}
}

// Dialer returns a wrapped DialContext func that uses the provided dnsCache.
func Dialer(fwd netx.DialFunc, dnsCache *Resolver) netx.DialFunc {
	d := &dialer{
		fwd:         fwd,
		dnsCache:    dnsCache,
		pastConnect: map[netip.Addr]time.Time{},
	}
	return d.DialContext
}

// dialer is the config and accumulated state for a dial func returned by Dialer.
type dialer struct {
	fwd      netx.DialFunc
	dnsCache *Resolver

	mu          sync.Mutex
	pastConnect map[netip.Addr]time.Time
}

func (d *dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dialContext(ctx, network, address, d.fwd, true)
}

func (d *dialer) dialContext(ctx context.Context, network, address string, fwd netx.DialFunc, markVerifiedOnSuccess bool) (retConn net.Conn, ret error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		// Bogus. But just let the real dialer return an error rather than
		// inventing a similar one.
		return fwd(ctx, network, address)
	}
	dc := &dialCall{
		d:       d,
		fwd:     fwd,
		network: network,
		address: address,
		host:    host,
		port:    port,
	}
	defer func() {
		// On failure, consider that our DNS might be wrong and ask the DNS fallback mechanism for
		// some other IPs to try.
		if !d.shouldTryBootstrap(ctx, ret, dc) {
			return
		}
		ips, err := d.dnsCache.LookupIPFallback(ctx, host)
		if err != nil {
			// Return with original error
			return
		}
		if c, err := dc.raceDial(ctx, ips); err == nil {
			metricDERPFallbackDialOK.Add(1)
			retConn = c
			ret = nil
			return
		}
	}()

	ip, _, allIPs, fromCache := d.dnsCache.lookupIPCache(host)
	if fromCache {
		d.dnsCache.dlogf("%q = %v (cached)", host, ip)
	} else {
		ip, _, allIPs, err = d.dnsCache.LookupIP(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve %q: %w", host, err)
		}
	}

	c, err := dc.dialIPs(ctx, ip, allIPs)
	if err == nil {
		if markVerifiedOnSuccess {
			d.dnsCache.MarkVerified(host)
		}
		return c, nil
	}
	if ctx.Err() != nil {
		return nil, err
	}

	// The IPs we just tried failed. Expire the cache entry (or delete it if
	// it has never succeeded a dial, so a bad IP doesn't stay cached or poison
	// UseLastGood). If the failed IPs came from cache, immediately re-resolve
	// and dial any newly returned IPs.
	d.dnsCache.Invalidate(host)
	if !fromCache {
		return nil, err
	}
	if _, _, allIPs, err2 := d.dnsCache.LookupIP(ctx, host); err2 == nil {
		if c, err2 := dc.raceDial(ctx, allIPs); err2 == nil {
			if markVerifiedOnSuccess {
				d.dnsCache.MarkVerified(host)
			}
			return c, nil
		}
		d.dnsCache.Invalidate(host)
	}
	return nil, err
}

// dialIPs dials ip if it's the only candidate in allIPs, or else races
// dials to all of allIPs.
func (dc *dialCall) dialIPs(ctx context.Context, ip netip.Addr, allIPs []netip.Addr) (net.Conn, error) {
	// If we only have one candidate, just dial that, no matter what the
	// address family is.
	if len(allIPs) == 1 {
		dc.d.dnsCache.dlogf("dialing %s, %s for %s", dc.network, ip, dc.address)
		return dc.dialOne(ctx, ip.Unmap())
	}

	// If we have multiple candidates, across address families, use happy
	// eyeballs to find a connection.
	return dc.raceDial(ctx, allIPs)
}

func (d *dialer) shouldTryBootstrap(ctx context.Context, err error, dc *dialCall) bool {
	// No need to do anything when we succeeded.
	if err == nil {
		return false
	}

	// Can't try bootstrap DNS if we don't have a fallback function
	if d.dnsCache.LookupIPFallback == nil {
		d.dnsCache.dlogf("not using bootstrap DNS: no fallback")
		return false
	}

	// We can't retry if the context is canceled, since any further
	// operations with this context will fail.
	if ctxErr := ctx.Err(); ctxErr != nil {
		d.dnsCache.dlogf("not using bootstrap DNS: context error: %v", ctxErr)
		return false
	}

	wasTrustworthy := dc.dnsWasTrustworthy()
	if wasTrustworthy {
		d.dnsCache.dlogf("not using bootstrap DNS: DNS was trustworthy")
		return false
	}

	return true
}

// dialCall is the state around a single call to dial.
type dialCall struct {
	d                            *dialer
	fwd                          netx.DialFunc // per-call dial func; if nil, d.fwd is used
	network, address, host, port string

	mu    syncs.Mutex          // lock ordering: dialer.mu, then dialCall.mu
	fails map[netip.Addr]error // set of IPs that failed to dial thus far
}

func (dc *dialCall) fwdFunc() netx.DialFunc {
	if dc.fwd != nil {
		return dc.fwd
	}
	return dc.d.fwd
}

// dnsWasTrustworthy reports whether we think the IP address(es) we
// tried (and failed) to dial were probably the correct IPs. Currently
// the heuristic is whether they ever worked previously.
func (dc *dialCall) dnsWasTrustworthy() bool {
	dc.d.mu.Lock()
	defer dc.d.mu.Unlock()
	dc.mu.Lock()
	defer dc.mu.Unlock()

	if len(dc.fails) == 0 {
		// No information.
		return false
	}

	// If any of the IPs we failed to dial worked previously in
	// this dialer, assume the DNS is fine.
	for ip := range dc.fails {
		if _, ok := dc.d.pastConnect[ip]; ok {
			return true
		}
	}
	return false
}

func (dc *dialCall) dialOne(ctx context.Context, ip netip.Addr) (net.Conn, error) {
	c, err := dc.fwdFunc()(ctx, dc.network, net.JoinHostPort(ip.String(), dc.port))
	dc.noteDialResult(ip, err)
	return c, err
}

// noteDialResult records that a dial to ip either succeeded or
// failed.
func (dc *dialCall) noteDialResult(ip netip.Addr, err error) {
	if err == nil {
		d := dc.d
		d.mu.Lock()
		defer d.mu.Unlock()
		d.pastConnect[ip] = time.Now()
		return
	}
	dc.mu.Lock()
	defer dc.mu.Unlock()
	if dc.fails == nil {
		dc.fails = map[netip.Addr]error{}
	}
	dc.fails[ip] = err
}

// uniqueAddrs returns ips paired with port, filtering out
// dups and ones that have already failed previously.
func (dc *dialCall) uniqueAddrs(ips []netip.Addr, port uint16) []netip.AddrPort {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	addrs := make([]netip.AddrPort, 0, len(ips))
	for _, ip := range ips {
		ap := netip.AddrPortFrom(ip, port)
		if dc.fails[ip] == nil && !slices.Contains(addrs, ap) {
			addrs = append(addrs, ap)
		}
	}
	return addrs
}

// fallbackDelay is how long to wait between trying subsequent
// addresses when multiple options are available.
// 300ms is the same as Go's Happy Eyeballs fallbackDelay value.
const fallbackDelay = 300 * time.Millisecond

// raceDial tries to dial port on each ip in ips, starting a new race
// dial every fallbackDelay apart, returning whichever completes first.
func (dc *dialCall) raceDial(ctx context.Context, ips []netip.Addr) (net.Conn, error) {
	port, err := strconv.ParseUint(dc.port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid port %q: %w", dc.port, err)
	}
	addrs := dc.uniqueAddrs(ips, uint16(port))
	if len(addrs) == 0 {
		return nil, errors.New("no IPs")
	}
	return netx.RaceDial(ctx, addrs, func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := dc.fwdFunc()(ctx, network, address)
		ipp, _ := netip.ParseAddrPort(address)
		dc.noteDialResult(ipp.Addr(), err)
		return c, err
	}, fallbackDelay)
}

// TLSDialer is like Dialer but returns a func suitable for using with net/http.Transport.DialTLSContext.
// It returns a *tls.Conn type on success.
// On TLS handshake failure, it invalidates the cached DNS entry (re-resolving
// if the IP came from cache) and can invoke the backup DNS resolution strategy.
func TLSDialer(fwd netx.DialFunc, dnsCache *Resolver, tlsConfigBase *tls.Config) netx.DialFunc {
	d := &dialer{
		fwd:         fwd,
		dnsCache:    dnsCache,
		pastConnect: map[netip.Addr]time.Time{},
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		cfg := cloneTLSConfig(tlsConfigBase)
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		tlsFwd := func(ctx context.Context, network, addr string) (net.Conn, error) {
			tcpConn, err := fwd(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(tcpConn, cfg)
			handshakeCtx, handshakeTimeoutCancel := context.WithTimeout(ctx, 5*time.Second)
			defer handshakeTimeoutCancel()
			if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
				tcpConn.Close()
				return nil, err
			}
			// Check independently whether the peer presented a valid
			// certificate for host, because callers like controlhttp set
			// InsecureSkipVerify and demote cert errors to warnings.
			// An unverified/intercepted connection must not promote the
			// DNS entry to verified (nor flush it to the disk cache).
			if certValidForHost(tlsConn.ConnectionState(), host, cfg.RootCAs) {
				dnsCache.MarkVerified(host)
				if buildfeatures.HasDNSResolveCache {
					if f, ok := HookHostVerified.GetOk(); ok {
						if ap, err := netip.ParseAddrPort(tcpConn.RemoteAddr().String()); err == nil {
							f(host, ap.Addr().Unmap())
						}
					}
				}
			}
			return tlsConn, nil
		}
		return d.dialContext(ctx, network, address, tlsFwd, !cfg.InsecureSkipVerify)
	}
}

// certValidForHost reports whether cs's peer certificate chain is
// valid for host, verifying against roots if non-nil (a caller's
// explicitly configured trust anchors), else against the system
// roots. In either case the baked-in Let's Encrypt roots are also
// tried, as net/tlsdial's Config does.
func certValidForHost(cs tls.ConnectionState, host string, roots *x509.CertPool) bool {
	if len(cs.PeerCertificates) == 0 {
		return false
	}
	opts := x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots, // nil means system roots
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range cs.PeerCertificates[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := cs.PeerCertificates[0].Verify(opts); err == nil {
		return true
	}
	if buildfeatures.HasBakedRoots {
		opts.Roots = bakedroots.Get()
		if _, err := cs.PeerCertificates[0].Verify(opts); err == nil {
			return true
		}
	}
	return false
}

func cloneTLSConfig(cfg *tls.Config) *tls.Config {
	if cfg == nil {
		return &tls.Config{}
	}
	return cfg.Clone()
}
