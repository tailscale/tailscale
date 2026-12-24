// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	randv2 "math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/tailcfg/nodecap"
	xacme "tailscale.com/tempfork/acme"
	"tailscale.com/tstime"
	"tailscale.com/types/logger"
	"tailscale.com/util/mak"
	"tailscale.com/util/set"
	"tailscale.com/util/slicesx"
	"tailscale.com/util/testenv"
)

type acmeChallengeType string

const (
	acmeChallengeDNS01     acmeChallengeType = "dns-01"
	acmeChallengeTLSALPN01 acmeChallengeType = "tls-alpn-01"
)

var acmeDebug = envknob.RegisterBool("TS_DEBUG_ACME")

// getACMETLSALPNCert returns the short-lived ACME challenge certificate
// for hi.ServerName. The ok result reports whether hi offered acme-tls/1
// and an ACME order is actively waiting on that challenge for
// hi.ServerName.
func (e *extension) getACMETLSALPNCert(hi *tls.ClientHelloInfo) (cert *tls.Certificate, ok bool) {
	if hi == nil || hi.ServerName == "" || !slices.Contains(hi.SupportedProtos, xacme.ALPNProto) {
		return nil, false
	}
	cert, ok = e.pendingACMETLSALPNCerts.Load(hi.ServerName)
	return cert, ok
}

// getACMETLSALPNProto reports whether serveTLSConfig should advertise
// an ACME ALPN protocol for this ClientHello.
func (e *extension) getACMETLSALPNProto(hi *tls.ClientHelloInfo) (proto string, ok bool) {
	if _, ok := e.getACMETLSALPNCert(hi); !ok {
		return "", false
	}
	return xacme.ALPNProto, true
}

// storeACMETLSALPNCert publishes cert to Serve TLS handshakes for domain
// until the returned cleanup function is called.
func (e *extension) storeACMETLSALPNCert(domain string, cert *tls.Certificate) (cleanup func()) {
	e.pendingACMETLSALPNCerts.Store(domain, cert)
	return func() {
		e.pendingACMETLSALPNCerts.Delete(domain)
	}
}

// getCertPEMWithValidity gets the TLSCertKeyPair for domain, either
// from cache or via ACME. ACME is used for new domain certs, existing
// expired certs, or existing certs that should be renewed sooner than
// minValidity.
func (e *extension) getCertPEMWithValidity(ctx context.Context, b *ipnlocal.LocalBackend, domain string, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
	e.mu.Lock()
	getCertForTest := e.getCertForTest
	e.mu.Unlock()

	if getCertForTest != nil {
		testenv.AssertInTest()
		return getCertForTest(domain)
	}

	// Trim a trailing dot from the domain (e.g. from an SNI ServerName of
	// "host.ts.net.") before lookup. Per RFC 6066 §3 the SNI HostName has
	// no trailing dot, but some clients send a fully-qualified name with
	// one, and cert store names have no trailing dot. See
	// https://github.com/tailscale/tailscale/issues/10233.
	domain = strings.TrimSuffix(domain, ".")

	if !validLookingCertDomain(domain) {
		return nil, errors.New("invalid domain")
	}

	certDomain, err := e.resolveCertDomain(b, domain)
	if err != nil {
		return nil, err
	}
	logf := logger.WithPrefix(b.Logger(), fmt.Sprintf("cert(%q): ", domain))
	now := b.Clock().Now()
	traceACME := func(v any) {
		if !acmeDebug() {
			return
		}
		j, _ := json.MarshalIndent(v, "", "\t")
		log.Printf("acme %T: %s", v, j)
	}

	cs, err := e.getCertStore(b)
	if err != nil {
		return nil, err
	}

	pair, cacheErr := getCertPEMCached(cs, certDomain, now)
	if cacheErr == nil {
		if envknob.IsCertShareReadOnlyMode() {
			return pair, nil
		}
		// If we got here, we have a valid unexpired cert.
		// Check whether we should start an async renewal.
		shouldRenew, err := e.shouldStartDomainRenewal(b, cs, certDomain, now, pair, minValidity)
		if err != nil {
			logf("error checking for certificate renewal: %v", err)
			// Renewal check failed, but the current cert is valid and not
			// expired, so it's safe to return.
			return pair, nil
		}
		if !shouldRenew {
			return pair, nil
		}
		if minValidity == 0 {
			// Renew in the background and return the current valid
			// cert. If a renewal is already running, this joins it.
			if _, started, err := e.startIssuance(b, cs, logf, traceACME, certDomain, now, minValidity); err != nil {
				logf("async renewal not started: %v", err)
			} else if started {
				logf("starting async renewal")
			}
			return pair, nil
		}
		// If the caller requested a specific validity duration, fall through
		// to synchronous renewal to fulfill that.
		logf("starting sync renewal")
	}

	if envknob.IsCertShareReadOnlyMode() {
		return nil, fmt.Errorf("retrieving cached TLS certificate failed and cert store is configured in read-only mode, not attempting to issue a new certificate: %w", cacheErr)
	}

	return e.awaitIssuance(ctx, b, cs, logf, traceACME, certDomain, now, minValidity)
}

// awaitIssuance returns the result of an issuance for domain with at
// least minValidity, starting one if none is in flight. An in-flight
// issuance with a smaller minValidity is waited for and then followed
// by a new one. If ctx is done first, awaitIssuance returns and the
// issuance keeps running.
func (e *extension) awaitIssuance(ctx context.Context, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
	const maxJoins = 3
	for joins := 0; ; joins++ {
		iss, _, err := e.startIssuance(b, cs, logf, traceACME, domain, now, minValidity)
		if err != nil {
			return nil, err
		}
		select {
		case <-iss.done:
		case <-ctx.Done():
			logf("caller stopped waiting for the in-flight issuance, which keeps running: %v", ctx.Err())
			return nil, fmt.Errorf("waiting for in-flight ACME issuance for %q: %w", domain, ctx.Err())
		}
		if iss.err != nil || iss.minValidity >= minValidity {
			return iss.pair, iss.err
		}
		if joins == maxJoins {
			return nil, fmt.Errorf("acme: could not start an issuance for %q with validity %v after joining %d with less", domain, minValidity, joins+1)
		}
	}
}

// shouldStartDomainRenewal reports whether the domain's cert should be
// renewed based on the current time, the cert's expiry, and the ARI
// check.
func (e *extension) shouldStartDomainRenewal(b *ipnlocal.LocalBackend, cs certStore, domain string, now time.Time, pair *ipnlocal.TLSCertKeyPair, minValidity time.Duration) (bool, error) {
	if minValidity != 0 {
		cert, err := parseCertificate(pair)
		if err != nil {
			return false, fmt.Errorf("parsing certificate: %w", err)
		}
		return cert.NotAfter.Sub(now) < minValidity, nil
	}
	e.renewMu.Lock()
	defer e.renewMu.Unlock()
	if renewAt, ok := e.renewCertAt[domain]; ok {
		return now.After(renewAt), nil
	}

	renewTime, err := e.domainRenewalTimeByARI(b, cs, pair)
	if err != nil {
		// Log any ARI failure and fall back to checking for renewal by expiry.
		b.Logger()("acme: ARI check failed: %v; falling back to expiry-based check", err)
		renewTime, err = domainRenewalTimeByExpiry(pair)
		if err != nil {
			return false, err
		}
	}

	mak.Set(&e.renewCertAt, domain, renewTime)
	return now.After(renewTime), nil
}

func (e *extension) domainRenewed(domain string) {
	e.renewMu.Lock()
	defer e.renewMu.Unlock()
	delete(e.renewCertAt, domain)
}

// issuance is one run of getCertPEM for a domain. Every caller that
// needs the domain's cert while it runs waits on the same issuance.
type issuance struct {
	minValidity time.Duration // the requirement getCertPEM was run with
	done        chan struct{} // closed once pair and err are set
	pair        *ipnlocal.TLSCertKeyPair
	err         error
}

// issuanceTimeout bounds one issuance. It has to cover control's wait
// for DNS propagation, twice for a wildcard order, the dns-01 settle,
// the CA's validation, and finalization.
const issuanceTimeout = 10 * time.Minute

// startIssuance returns the issuance in flight for domain, starting one
// if there is none. started reports whether this call started it. The
// issuance runs in its own goroutine with a context derived from
// baseCtx.
func (e *extension) startIssuance(b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (iss *issuance, started bool, err error) {
	e.inflightMu.Lock()
	defer e.inflightMu.Unlock()
	if iss, ok := e.inflight[domain]; ok {
		return iss, false, nil
	}
	iss = &issuance{minValidity: minValidity, done: make(chan struct{})}
	mak.Set(&e.inflight, domain, iss)
	started = e.Go(func() {
		ctx, cancel := context.WithTimeout(e.baseCtx, issuanceTimeout)
		defer cancel()
		pair, err := getCertPEM(ctx, e, b, cs, logf, traceACME, domain, now, minValidity)
		if err != nil {
			// Say whose deadline it was. The caller's own context is
			// reported by awaitIssuance.
			switch {
			case errors.Is(err, context.DeadlineExceeded):
				err = fmt.Errorf("acme: issuance for %q did not finish within %v: %w", domain, issuanceTimeout, err)
			case errors.Is(err, context.Canceled):
				err = fmt.Errorf("acme: issuance for %q stopped by shutdown: %w", domain, err)
			}
			logf("getCertPEM: %v", err)
		}
		e.finishIssuance(domain, iss, pair, err)
	})
	if !started {
		delete(e.inflight, domain)
		return nil, false, fmt.Errorf("acme: not starting issuance for %q: shutting down", domain)
	}
	return iss, true, nil
}

// finishIssuance records the result of iss, removes it from inflight,
// and closes its done channel.
func (e *extension) finishIssuance(domain string, iss *issuance, pair *ipnlocal.TLSCertKeyPair, err error) {
	iss.pair, iss.err = pair, err
	e.inflightMu.Lock()
	delete(e.inflight, domain)
	e.inflightMu.Unlock()
	close(iss.done)
}

func domainRenewalTimeByExpiry(pair *ipnlocal.TLSCertKeyPair) (time.Time, error) {
	cert, err := parseCertificate(pair)
	if err != nil {
		return time.Time{}, fmt.Errorf("parsing certificate: %w", err)
	}

	certLifetime := cert.NotAfter.Sub(cert.NotBefore)
	if certLifetime < 0 {
		return time.Time{}, fmt.Errorf("negative certificate lifetime %v", certLifetime)
	}

	// Per https://github.com/tailscale/tailscale/issues/8204, check
	// whether we're more than 2/3 of the way through the certificate's
	// lifetime, which is the officially-recommended best practice by Let's
	// Encrypt.
	renewalDuration := certLifetime * 2 / 3
	renewAt := cert.NotBefore.Add(renewalDuration)
	return renewAt, nil
}

func (e *extension) shouldUseACMETLSALPN01(b *ipnlocal.LocalBackend, domain string, previous *ipnlocal.TLSCertKeyPair, logf logger.Logf) bool {
	if isWildcardDomain(domain) {
		logf("acme: using dns-01: tls-alpn-01 does not support wildcard certificates")
		return false
	}
	nm := b.NetMapNoPeers()
	if nm == nil || !nm.AllCaps.Contains(nodecap.Funnel) {
		logf("acme: using dns-01: Funnel capability is not enabled for this node")
		return false
	}
	if !b.CanServeACMETLSALPN01(domain) {
		logf("acme: using dns-01: Funnel TLS-ALPN-01 is not served for %s:443", domain)
		return false
	}
	if e.isBYOFunnelDomain(b, domain) {
		// BYO Funnel domain: dns-01 is not a viable path because control
		// does not own the user's DNS zone. Use tls-alpn-01 even on
		// first issuance.
		logf("acme: using tls-alpn-01 (BYO Funnel domain)")
		return true
	}
	if previous == nil {
		logf("acme: using dns-01: no cached certificate for Funnel renewal")
		return false
	}
	logf("acme: using tls-alpn-01")
	return true
}

// isBYOFunnelDomain reports whether domain is a "bring your own" Funnel
// hostname: a non-ts.net domain that is not in the netmap's CertDomains
// but is served over Funnel with TLS termination on :443 by the local
// serve config while the node has the Funnel capability.
// BYO domains can only be issued via tls-alpn-01 because control does
// not own their DNS zone.
func (e *extension) isBYOFunnelDomain(b *ipnlocal.LocalBackend, domain string) bool {
	if domain == "" || isWildcardDomain(domain) || isTSNetDomain(domain) {
		return false
	}
	nm := b.NetMapNoPeers()
	if nm == nil || !nm.AllCaps.Contains(nodecap.Funnel) {
		return false
	}
	if slices.Contains(nm.DNS.CertDomains, domain) {
		return false
	}
	return b.CanServeACMETLSALPN01(domain)
}

// isTSNetDomain reports whether domain is in the Tailscale-managed ts.net
// zone. A ts.net hostname absent from the netmap's CertDomains is a stale
// serve config entry (for example after a node rename or tailnet change),
// never a bring-your-own Funnel domain.
func isTSNetDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	return d == "ts.net" || strings.HasSuffix(d, ".ts.net")
}

func challengeByType(challenges []*xacme.Challenge, typ string) *xacme.Challenge {
	for _, ch := range challenges {
		if ch.Type == typ {
			return ch
		}
	}
	return nil
}

func isWildcardDomain(domain string) bool {
	return strings.HasPrefix(domain, "*.")
}

func (e *extension) domainRenewalTimeByARI(b *ipnlocal.LocalBackend, cs certStore, pair *ipnlocal.TLSCertKeyPair) (time.Time, error) {
	var blocks []*pem.Block
	rest := pair.CertPEM
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return time.Time{}, fmt.Errorf("parsing certificate PEM")
		}
		blocks = append(blocks, block)
	}
	if len(blocks) < 1 {
		return time.Time{}, fmt.Errorf("could not parse certificate chain from certStore, got %d PEM block(s)", len(blocks))
	}
	ac, err := e.acmeClient(cs)
	if err != nil {
		return time.Time{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ri, err := ac.FetchRenewalInfo(ctx, blocks[0].Bytes)
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to fetch renewal info from ACME server: %w", err)
	}
	if acmeDebug() {
		b.Logger()("acme: ARI response: %+v", ri)
	}

	// Select a random time in the suggested window and renew if that time has
	// passed. Time is randomized per recommendation in
	// https://datatracker.ietf.org/doc/draft-ietf-acme-ari/
	start, end := ri.SuggestedWindow.Start, ri.SuggestedWindow.End
	renewTime := start.Add(randv2.N(end.Sub(start)))
	return renewTime, nil
}

// getCertPEM checks if a cert needs to be renewed and if so, renews it.
// domain is the resolved cert domain (e.g., "*.node.ts.net" for
// wildcards). It can be overridden in tests.
var getCertPEM = func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
	// Read the cache again. The caller decided to issue from a read it
	// took before calling in, and an issuance that finished in between
	// may already have written a usable cert.
	previous, err := getCertPEMCached(cs, domain, now)
	if err == nil {
		// shouldStartDomainRenewal caches its result so it's OK to call this
		// frequently.
		shouldRenew, err := e.shouldStartDomainRenewal(b, cs, domain, now, previous, minValidity)
		if err != nil {
			logf("error checking for certificate renewal: %v", err)
		} else if !shouldRenew {
			return previous, nil
		}
	} else if !errors.Is(err, ipn.ErrStateNotExist) && !errors.Is(err, errCertExpired) && !errors.Is(err, errCertInvalid) {
		return nil, err
	}

	// If the last issuance for this domain failed, back off instead of
	// starting a new ACME order (which, for dns-01, also means a new
	// SetDNS call) on every request. Callers that fetch the cert per
	// TLS handshake via local.Client.GetCertificate (tailscale serve,
	// tsnet apps, the Kubernetes operator's API server proxy) retry as
	// fast as connections arrive; without a backoff, five handshakes
	// made five orders and five SetDNS calls in about 150ms during a
	// control-side SetDNS failure. See tailscale/tailscale#22021 and
	// #20823.
	if err := e.issuanceBackoffErr(domain, now); err != nil {
		logf("acme: %v", err)
		return nil, err
	}

	pair, err := e.issueCertPEMLocked(ctx, b, cs, logf, traceACME, domain, minValidity, previous)
	if err != nil {
		// Arm the backoff from the clock as of now, after the attempt
		// fails: an issuance can outlive the first backoff window (a
		// slow or hung CA, DNS timeouts), and a window computed from the
		// pre-issuance timestamp would already have expired, letting the
		// next request immediately open another order (and SetDNS call)
		// and shortening a CA's requested Retry-After by the duration of
		// the attempt. See tailscale/tailscale#22021.
		e.recordIssuanceFailure(domain, b.Clock().Now(), err)
		return nil, err
	}
	e.clearIssuanceFailure(domain)
	return pair, nil
}

// issueCertPEMLocked issues or renews the cert for domain via ACME,
// using the dns-01 challenge (or tls-alpn-01 for Funnel-eligible
// domains). It must be called with the domain's lock held, after the
// cached-cert re-check and issuance backoff check in [getCertPEM].
func (e *extension) issueCertPEMLocked(ctx context.Context, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, minValidity time.Duration, previous *ipnlocal.TLSCertKeyPair) (*ipnlocal.TLSCertKeyPair, error) {
	// If we have no usable cached cert (either nothing on disk, or what is
	// on disk has expired or otherwise failed verification), surface a
	// health warning to the user for the duration of the ACME flow. We
	// don't fire the warning when previous is non-nil because then we have
	// a working cert and the renewal is happening behind the scenes.
	if previous == nil {
		e.setCertPending(b, domain, true)
		defer e.setCertPending(b, domain, false)
	}

	ac, err := e.acmeClient(cs)
	if err != nil {
		return nil, err
	}

	if !isDefaultDirectoryURL(ac.DirectoryURL) {
		logf("acme: using Directory URL %q", ac.DirectoryURL)
	}

	a, err := e.ensureAccount(ctx, cs, ac, logf, traceACME)
	if err != nil {
		return nil, err
	}
	if a.Status != xacme.StatusValid {
		return nil, fmt.Errorf("unexpected ACME account status %q", a.Status)
	}

	// If we have a previous cert, include it in the order via the ARI
	// "replaces" extension so LE classifies the new cert as a renewal
	// and exempts it from the per-registered-domain rate limit. Stores
	// that can tell the current ACME account did not issue the previous
	// cert opt out via [ARIReplacesAllower]; see #18251. If the CA
	// rejects it, [authorizeOrder] retries without it.
	var replaces *x509.Certificate
	if previous != nil && !envknob.Bool("TS_DEBUG_ACME_FORCE_RENEWAL") {
		prevCrt, err := parseCertificate(previous)
		if err == nil {
			useReplaces := true
			if a, ok := cs.(ARIReplacesAllower); ok {
				if allowed, err := a.ShouldUseARIReplacesForRenewal(domain); err != nil {
					// Fail open: an error means we couldn't check
					// eligibility, not that the account is misaligned.
					logf("acme: failed to check ARI 'replaces' eligibility for %q, defaulting to use it: %v", domain, err)
				} else {
					useReplaces = allowed
				}
			}
			if useReplaces {
				replaces = prevCrt
			} else {
				logf("account key mismatch for previous cert; skipping ARI 'replaces' hint")
			}
		}
	}

	issueArgs := acmeCertIssueArgs{
		cs:        cs,
		logf:      logf,
		traceACME: traceACME,
		domain:    domain,
		replaces:  replaces,
	}
	if e.shouldUseACMETLSALPN01(b, domain, previous, logf) {
		issueArgs.challengeType = acmeChallengeTLSALPN01
		pair, err := e.issueACMECert(ctx, b, ac, issueArgs)
		if err == nil {
			return pair, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if e.isBYOFunnelDomain(b, domain) {
			// BYO domains have no working dns-01 path (control does not
			// own the zone), so surface the tls-alpn-01 error instead of
			// burning an ACME attempt on a guaranteed-to-fail fallback.
			return nil, err
		}
		logf("acme: tls-alpn-01 failed; falling back to dns-01: %v", err)
	}
	issueArgs.challengeType = acmeChallengeDNS01
	return e.issueACMECert(ctx, b, ac, issueArgs)
}

const (
	// issuanceBackoffBase is the backoff window after the first failed
	// certificate issuance for a domain. The window doubles on each
	// consecutive failure, up to issuanceBackoffMax, and resets to the
	// base after a successful issuance.
	issuanceBackoffBase = time.Minute

	// issuanceBackoffMax caps the backoff window for a domain whose
	// issuance keeps failing.
	issuanceBackoffMax = time.Hour
)

// issuanceBackoff is the remembered state of failed certificate
// issuances for one domain, guarding entry to [issueCertPEMLocked].
type issuanceBackoff struct {
	count     int       // consecutive failed issuance attempts
	notBefore time.Time // earliest time a new issuance may be attempted
	err       error     // error from the most recent failed attempt
}

// issuanceBackoffErr returns a [certRateLimitedError] (surfaced to
// callers as an HTTP 429 with a Retry-After header) for domain if a
// recent failed issuance is still within its backoff window at time
// now. It returns nil when a new issuance attempt may proceed.
func (e *extension) issuanceBackoffErr(domain string, now time.Time) error {
	e.issuanceMu.Lock()
	defer e.issuanceMu.Unlock()
	bf, ok := e.failedIssuances[domain]
	if !ok || !now.Before(bf.notBefore) {
		// No remembered failure, or its backoff window has expired.
		return nil
	}
	return certRateLimitedError{
		retryAfter: bf.notBefore.Sub(now),
		underlying: fmt.Errorf("certificate issuance for %q failed %d time(s), not retrying until %s: %w",
			domain, bf.count, bf.notBefore.UTC().Format(time.RFC3339), bf.err),
	}
}

// recordIssuanceFailure remembers err as the latest failed issuance
// for domain and grows the backoff window. now must be read from the
// backend clock after the attempt failed, so that the window always
// runs from the end of the attempt and cannot expire while it is in
// flight. A CA rate-limit error's Retry-After (#20315) is honoured by
// never backing off for less time than the CA asked for.
func (e *extension) recordIssuanceFailure(domain string, now time.Time, err error) {
	e.issuanceMu.Lock()
	defer e.issuanceMu.Unlock()
	bf := e.failedIssuances[domain]
	if bf == nil {
		bf = new(issuanceBackoff)
		mak.Set(&e.failedIssuances, domain, bf)
	}
	bf.count++
	bf.err = err
	// The window doubles per consecutive failure. A shift of 6 already
	// exceeds issuanceBackoffMax, so it is (and must remain) the cap.
	backoff := min(issuanceBackoffBase<<min(bf.count-1, 6), issuanceBackoffMax)
	var ae *xacme.Error
	if errors.As(err, &ae) {
		if d, ok := xacme.RateLimit(ae); ok && d > backoff {
			backoff = d
		}
	}
	bf.notBefore = now.Add(backoff)
}

// clearIssuanceFailure resets the failed-issuance backoff for domain
// after a successful issuance.
func (e *extension) clearIssuanceFailure(domain string) {
	e.issuanceMu.Lock()
	defer e.issuanceMu.Unlock()
	delete(e.failedIssuances, domain)
}

// ensureAccount returns a valid ACME account, registering one if
// needed, and upgrades an existing P-256 account key to P-384 via
// RFC 8555 §7.3.5 account key rollover. Locked so concurrent issuances
// do not race on registration or key rotation.
func (e *extension) ensureAccount(ctx context.Context, cs certStore, ac *xacme.Client, logf logger.Logf, traceACME func(any)) (*xacme.Account, error) {
	e.accountMu.Lock()
	defer e.accountMu.Unlock()

	// Re-check the stored key in case another goroutine or pod rotated it
	// while we waited for accountMu.
	adoptRotatedACMEKey(cs, ac)

	a, err := ac.GetReg(ctx, "" /* pre-RFC param */)
	if err == xacme.ErrNoAccount && adoptRotatedACMEKey(cs, ac) {
		logf("acme: account key rotated concurrently; retrying GetReg with updated key.")
		a, err = ac.GetReg(ctx, "" /* pre-RFC param */)
	}
	switch {
	case err == nil:
		logf("already had ACME account.")
	case err == xacme.ErrNoAccount:
		a, err = ac.Register(ctx, new(xacme.Account), xacme.AcceptTOS)
		if err == xacme.ErrAccountAlreadyExists {
			a, err = ac.GetReg(ctx, "" /* pre-RFC param */)
		}
		if err != nil {
			return nil, fmt.Errorf("acme.Register: %w", err)
		}
		logf("registered ACME account.")
		traceACME(a)
	default:
		return nil, fmt.Errorf("acme.GetReg: %w", err)
	}

	if a.Status == xacme.StatusValid && shouldRotateACMEKey(ac.Key) {
		if err := e.rotateACMEAccountKeyLocked(ctx, cs, ac, a, logf); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// shouldRotateACMEKey reports whether key is an ECDSA P-256 account key
// that should be rotated to ECDSA P-384.
func shouldRotateACMEKey(key crypto.Signer) bool {
	ec, ok := key.(*ecdsa.PrivateKey)
	return ok && ec.Curve == elliptic.P256()
}

// adoptRotatedACMEKey checks whether cs already contains a non-P-256 account
// key (written by a concurrent goroutine or another pod sharing the store).
// If so, it updates ac.Key, clears ac.KID, and reports true.
func adoptRotatedACMEKey(cs certStore, ac *xacme.Client) bool {
	if !shouldRotateACMEKey(ac.Key) {
		return false
	}
	stored, err := readACMEKey(cs)
	if err != nil || shouldRotateACMEKey(stored) {
		return false
	}
	ac.Key = stored
	ac.KID = ""
	return true
}

// rotateACMEAccountKeyLocked rotates ac's P-256 account key to a fresh
// P-384 key via RFC 8555 §7.3.5 key rollover and persists the new key to cs.
//
// Pre-commit failures (such as a CA without keyChange support or a rejected
// rollover request) are logged and ignored so issuance proceeds with the
// existing key; persistence failures after a successful rollover are returned.
//
// Caller must hold e.accountMu.
func (e *extension) rotateACMEAccountKeyLocked(ctx context.Context, cs certStore, ac *xacme.Client, a *xacme.Account, logf logger.Logf) error {
	dir, err := ac.Discover(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		logf("acme: skipping P-384 account key rotation: Discover: %v", err)
		return nil
	}
	if dir.KeyChangeURL == "" {
		logf("acme: CA does not advertise keyChange; skipping P-384 account key rotation")
		return nil
	}
	if ac.KID == "" && a.URI != "" {
		ac.KID = xacme.KeyID(a.URI)
	}

	newKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generating P-384 ACME account key: %w", err)
	}
	var pemBuf bytes.Buffer
	if err := encodeECDSAKey(&pemBuf, newKey); err != nil {
		return fmt.Errorf("encoding P-384 ACME account key: %w", err)
	}

	if err := ac.AccountKeyRollover(ctx, newKey); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if adoptRotatedACMEKey(cs, ac) {
			logf("acme: account key rotated concurrently; adopted updated key from store.")
			return nil
		}
		logf("acme: account key rollover to P-384 failed; continuing with existing key: %v", err)
		return nil
	}
	if err := cs.WriteACMEKey(pemBuf.Bytes()); err != nil {
		return fmt.Errorf("persisting rotated ACME account key: %w", err)
	}
	logf("rotated ACME account key to ECDSA P-384.")
	return nil
}

type acmeCertIssueArgs struct {
	cs            certStore         // certificate and ACME account storage
	logf          logger.Logf       // logs ACME progress and failures
	traceACME     func(any)         // optional hook for logging ACME messages
	domain        string            // certificate domain being issued
	replaces      *x509.Certificate // previous cert to name in the ARI "replaces" field, or nil
	challengeType acmeChallengeType // challenge type to fulfill
}

func (args acmeCertIssueArgs) baseDomain() string { return strings.TrimPrefix(args.domain, "*.") }
func (args acmeCertIssueArgs) isWildcard() bool   { return isWildcardDomain(args.domain) }

func (e *extension) issueACMECert(ctx context.Context, b *ipnlocal.LocalBackend, ac *xacme.Client, args acmeCertIssueArgs) (ret *ipnlocal.TLSCertKeyPair, err error) {
	if args.traceACME == nil {
		args.traceACME = func(any) {}
	}

	switch args.challengeType {
	case acmeChallengeTLSALPN01:
		metricACMETLSALPN01Start.Add(1)
		defer func() {
			if err == nil {
				metricACMETLSALPN01Success.Add(1)
			} else {
				metricACMETLSALPN01Failure.Add(1)
			}
		}()
	case acmeChallengeDNS01:
		metricACMEDNS01Start.Add(1)
		defer func() {
			if err == nil {
				metricACMEDNS01Success.Add(1)
			} else {
				metricACMEDNS01Failure.Add(1)
			}
		}()
	default:
		return nil, fmt.Errorf("unknown ACME challenge type %q", args.challengeType)
	}

	// For wildcards, we need to authorize both the wildcard and base domain.
	var authzIDs []xacme.AuthzID
	if args.isWildcard() {
		authzIDs = []xacme.AuthzID{
			{Type: "dns", Value: args.domain},
			{Type: "dns", Value: args.baseDomain()},
		}
	} else {
		authzIDs = []xacme.AuthzID{{Type: "dns", Value: args.domain}}
	}
	order, err := authorizeOrder(ctx, ac, authzIDs, args.replaces, args.logf)
	if err != nil {
		return nil, err
	}
	args.traceACME(order)

	// dns-01 challenges are accepted after every record is published and
	// the settle has passed, so a wildcard order (two authorizations on
	// one record name) waits once. Control adds a TXT value per set-dns
	// call and keeps the earlier ones, so both of a wildcard's values are
	// served together.
	var dnsChallenges []*xacme.Challenge
	published := false
	for _, aurl := range order.AuthzURLs {
		az, err := ac.GetAuthorization(ctx, aurl)
		if err != nil {
			return nil, err
		}
		args.traceACME(az)
		if az.Status == xacme.StatusValid {
			continue
		}
		switch args.challengeType {
		case acmeChallengeTLSALPN01:
			ch := challengeByType(az.Challenges, string(acmeChallengeTLSALPN01))
			if ch == nil {
				return nil, errors.New("tls-alpn-01 challenge not offered")
			}
			challengeKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				return nil, fmt.Errorf("generating TLS-ALPN-01 challenge key: %w", err)
			}
			cert, err := ac.TLSALPN01ChallengeCert(ch.Token, az.Identifier.Value, xacme.WithKey(challengeKey))
			if err != nil {
				return nil, fmt.Errorf("TLSALPN01ChallengeCert: %w", err)
			}
			cleanup := e.storeACMETLSALPNCert(az.Identifier.Value, &cert)
			defer cleanup()
			chal, err := ac.Accept(ctx, ch)
			if err != nil {
				return nil, fmt.Errorf("Accept: %v", err)
			}
			args.traceACME(chal)
		case acmeChallengeDNS01:
			ch, didPublish, err := e.publishDNS01Challenge(ctx, b, ac, az, args.logf)
			if err != nil {
				return nil, err
			}
			dnsChallenges = append(dnsChallenges, ch)
			published = published || didPublish
		default:
			return nil, fmt.Errorf("unknown ACME challenge type %q", args.challengeType)
		}
	}
	if published && e.dnsSettle > 0 {
		args.logf("waiting %v for the DNS record to propagate before accepting the challenge", e.dnsSettle)
		if !tstime.Sleep(ctx, e.dnsSettle) {
			return nil, ctx.Err()
		}
	}
	for _, ch := range dnsChallenges {
		chal, err := ac.Accept(ctx, ch)
		if err != nil {
			return nil, fmt.Errorf("Accept: %v", err)
		}
		args.traceACME(chal)
	}

	// Wait for each authorization to settle before waiting on the order.
	// When validation fails, the order reports only "invalid". The CA's
	// reason is on the authorization's challenge. For dns-01 that is
	// usually that it found no TXT record, or found the wrong one.
	// WaitAuthorization returns it as an [*xacme.AuthorizationError].
	// See tailscale/tailscale#21759.
	for _, aurl := range order.AuthzURLs {
		az, err := ac.WaitAuthorization(ctx, aurl)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			args.logf("acme: WaitAuthorization: %v", err)
			return nil, err
		}
		args.traceACME(az)
	}

	orderURI := order.URI
	order, err = ac.WaitOrder(ctx, orderURI)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if oe, ok := err.(*xacme.OrderError); ok {
			args.logf("acme: WaitOrder: OrderError status %q", oe.Status)
		} else {
			args.logf("acme: WaitOrder error: %v", err)
		}
		return nil, err
	}
	args.traceACME(order)

	certPrivKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	var privPEM bytes.Buffer
	if err := encodeECDSAKey(&privPEM, certPrivKey); err != nil {
		return nil, err
	}

	csr, err := certRequest(certPrivKey, args.domain, nil)
	if err != nil {
		return nil, err
	}

	args.logf("requesting cert...")
	args.traceACME(csr)
	der, _, err := ac.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("CreateOrder: %v", err)
	}
	args.logf("got cert")

	var certPEM bytes.Buffer
	for _, b := range der {
		pb := &pem.Block{Type: "CERTIFICATE", Bytes: b}
		if err := pem.Encode(&certPEM, pb); err != nil {
			return nil, err
		}
	}
	if err := args.cs.WriteTLSCertAndKey(args.domain, certPEM.Bytes(), privPEM.Bytes()); err != nil {
		return nil, err
	}
	e.domainRenewed(args.domain)

	return &ipnlocal.TLSCertKeyPair{CertPEM: certPEM.Bytes(), KeyPEM: privPEM.Bytes()}, nil
}

// authorizeOrder creates an order for ids, naming replaces in the ARI
// "replaces" field if non-nil. If the CA rejects that, it retries once
// without the field, as not every store can tell whether the current ACME
// account issued replaces, and the CA also rejects a replaces that another
// order already names. See tailscale/tailscale#22042.
func authorizeOrder(ctx context.Context, ac *xacme.Client, ids []xacme.AuthzID, replaces *x509.Certificate, logf logger.Logf) (*xacme.Order, error) {
	if replaces == nil {
		return ac.AuthorizeOrder(ctx, ids)
	}
	order, err := ac.AuthorizeOrder(ctx, ids, xacme.WithOrderReplacesCert(replaces))
	if err == nil || !isOrderRejected(err) {
		return order, err
	}
	logf("acme: order with ARI 'replaces' rejected, retrying without it: %v", err)
	return ac.AuthorizeOrder(ctx, ids)
}

// isOrderRejected reports whether the CA refused the order request. Rate
// limits don't count, as a plain order would be limited too.
func isOrderRejected(err error) bool {
	ae, ok := errors.AsType[*xacme.Error](err)
	if !ok {
		return false
	}
	return ae.StatusCode >= 400 && ae.StatusCode < 500 && ae.StatusCode != http.StatusTooManyRequests
}

// publishDNS01Challenge makes the TXT record for az's dns-01 challenge
// available through control, unless a lookup shows it is already
// published. It returns the challenge for the caller to accept and
// whether this call published the record.
func (e *extension) publishDNS01Challenge(ctx context.Context, b *ipnlocal.LocalBackend, ac *xacme.Client, az *xacme.Authorization, logf logger.Logf) (ch *xacme.Challenge, published bool, err error) {
	ch = challengeByType(az.Challenges, string(acmeChallengeDNS01))
	if ch == nil {
		return nil, false, errors.New("dns-01 challenge not offered")
	}
	rec, err := ac.DNS01ChallengeRecord(ch.Token)
	if err != nil {
		return nil, false, err
	}
	// For wildcards, the challenge is on the base domain.
	// e.g., "*.node.ts.net" -> "_acme-challenge.node.ts.net"
	key := "_acme-challenge." + strings.TrimPrefix(az.Identifier.Value, "*.")

	// Do a best-effort lookup to see if we've already created this DNS name
	// in a previous attempt. Don't burn too much time on it, though. Worst
	// case we ask the server to create something that already exists.
	lookupTXT := e.lookupTXT
	if lookupTXT == nil {
		lookupTXT = new(net.Resolver).LookupTXT
	}
	lookupCtx, lookupCancel := context.WithTimeout(ctx, 500*time.Millisecond)
	txts, _ := lookupTXT(lookupCtx, key)
	lookupCancel()
	if slices.Contains(txts, rec) {
		logf("TXT record already existed for %s", key)
		return ch, false, nil
	}

	setDNS := e.setDNS
	if setDNS == nil {
		setDNS = func(ctx context.Context, b *ipnlocal.LocalBackend, name, value string) error {
			return b.SetDNS(ctx, name, value)
		}
	}
	logf("starting SetDNS call for %s...", key)
	if err := setDNS(ctx, b, key, rec); err != nil {
		return nil, false, fmt.Errorf("SetDNS %q => %q: %w", key, rec, err)
	}
	logf("did SetDNS for %s", key)
	return ch, true, nil
}

// validLookingCertDomain reports whether name looks like a valid domain
// name that we might be able to get a cert for.
//
// It's a light check primarily for double checking before it's used as
// part of a filesystem path. The actual validation happens in
// resolveCertDomain.
func validLookingCertDomain(name string) bool {
	if name == "" ||
		strings.Contains(name, "..") ||
		strings.ContainsAny(name, ":/\\\x00") ||
		!strings.Contains(name, ".") {
		return false
	}
	// Only allow * as a wildcard prefix "*.domain.tld"
	if rest, ok := strings.CutPrefix(name, "*."); ok {
		if strings.Contains(rest, "*") || !strings.Contains(rest, ".") {
			return false
		}
	} else if strings.Contains(name, "*") {
		return false
	}
	return true
}

// resolveCertDomain validates a domain and returns the cert domain to use.
//
//   - "node.ts.net" -> "node.ts.net" (exact CertDomain match)
//   - "*.node.ts.net" -> "*.node.ts.net" (explicit wildcard, requires NodeAttrDNSSubdomainResolve)
//   - "foo.com" -> "foo.com" (bring-your-own Funnel domain referenced by the
//     local serve config; issued via tls-alpn-01 in getCertPEM)
//
// Subdomain requests like "app.node.ts.net" are rejected; callers should
// request "*.node.ts.net" explicitly for subdomain coverage.
func (e *extension) resolveCertDomain(b *ipnlocal.LocalBackend, domain string) (string, error) {
	if domain == "" {
		return "", errors.New("missing domain name")
	}

	// Read the netmap once to get both CertDomains and capabilities atomically.
	nm := b.NetMapNoPeers()
	if nm == nil {
		return "", errors.New("no netmap available")
	}
	certDomains := nm.DNS.CertDomains
	if len(certDomains) == 0 && !e.isBYOFunnelDomain(b, domain) {
		return "", errors.New("your Tailscale account does not support getting TLS certs")
	}

	// Wildcard request like "*.node.ts.net".
	if base, ok := strings.CutPrefix(domain, "*."); ok {
		if !nm.AllCaps.Contains(nodecap.DNSSubdomainResolve) {
			return "", fmt.Errorf("wildcard certificates are not enabled for this node")
		}
		if !slices.Contains(certDomains, base) {
			return "", fmt.Errorf("invalid domain %q; wildcard certificates are not enabled for this domain", domain)
		}
		return domain, nil
	}

	// Exact CertDomain match.
	if slices.Contains(certDomains, domain) {
		return domain, nil
	}

	// Bring-your-own Funnel domain (e.g. "foo.com"). The serve config
	// references the domain as a Funnel target on :443; cert acquisition
	// happens via tls-alpn-01 in getCertPEM.
	if e.isBYOFunnelDomain(b, domain) {
		return domain, nil
	}

	return "", fmt.Errorf("invalid domain %q; must be one of %q", domain, certDomains)
}

// setCertPending sets or clears the in-flight ACME issuance state for
// domain and updates the [certPendingWarnable] to reflect the current
// set of pending domains.
func (e *extension) setCertPending(b *ipnlocal.LocalBackend, domain string, pending bool) {
	e.pendingCertDomainsMu.Lock()
	defer e.pendingCertDomainsMu.Unlock()
	if pending {
		e.pendingCertDomains.Make()
		e.pendingCertDomains.Add(domain)
	} else {
		e.pendingCertDomains.Delete(domain)
	}
	if e.pendingCertDomains.Len() == 0 {
		b.HealthTracker().SetHealthy(certPendingWarnable)
		return
	}
	b.HealthTracker().SetUnhealthy(certPendingWarnable, health.Args{
		health.ArgDomains: joinedPendingCertDomainsLocked(e.pendingCertDomains),
	})
}

func joinedPendingCertDomainsLocked(s set.Set[string]) string {
	ds := slicesx.MapKeys(s)
	slices.Sort(ds)
	return strings.Join(ds, ", ")
}

// parseCertificate returns the leaf certificate from the given
// TLSCertKeyPair's CertPEM.
func parseCertificate(kp *ipnlocal.TLSCertKeyPair) (*x509.Certificate, error) {
	block, _ := pem.Decode(kp.CertPEM)
	if block == nil {
		return nil, fmt.Errorf("error parsing certificate PEM")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("PEM block is %q, not a CERTIFICATE", block.Type)
	}
	return x509.ParseCertificate(block.Bytes)
}
