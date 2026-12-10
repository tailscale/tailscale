// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package acme registers the ACME/TLS-cert feature and implements its
// associated [ipnext.Extension]. The extension owns the per-LocalBackend
// in-flight certificate issuances, the dns-01 propagation settle, the
// refresh loop's cancel func, and the test-only hooks; together with the
// cert acquisition logic in this package, it is everything tailscaled
// needs to obtain and renew TLS certificates via ACME.
//
// In builds without ACME support (js or ts_omit_acme), this package is
// not linked in; [ipn/ipnlocal] then exposes only stub wrappers that
// return errNoCerts or no-op.
package acme

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/feature"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	xacme "tailscale.com/tempfork/acme"
	"tailscale.com/tsconst"
	"tailscale.com/types/logger"
	"tailscale.com/util/clientmetric"
	"tailscale.com/util/set"
)

// featureName is the name of the feature implemented by this package.
const featureName = "acme"

func init() {
	if !feature.Register(featureName) {
		return
	}
	ipnext.RegisterExtension(featureName, newExtension)

	ipnlocal.HookGetCertPEM.Set(getCertPEMHook)
	ipnlocal.HookGetACMETLSALPNCert.Set(getACMETLSALPNCertHook)
	ipnlocal.HookGetACMETLSALPNProto.Set(getACMETLSALPNProtoHook)
	if buildfeatures.HasServe {
		// The refresh loop only renews certs for Serve's hostnames.
		ipnlocal.HookUpdateCertRefreshLoop.Set(updateCertRefreshLoopHook)
	}
	ipnlocal.HookShutdownCertRefreshLoop.Set(shutdownCertRefreshLoopHook)
	ipnlocal.HookConfigureCertsForTest.Set(configureCertsForTestHook)
	ipnlocal.HookHandleC2NTLSCertStatus.Set(handleC2NTLSCertStatus)
	ipnlocal.HookCertStatus.Set(certStatusHook)
}

// errNoExt is returned when a hook is invoked on a [*ipnlocal.LocalBackend]
// that has no [extension] registered (shouldn't happen in practice, but
// guards against misuse from tests that swap extension registrations).
var errNoExt = errors.New("acme extension not registered on this LocalBackend")

// extension is the ACME/cert [ipnext.Extension]. It owns the
// per-[*ipnlocal.LocalBackend] state previously held in package-level
// globals and in [*ipnlocal.LocalBackend] fields.
//
// All methods that take a [*ipnlocal.LocalBackend] argument operate on
// the backend the extension was instantiated for; the argument is
// passed through from the hook in [ipn/ipnlocal] rather than stored on
// the extension, which keeps the extension's lifecycle independent of
// any specific backend reference.
type extension struct {
	logf logger.Logf

	// accountMu serialises ACME account setup (key generation, LE
	// registration) so two first-time issuances don't create separate
	// accounts.
	accountMu syncs.Mutex

	// renewMu guards renewCertAt. It is held across the ARI fetch that
	// decides a domain's renewal time, so nothing that must stay prompt
	// waits on it.
	renewMu     syncs.Mutex
	renewCertAt map[string]time.Time // lazily initialized under renewMu

	// inflightMu guards inflight.
	inflightMu syncs.Mutex
	// inflight holds the issuance running for each domain, so a domain
	// has at most one getCertPEM running at a time. Entries are removed
	// when the issuance finishes.
	inflight map[string]*issuance

	// baseCtx is the parent context of every issuance and of the cert
	// refresh loop, independent of any caller's context.
	// [extension.Shutdown] cancels it via baseCancel. Both are set by
	// newExtension and never nil in production.
	baseCtx    context.Context
	baseCancel context.CancelFunc

	// goMu serialises [extension.Go] against [extension.Shutdown]. It
	// is never held while taking another mutex.
	goMu sync.Mutex

	// pendingACMETLSALPNCerts maps SNI names to short-lived ACME
	// tls-alpn-01 challenge certificates while an ACME order is
	// waiting for validation. Entries are deleted by the cleanup
	// function returned from storeACMETLSALPNCert after the challenge
	// validation path finishes, whether it succeeds or fails.
	pendingACMETLSALPNCerts syncs.Map[string, *tls.Certificate]

	// pendingCertDomains tracks the set of domains for which an ACME
	// issuance is currently in flight with no usable cached cert. It
	// backs the tls-cert-pending health Warnable.
	// Guarded by pendingCertDomainsMu.
	pendingCertDomainsMu sync.Mutex
	pendingCertDomains   set.Set[string]

	// wg tracks all background goroutines spawned by this extension
	// (async cert renewals, the cert refresh loop and its per-domain
	// workers). [extension.Shutdown] waits on it.
	wg sync.WaitGroup

	// goroutinesStarted counts goroutines started via [extension.Go].
	// Tests use it to assert whether an operation kicked off async work.
	goroutinesStarted atomic.Int64

	// startedAt is when this extension was created, which is when
	// tailscaled started. The cert refresh loop makes no proactive
	// attempt until the process is initialRefreshDelay old; see
	// certRefreshLoop.
	startedAt time.Time
	// initialRefreshDelay is how old the process must be before the cert
	// refresh loop's first attempt. Zero means no wait. Set once by
	// newExtension; tests set it directly.
	initialRefreshDelay time.Duration

	// dnsSettle is how long a dns-01 issuance waits after publishing
	// its TXT record before asking the CA to validate. Zero means no
	// wait. Set once by newExtension; tests set it directly.
	dnsSettle time.Duration

	// setDNS and lookupTXT, if non-nil, replace [LocalBackend.SetDNS]
	// and the system resolver's TXT lookup in the dns-01 flow. Tests
	// set them; production leaves them nil.
	setDNS    func(ctx context.Context, b *ipnlocal.LocalBackend, name, value string) error
	lookupTXT func(ctx context.Context, name string) ([]string, error)

	// mu guards the test/lifecycle fields below.
	mu sync.Mutex

	// getCertForTest is used to retrieve TLS certificates in tests.
	// See [LocalBackend.ConfigureCertsForTest].
	getCertForTest func(hostname string) (*ipnlocal.TLSCertKeyPair, error)

	// certRefreshCancel stops the background TLS cert refresh loop.
	// Non-nil from when updateCertRefreshLoop starts the loop until it
	// stops it. Shutdown stops the loop through baseCtx instead.
	certRefreshCancel context.CancelFunc
}

// Go runs f in a new goroutine tracked by e.wg and reports whether it
// did. It does nothing once [extension.Shutdown] has begun.
func (e *extension) Go(f func()) bool {
	e.goMu.Lock()
	defer e.goMu.Unlock()
	if e.baseCtx.Err() != nil {
		return false
	}
	e.wg.Add(1)
	e.goroutinesStarted.Add(1)
	go func() {
		defer e.wg.Done()
		f()
	}()
	return true
}

// newExtension is the [ipnext.NewExtensionFn] registered for this
// feature. It is called once per [*ipnlocal.LocalBackend].
func newExtension(logf logger.Logf, sb ipnext.SafeBackend) (ipnext.Extension, error) {
	baseCtx, baseCancel := context.WithCancel(context.Background())
	return &extension{
		logf:                logger.WithPrefix(logf, featureName+": "),
		baseCtx:             baseCtx,
		baseCancel:          baseCancel,
		dnsSettle:           dnsSettleFromEnv(logf),
		startedAt:           sb.Clock().Now(),
		initialRefreshDelay: defaultInitialRefreshDelay,
	}, nil
}

// defaultInitialRefreshDelay is how old tailscaled must be before the cert
// refresh loop makes its first attempt. An issuance spends at least
// control's propagation wait and the dns-01 settle before the CA is
// asked to validate, so a process younger than this cannot complete an
// issuance it starts. A process that is restarted more often than this,
// by a service manager in a restart loop for example, would otherwise
// send control one set-dns request per start and never get a cert.
const defaultInitialRefreshDelay = time.Minute

// defaultDNSSettle is how long a dns-01 issuance waits after control
// has published the TXT record before asking the CA to validate it.
// Control answers set-dns after a fixed wait of its own, but the record
// reaches the DNS provider's anycast servers some time later, and the CA
// validates from several vantage points that must all see it.
const defaultDNSSettle = 30 * time.Second

// dnsSettleFromEnv returns the dns-01 settle to use: defaultDNSSettle,
// or the duration in TS_DEBUG_ACME_DNS_SETTLE when it is set. "0"
// disables the settle.
func dnsSettleFromEnv(logf logger.Logf) time.Duration {
	s := envknob.String("TS_DEBUG_ACME_DNS_SETTLE")
	if s == "" {
		return defaultDNSSettle
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		logf("acme: ignoring TS_DEBUG_ACME_DNS_SETTLE=%q: %v", s, err)
		return defaultDNSSettle
	}
	if d < 0 {
		logf("acme: ignoring TS_DEBUG_ACME_DNS_SETTLE=%q: negative", s)
		return defaultDNSSettle
	}
	return d
}

// Name implements [ipnext.Extension].
func (e *extension) Name() string { return featureName }

// Init implements [ipnext.Extension].
func (e *extension) Init(ipnext.Host) error { return nil }

// Shutdown implements [ipnext.Extension]. It cancels baseCtx and waits
// for all goroutines to finish.
func (e *extension) Shutdown() error {
	e.goMu.Lock()
	e.baseCancel()
	e.goMu.Unlock()
	e.wg.Wait()
	return nil
}

// extFor returns the [*extension] for b, or an error if no acme
// extension is registered on b.
func extFor(b *ipnlocal.LocalBackend) (*extension, error) {
	e, ok := ipnlocal.GetExt[*extension](b)
	if !ok {
		return nil, errNoExt
	}
	return e, nil
}

// Hook adapter funcs that thread (b *ipnlocal.LocalBackend) into the
// extension's methods. These are what get installed in
// [ipnlocal.Hook*] at init time.

func getCertPEMHook(ctx context.Context, b *ipnlocal.LocalBackend, domain string, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
	e, err := extFor(b)
	if err != nil {
		return nil, err
	}
	pair, err := e.getCertPEMWithValidity(ctx, b, domain, minValidity)
	if err != nil {
		if ae, ok := errors.AsType[*xacme.Error](err); ok {
			if d, ok := xacme.RateLimit(ae); ok {
				return nil, certRateLimitedError{retryAfter: d, underlying: err}
			}
		}
		return nil, err
	}
	return pair, nil
}

func getACMETLSALPNCertHook(b *ipnlocal.LocalBackend, hi *tls.ClientHelloInfo) (*tls.Certificate, bool) {
	e, err := extFor(b)
	if err != nil {
		return nil, false
	}
	return e.getACMETLSALPNCert(hi)
}

func getACMETLSALPNProtoHook(b *ipnlocal.LocalBackend, hi *tls.ClientHelloInfo) (string, bool) {
	e, err := extFor(b)
	if err != nil {
		return "", false
	}
	return e.getACMETLSALPNProto(hi)
}

func updateCertRefreshLoopHook(b *ipnlocal.LocalBackend, state ipn.State, sc ipn.ServeConfigView) {
	e, err := extFor(b)
	if err != nil {
		return
	}
	e.updateCertRefreshLoop(b, state, sc)
}

func shutdownCertRefreshLoopHook(b *ipnlocal.LocalBackend) {
	e, err := extFor(b)
	if err != nil {
		return
	}
	e.Shutdown()
}

func configureCertsForTestHook(b *ipnlocal.LocalBackend, getCert func(string) (*ipnlocal.TLSCertKeyPair, error)) {
	e, err := extFor(b)
	if err != nil {
		panic(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.getCertForTest = getCert
}

func handleC2NTLSCertStatus(b *ipnlocal.LocalBackend, w http.ResponseWriter, r *http.Request) {
	e, err := extFor(b)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	e.handleC2NTLSCertStatus(b, w, r)
}

func certStatusHook(b *ipnlocal.LocalBackend, domain string) (*tailcfg.C2NTLSCertInfo, error) {
	e, err := extFor(b)
	if err != nil {
		return nil, err
	}
	return e.certStatus(b, domain)
}

// ACME / cert metrics. These are package-level (process-wide) because
// they aggregate across all [*extension]s in the process.
var (
	metricACMEDNS01Start       = clientmetric.NewCounter("cert_acme_dns01_start")
	metricACMEDNS01Success     = clientmetric.NewCounter("cert_acme_dns01_success")
	metricACMEDNS01Failure     = clientmetric.NewCounter("cert_acme_dns01_failure")
	metricACMETLSALPN01Start   = clientmetric.NewCounter("cert_acme_tls_alpn01_start")
	metricACMETLSALPN01Success = clientmetric.NewCounter("cert_acme_tls_alpn01_success")
	metricACMETLSALPN01Failure = clientmetric.NewCounter("cert_acme_tls_alpn01_failure")
)

// certPendingWarnable fires while ACME is fetching a TLS certificate
// for which no usable cached copy exists (initial issuance or after
// the cached cert has expired). Async renewal of a still-valid cert
// does not fire it.
var certPendingWarnable = health.Register(&health.Warnable{
	Code:     tsconst.HealthWarnableTLSCertPending,
	Title:    "Fetching TLS certificate",
	Severity: health.SeverityLow,
	Text: func(args health.Args) string {
		return "Fetching TLS certificate via ACME for: " + args[health.ArgDomains]
	},
})
