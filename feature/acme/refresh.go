// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package acme

import (
	"context"
	"iter"
	"net"
	"strconv"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/types/views"
	"tailscale.com/util/set"
)

// certRefreshInterval is how often the background loop iterates the set
// of applicable cert domains and pokes the renewal machinery. The loop
// is only started while there's at least one HTTPS Web entry in the
// ServeConfig, so this cadence doesn't tick on idle/mobile nodes.
const certRefreshInterval = time.Hour

// updateCertRefreshLoop starts or stops the background TLS cert refresh
// loop based on whether the backend currently has any HTTPS-serving
// hostname whose cert should be kept fresh. The loop runs only while:
//
//   - the node is in [ipn.Running], and
//   - the current [ipn.ServeConfig] has at least one HTTPS-serving entry.
//
// We deliberately don't keep an idle timer around on hosts that have no
// certs to maintain (e.g. mobile devices that never run Serve), so this
// is called whenever any of those inputs change: state transitions and
// ServeConfig reloads. The caller (in [ipn/ipnlocal]) holds b.mu when
// invoking this; we use our own e.mu for the refresh-loop bookkeeping.
func (e *extension) updateCertRefreshLoop(b *ipnlocal.LocalBackend, state ipn.State, sc ipn.ServeConfigView) {
	shouldRun := state == ipn.Running && serveConfigUsesACMECerts(sc)

	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case shouldRun && e.certRefreshCancel == nil:
		ctx, cancel := context.WithCancel(e.baseCtx)
		if e.Go(func() { e.certRefreshLoop(ctx, b) }) {
			e.certRefreshCancel = cancel
		} else {
			cancel()
		}
	case !shouldRun && e.certRefreshCancel != nil:
		e.certRefreshCancel()
		e.certRefreshCancel = nil
	}
}

// certRefreshLoop periodically iterates the domains configured for
// Serve or Funnel HTTPS and calls GetCertPEM on each. The existing
// renewal machinery in getCertPEM decides whether anything needs to
// happen (ARI check or expiry-based fallback); the loop just ensures
// it runs even on nodes that see no inbound TLS traffic.
//
// The first iteration runs as soon as the process is
// initialRefreshDelay old: at once on a node that has been up for a
// while and just enabled Serve, and after the delay on one that just
// started. Requests for a cert made meanwhile, by tailscale cert or by a
// TLS handshake, are not held up by this.
func (e *extension) certRefreshLoop(ctx context.Context, b *ipnlocal.LocalBackend) {
	if envknob.IsCertShareReadOnlyMode() {
		b.Logger()("cert refresh loop: cert-share read-only mode; loop is a no-op")
		return
	}

	clock := b.Clock()
	if wait := e.initialRefreshDelay - clock.Since(e.startedAt); wait > 0 && !e.startedAt.IsZero() {
		b.Logger()("cert refresh loop: first check in %v", wait.Round(time.Second))
		t, waitCh := clock.NewTimer(wait)
		select {
		case <-waitCh:
		case <-ctx.Done():
			t.Stop()
			return
		}
	}

	ticker, tickerCh := clock.NewTicker(certRefreshInterval)
	defer ticker.Stop()
	for {
		e.refreshApplicableCerts(ctx, b)
		select {
		case <-tickerCh:
		case <-ctx.Done():
			return
		}
	}
}

// refreshApplicableCerts is one iteration of the cert refresh loop.
//
// It enumerates the Serve/Funnel-configured HTTPS hostnames, keeps
// those that resolveCertDomain accepts (CertDomain, wildcard, or BYO
// Funnel domain), and calls [LocalBackend.GetCertPEM] for each. The
// renewal decision is delegated to the existing logic in getCertPEM.
func (e *extension) refreshApplicableCerts(ctx context.Context, b *ipnlocal.LocalBackend) {
	sc := b.ServeConfig()
	if !sc.Valid() {
		return
	}

	want := set.Set[string]{}
	consider := func(host string) {
		if host == "" {
			return
		}
		if _, err := e.resolveCertDomain(b, host); err != nil {
			return
		}
		want.Add(host)
	}
	for host := range httpsWebHosts(sc) {
		consider(host)
	}
	for _, tcp := range sc.TCPs() {
		consider(tcp.TerminateTLS())
	}
	for _, svc := range sc.Services().All() {
		for _, tcp := range svc.TCP().All() {
			consider(tcp.TerminateTLS())
		}
	}
	if want.Len() == 0 {
		return
	}

	for d := range want {
		e.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			if _, err := e.getCertPEMWithValidity(ctx, b, d, 0); err != nil {
				b.Logger()("cert refresh: %s: %v", d, err)
			}
		})
	}
}

// serveConfigUsesACMECerts reports whether sc has any entry that
// causes tailscaled to obtain ACME-managed TLS certs: an HTTPS Web
// entry (background, foreground, or service) or a TCP handler with
// TerminateTLS set (`tailscale serve --tls-terminated-tcp`).
func serveConfigUsesACMECerts(sc ipn.ServeConfigView) bool {
	if !sc.Valid() {
		return false
	}
	for range httpsWebHosts(sc) {
		return true
	}
	for _, tcp := range sc.TCPs() {
		if tcp.TerminateTLS() != "" {
			return true
		}
	}
	for _, svc := range sc.Services().All() {
		for _, tcp := range svc.TCP().All() {
			if tcp.TerminateTLS() != "" {
				return true
			}
		}
	}
	return false
}

// httpsWebHosts returns an iterator over the hostnames of the Web
// entries in sc that are served over HTTPS. It covers background,
// foreground, and Service Web entries.
//
// A Web entry does not record whether it is HTTP or HTTPS. That lives
// on the TCP handler for the entry's port in the same config: the
// node's handlers for background and foreground entries, and the
// Service's handlers for Service entries. Entries whose handler does
// not have HTTPS set, such as those from `tailscale serve --http=80`,
// are skipped because they never need a cert.
func httpsWebHosts(sc ipn.ServeConfigView) iter.Seq[string] {
	type webMap = views.MapFn[ipn.HostPort, *ipn.WebServerConfig, ipn.WebServerConfigView]
	type tcpMap = views.MapFn[uint16, *ipn.TCPPortHandler, ipn.TCPPortHandlerView]
	return func(yield func(string) bool) {
		// walk yields the HTTPS hosts of one Web map, resolving each
		// entry's port against the TCP handlers in tcp. It reports
		// whether iteration should continue.
		walk := func(web webMap, tcp tcpMap) bool {
			for hp := range web.All() {
				host, portStr, err := net.SplitHostPort(string(hp))
				if err != nil {
					continue
				}
				port, err := strconv.ParseUint(portStr, 10, 16)
				if err != nil {
					continue
				}
				th, ok := tcp.GetOk(uint16(port))
				if !ok || !th.HTTPS() {
					continue
				}
				if !yield(host) {
					return false
				}
			}
			return true
		}
		if !walk(sc.Web(), sc.TCP()) {
			return
		}
		for _, conf := range sc.Foreground().All() {
			if !walk(conf.Web(), conf.TCP()) {
				return
			}
		}
		for _, svc := range sc.Services().All() {
			if !walk(svc.Web(), svc.TCP()) {
				return
			}
		}
	}
}
