// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ios && !android && !js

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
	"crypto/x509/pkix"
	"embed"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnlocal/ipnlocaltest"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	xacme "tailscale.com/tempfork/acme"
	"tailscale.com/tsconst"
	"tailscale.com/tstest"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/util/must"
	"tailscale.com/util/set"
)

//go:embed testdata/*
var certTestFS embed.FS

// extOf returns the [*extension] registered on b, failing the test if
// it's not present.
func extOf(t *testing.T, b *ipnlocal.LocalBackend) *extension {
	t.Helper()
	e, ok := ipnlocal.GetExt[*extension](b)
	if !ok {
		t.Fatal("acme extension not registered on backend")
	}
	return e
}

func TestCertRequest(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	tests := []struct {
		name     string
		domain   string
		wantSANs []string
	}{
		{
			name:     "example-com",
			domain:   "example.com",
			wantSANs: []string{"example.com"},
		},
		{
			name:     "wildcard-example-com",
			domain:   "*.example.com",
			wantSANs: []string{"*.example.com", "example.com"},
		},
		{
			name:     "wildcard-foo-bar-com",
			domain:   "*.foo.bar.com",
			wantSANs: []string{"*.foo.bar.com", "foo.bar.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			csrDER, err := certRequest(key, tt.domain, nil)
			if err != nil {
				t.Fatalf("certRequest: %v", err)
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				t.Fatalf("ParseCertificateRequest: %v", err)
			}
			if csr.Subject.CommonName != tt.domain {
				t.Errorf("CommonName = %q, want %q", csr.Subject.CommonName, tt.domain)
			}
			if !slices.Equal(csr.DNSNames, tt.wantSANs) {
				t.Errorf("DNSNames = %v, want %v", csr.DNSNames, tt.wantSANs)
			}
		})
	}
}

func TestResolveCertDomain(t *testing.T) {
	tests := []struct {
		name        string
		domain      string
		certDomains []string
		hasCap      bool
		skipNetmap  bool
		want        string
		wantErr     string
	}{
		{
			name:        "exact_match",
			domain:      "node.ts.net",
			certDomains: []string{"node.ts.net"},
			want:        "node.ts.net",
		},
		{
			name:        "exact_match_with_cap",
			domain:      "node.ts.net",
			certDomains: []string{"node.ts.net"},
			hasCap:      true,
			want:        "node.ts.net",
		},
		{
			name:        "wildcard_with_cap",
			domain:      "*.node.ts.net",
			certDomains: []string{"node.ts.net"},
			hasCap:      true,
			want:        "*.node.ts.net",
		},
		{
			name:        "wildcard_without_cap",
			domain:      "*.node.ts.net",
			certDomains: []string{"node.ts.net"},
			wantErr:     "wildcard certificates are not enabled for this node",
		},
		{
			name:        "wildcard_wrong_domain_with_cap",
			domain:      "*.other.com",
			certDomains: []string{"node.ts.net"},
			hasCap:      true,
			wantErr:     `invalid domain "*.other.com"; wildcard certificates are not enabled for this domain`,
		},
		{
			name:        "missing_domain",
			domain:      "",
			certDomains: []string{"node.ts.net"},
			wantErr:     "missing domain name",
		},
		{
			name:        "no_cert_domains_with_cap",
			domain:      "node.ts.net",
			certDomains: nil,
			hasCap:      true,
			wantErr:     "your Tailscale account does not support getting TLS certs",
		},
		{
			name:        "no_cert_domains_without_cap",
			domain:      "node.ts.net",
			certDomains: nil,
			wantErr:     "your Tailscale account does not support getting TLS certs",
		},
		{
			name:        "subdomain_request_rejected_without_cap",
			domain:      "app.node.ts.net",
			certDomains: []string{"node.ts.net"},
			wantErr:     `invalid domain "app.node.ts.net"; must be one of ["node.ts.net"]`,
		},
		{
			name:        "subdomain_request_rejected_with_cap",
			domain:      "app.node.ts.net",
			certDomains: []string{"node.ts.net"},
			hasCap:      true,
			wantErr:     `invalid domain "app.node.ts.net"; must be one of ["node.ts.net"]`,
		},
		{
			name:       "nil_netmap",
			domain:     "node.ts.net",
			skipNetmap: true,
			wantErr:    "no netmap available",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := ipnlocaltest.NewBackend(t)
			e := extOf(t, b)

			if !tt.skipNetmap {
				var allCaps set.Set[nodecap.Cap]
				if tt.hasCap {
					allCaps = set.Of(nodecap.DNSSubdomainResolve)
				}
				b.ForTest().SetNetMap(&netmap.NetworkMap{
					SelfNode: (&tailcfg.Node{}).View(),
					DNS: tailcfg.DNSConfig{
						CertDomains: tt.certDomains,
					},
					AllCaps: allCaps,
				})
			}

			got, err := e.resolveCertDomain(b, tt.domain)
			if tt.wantErr != "" {
				if err == nil {
					t.Errorf("resolveCertDomain(%q) = %q, want error %q", tt.domain, got, tt.wantErr)
				} else if err.Error() != tt.wantErr {
					t.Errorf("resolveCertDomain(%q) error = %q, want %q", tt.domain, err.Error(), tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Errorf("resolveCertDomain(%q) error = %v, want nil", tt.domain, err)
				return
			}
			if got != tt.want {
				t.Errorf("resolveCertDomain(%q) = %q, want %q", tt.domain, got, tt.want)
			}
		})
	}
}

func TestValidLookingCertDomain(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"foo.com", true},
		{"foo..com", false},
		{"foo/com.com", false},
		{"NUL", false},
		{"", false},
		{"foo\\bar.com", false},
		{"foo\x00bar.com", false},
		// Wildcard tests
		{"*.foo.com", true},
		{"*.foo.bar.com", true},
		{"*foo.com", false},      // must be *.
		{"*.com", false},         // must have domain after *.
		{"*.", false},            // must have domain after *.
		{"*.*.foo.com", false},   // no nested wildcards
		{"foo.*.bar.com", false}, // no wildcard mid-string
		{"app.foo.com", true},    // regular subdomain
		{"*", false},             // bare asterisk
	}
	for _, tt := range tests {
		if got := validLookingCertDomain(tt.in); got != tt.want {
			t.Errorf("validLookingCertDomain(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestACMETLSALPNCertHook(t *testing.T) {
	b := ipnlocaltest.NewBackend(t)
	e := extOf(t, b)
	cert := &tls.Certificate{}
	cleanup := e.storeACMETLSALPNCert("example.com", cert)
	defer cleanup()

	if got, ok := b.ForTest().GetACMETLSALPNCert(&tls.ClientHelloInfo{
		ServerName:      "example.com",
		SupportedProtos: []string{xacme.ALPNProto},
	}); !ok || got != cert {
		t.Fatalf("getACMETLSALPNCert = %v, %v; want stored cert, true", got, ok)
	}
	if _, ok := b.ForTest().GetACMETLSALPNCert(&tls.ClientHelloInfo{
		ServerName:      "example.com",
		SupportedProtos: []string{"http/1.1"},
	}); ok {
		t.Fatal("getACMETLSALPNCert without acme ALPN = ok, want false")
	}
	if _, ok := b.ForTest().GetACMETLSALPNCert(&tls.ClientHelloInfo{
		ServerName:      "other.example.com",
		SupportedProtos: []string{xacme.ALPNProto},
	}); ok {
		t.Fatal("getACMETLSALPNCert for other name = ok, want false")
	}

	otherBackend := ipnlocaltest.NewBackend(t)
	if _, ok := otherBackend.ForTest().GetACMETLSALPNCert(&tls.ClientHelloInfo{
		ServerName:      "example.com",
		SupportedProtos: []string{xacme.ALPNProto},
	}); ok {
		t.Fatal("getACMETLSALPNCert on different LocalBackend = ok, want false")
	}
}

func TestShouldUseACMETLSALPN01(t *testing.T) {
	const (
		tsNetDomain = "node.ts.net"
		byoDomain   = "foo.com"
	)
	previous := &ipnlocal.TLSCertKeyPair{}

	httpsTCP := map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}}
	terminateTLSTCP := map[uint16]*ipn.TCPPortHandler{443: {TCPForward: "127.0.0.1:8080", TerminateTLS: tsNetDomain}}
	rawForwardTCP := map[uint16]*ipn.TCPPortHandler{443: {TCPForward: "127.0.0.1:8080"}}
	plainHTTPTCP := map[uint16]*ipn.TCPPortHandler{443: {HTTP: true}}

	setServe := func(b *ipnlocal.LocalBackend, tcp map[uint16]*ipn.TCPPortHandler, hosts ...string) {
		funnel := map[ipn.HostPort]bool{}
		for _, h := range hosts {
			funnel[ipn.HostPort(h+":443")] = true
		}
		b.ForTest().SetServeConfig((&ipn.ServeConfig{
			TCP:         tcp,
			AllowFunnel: funnel,
		}).View())
	}
	setNetmap := func(b *ipnlocal.LocalBackend, caps []nodecap.Cap, certDomains ...string) {
		b.ForTest().SetNetMap(&netmap.NetworkMap{
			SelfNode: (&tailcfg.Node{}).View(),
			AllCaps:  set.SetOf(caps),
			DNS:      tailcfg.DNSConfig{CertDomains: certDomains},
		})
	}

	funnelCap := []nodecap.Cap{nodecap.Funnel}

	tests := []struct {
		name             string
		domain           string
		previous         *ipnlocal.TLSCertKeyPair
		funnel           []string
		tcp              map[uint16]*ipn.TCPPortHandler
		caps             []nodecap.Cap
		netmap           []string // CertDomains; if nil, no netmap installed
		customFunnelPort uint16   // if non-zero, install a custom Funnel flow handler for this port
		want             bool
	}{
		{
			name:     "tsnet_renewal",
			domain:   tsNetDomain,
			previous: previous,
			funnel:   []string{tsNetDomain},
			tcp:      httpsTCP,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     true,
		},
		{
			name:     "tsnet_renewal_terminate_tls",
			domain:   tsNetDomain,
			previous: previous,
			funnel:   []string{tsNetDomain},
			tcp:      terminateTLSTCP,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     true,
		},
		{
			name:     "tsnet_renewal_no_funnel_cap",
			domain:   tsNetDomain,
			previous: previous,
			funnel:   []string{tsNetDomain},
			tcp:      httpsTCP,
			caps:     nil,
			netmap:   []string{tsNetDomain},
			want:     false,
		},
		{
			name:     "tsnet_renewal_no_tcp443",
			domain:   tsNetDomain,
			previous: previous,
			funnel:   []string{tsNetDomain},
			tcp:      nil,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     false,
		},
		{
			name:     "tsnet_renewal_raw_tcp_forward",
			domain:   tsNetDomain,
			previous: previous,
			funnel:   []string{tsNetDomain},
			tcp:      rawForwardTCP,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     false,
		},
		{
			name:     "tsnet_renewal_plain_http",
			domain:   tsNetDomain,
			previous: previous,
			funnel:   []string{tsNetDomain},
			tcp:      plainHTTPTCP,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     false,
		},
		{
			name:             "tsnet_renewal_custom_funnel_handler_443",
			domain:           tsNetDomain,
			previous:         previous,
			funnel:           []string{tsNetDomain},
			tcp:              httpsTCP,
			caps:             funnelCap,
			netmap:           []string{tsNetDomain},
			customFunnelPort: 443,
			want:             false,
		},
		{
			name:             "tsnet_renewal_custom_funnel_handler_other_port",
			domain:           tsNetDomain,
			previous:         previous,
			funnel:           []string{tsNetDomain},
			tcp:              httpsTCP,
			caps:             funnelCap,
			netmap:           []string{tsNetDomain},
			customFunnelPort: 8443,
			want:             true,
		},
		{
			name:     "tsnet_first_issuance_prefers_dns01",
			domain:   tsNetDomain,
			previous: nil,
			funnel:   []string{tsNetDomain},
			tcp:      httpsTCP,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     false,
		},
		{
			name:     "stale_tsnet_not_byo",
			domain:   "old-node.tail123.ts.net",
			previous: nil,
			funnel:   []string{"old-node.tail123.ts.net"},
			tcp:      httpsTCP,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     false,
		},
		{
			name:     "tsnet_wildcard_rejected",
			domain:   "*." + tsNetDomain,
			previous: previous,
			funnel:   []string{tsNetDomain},
			tcp:      httpsTCP,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     false,
		},
		{
			name:     "tsnet_without_funnel_rejected",
			domain:   tsNetDomain,
			previous: previous,
			funnel:   nil,
			tcp:      httpsTCP,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     false,
		},
		{
			name:     "byo_first_issuance_uses_alpn",
			domain:   byoDomain,
			previous: nil,
			funnel:   []string{byoDomain},
			tcp:      httpsTCP,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     true,
		},
		{
			name:     "byo_renewal_uses_alpn",
			domain:   byoDomain,
			previous: previous,
			funnel:   []string{byoDomain},
			tcp:      httpsTCP,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     true,
		},
		{
			name:     "byo_without_funnel_rejected",
			domain:   byoDomain,
			previous: previous,
			funnel:   nil,
			tcp:      httpsTCP,
			caps:     funnelCap,
			netmap:   []string{tsNetDomain},
			want:     false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := ipnlocaltest.NewBackend(t)
			e := extOf(t, b)
			if tt.customFunnelPort != 0 {
				port := tt.customFunnelPort
				b.SetTCPHandlerForFunnelFlow(func(_ netip.AddrPort, dport uint16) func(net.Conn) {
					if dport == port {
						return func(net.Conn) {}
					}
					return nil
				})
			}
			if tt.netmap != nil {
				setNetmap(b, tt.caps, tt.netmap...)
			}
			setServe(b, tt.tcp, tt.funnel...)
			if got := e.shouldUseACMETLSALPN01(b, tt.domain, tt.previous, t.Logf); got != tt.want {
				t.Errorf("shouldUseACMETLSALPN01(%q, previous=%v) = %v, want %v",
					tt.domain, tt.previous != nil, got, tt.want)
			}
		})
	}
}

func TestIsBYOFunnelDomain(t *testing.T) {
	httpsTCP := map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}}
	rawTCP := map[uint16]*ipn.TCPPortHandler{443: {TCPForward: "127.0.0.1:8080"}}
	funnelCap := []nodecap.Cap{nodecap.Funnel}

	setServe := func(b *ipnlocal.LocalBackend, tcp map[uint16]*ipn.TCPPortHandler, hosts ...string) {
		funnel := map[ipn.HostPort]bool{}
		for _, h := range hosts {
			funnel[ipn.HostPort(h+":443")] = true
		}
		b.ForTest().SetServeConfig((&ipn.ServeConfig{
			TCP:         tcp,
			AllowFunnel: funnel,
		}).View())
	}
	setNetmap := func(b *ipnlocal.LocalBackend, caps []nodecap.Cap, certDomains ...string) {
		b.ForTest().SetNetMap(&netmap.NetworkMap{
			SelfNode: (&tailcfg.Node{}).View(),
			AllCaps:  set.SetOf(caps),
			DNS:      tailcfg.DNSConfig{CertDomains: certDomains},
		})
	}

	tests := []struct {
		name        string
		domain      string
		certDomains []string
		caps        []nodecap.Cap
		tcp         map[uint16]*ipn.TCPPortHandler
		funnel      []string
		want        bool
	}{
		{name: "byo_with_funnel", domain: "foo.com", certDomains: []string{"node.ts.net"}, caps: funnelCap, tcp: httpsTCP, funnel: []string{"foo.com"}, want: true},
		{name: "byo_without_funnel", domain: "foo.com", certDomains: []string{"node.ts.net"}, caps: funnelCap, tcp: httpsTCP, want: false},
		{name: "byo_without_funnel_cap", domain: "foo.com", certDomains: []string{"node.ts.net"}, tcp: httpsTCP, funnel: []string{"foo.com"}, want: false},
		{name: "byo_without_tls_termination", domain: "foo.com", certDomains: []string{"node.ts.net"}, caps: funnelCap, tcp: rawTCP, funnel: []string{"foo.com"}, want: false},
		{name: "tsnet_exact_match_not_byo", domain: "node.ts.net", certDomains: []string{"node.ts.net"}, caps: funnelCap, tcp: httpsTCP, funnel: []string{"node.ts.net"}, want: false},
		{name: "stale_tsnet_not_byo", domain: "old-node.tail123.ts.net", certDomains: []string{"node.ts.net"}, caps: funnelCap, tcp: httpsTCP, funnel: []string{"old-node.tail123.ts.net"}, want: false},
		{name: "stale_tsnet_upper_dot_not_byo", domain: "OLD-NODE.TS.NET.", certDomains: []string{"node.ts.net"}, caps: funnelCap, tcp: httpsTCP, funnel: []string{"OLD-NODE.TS.NET."}, want: false},
		{name: "stale_tsnet_empty_certdomains_not_byo", domain: "old-node.tail123.ts.net", caps: funnelCap, tcp: httpsTCP, funnel: []string{"old-node.tail123.ts.net"}, want: false},
		{name: "wildcard_never_byo", domain: "*.foo.com", certDomains: []string{"node.ts.net"}, caps: funnelCap, tcp: httpsTCP, funnel: []string{"foo.com"}, want: false},
		{name: "empty_never_byo", domain: "", certDomains: []string{"node.ts.net"}, caps: funnelCap, tcp: httpsTCP, funnel: []string{"foo.com"}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := ipnlocaltest.NewBackend(t)
			e := extOf(t, b)
			setNetmap(b, tt.caps, tt.certDomains...)
			setServe(b, tt.tcp, tt.funnel...)
			if got := e.isBYOFunnelDomain(b, tt.domain); got != tt.want {
				t.Errorf("isBYOFunnelDomain(%q) = %v, want %v", tt.domain, got, tt.want)
			}
		})
	}
}

func TestResolveCertDomainBYO(t *testing.T) {
	const (
		tsNetDomain      = "node.ts.net"
		staleTSNetDomain = "old-node.tail123.ts.net"
		byoDomain        = "foo.com"
	)
	b := ipnlocaltest.NewBackend(t)
	e := extOf(t, b)
	b.ForTest().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{}).View(),
		AllCaps:  set.Of(nodecap.Funnel),
		DNS:      tailcfg.DNSConfig{CertDomains: []string{tsNetDomain}},
	})

	// Without a serve config, BYO is rejected.
	if _, err := e.resolveCertDomain(b, byoDomain); err == nil {
		t.Fatalf("resolveCertDomain(%q) without serve config: want error, got nil", byoDomain)
	}

	// Web entry alone (no AllowFunnel) is not enough; the gate is Funnel.
	b.ForTest().SetServeConfig((&ipn.ServeConfig{
		TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
		Web: map[ipn.HostPort]*ipn.WebServerConfig{
			byoDomain + ":443": {Handlers: map[string]*ipn.HTTPHandler{"/": {Proxy: "http://127.0.0.1:8080"}}},
		},
	}).View())
	if _, err := e.resolveCertDomain(b, byoDomain); err == nil {
		t.Fatalf("resolveCertDomain(%q) with Web but no Funnel: want error, got nil", byoDomain)
	}

	// With AllowFunnel and HTTPS on :443, BYO is accepted, while a stale
	// ts.net domain with the same Funnel config is rejected.
	b.ForTest().SetServeConfig((&ipn.ServeConfig{
		TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
		Web: map[ipn.HostPort]*ipn.WebServerConfig{
			byoDomain + ":443":        {Handlers: map[string]*ipn.HTTPHandler{"/": {Proxy: "http://127.0.0.1:8080"}}},
			staleTSNetDomain + ":443": {Handlers: map[string]*ipn.HTTPHandler{"/": {Proxy: "http://127.0.0.1:8080"}}},
		},
		AllowFunnel: map[ipn.HostPort]bool{
			byoDomain + ":443":        true,
			staleTSNetDomain + ":443": true,
		},
	}).View())
	got, err := e.resolveCertDomain(b, byoDomain)
	if err != nil {
		t.Fatalf("resolveCertDomain(%q): %v", byoDomain, err)
	}
	if got != byoDomain {
		t.Errorf("resolveCertDomain(%q) = %q, want %q", byoDomain, got, byoDomain)
	}
	if _, err := e.resolveCertDomain(b, staleTSNetDomain); err == nil {
		t.Fatalf("resolveCertDomain(%q) stale ts.net domain: want error, got nil", staleTSNetDomain)
	}

	// The ts.net path still works alongside BYO entries.
	got, err = e.resolveCertDomain(b, tsNetDomain)
	if err != nil {
		t.Fatalf("resolveCertDomain(%q): %v", tsNetDomain, err)
	}
	if got != tsNetDomain {
		t.Errorf("resolveCertDomain(%q) = %q, want %q", tsNetDomain, got, tsNetDomain)
	}
}

func TestCertStoreRoundTrip(t *testing.T) {
	const testDomain = "example.com"

	// Use fixed verification timestamps so validity doesn't change over time.
	// If you update the test data below, these may also need to be updated.
	testNow := time.Date(2023, time.February, 10, 0, 0, 0, 0, time.UTC)
	testExpired := time.Date(2026, time.February, 10, 0, 0, 0, 0, time.UTC)

	// To re-generate a root certificate and domain certificate for testing,
	// use:
	//
	//   	go run filippo.io/mkcert@latest example.com
	//
	// The content is not important except to be structurally valid so we can be
	// sure the round-trip succeeds.
	testRoot, err := certTestFS.ReadFile("testdata/rootCA.pem")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(testRoot) {
		t.Fatal("Unable to add test CA to the cert pool")
	}

	testCert, err := certTestFS.ReadFile("testdata/example.com.pem")
	if err != nil {
		t.Fatal(err)
	}
	testKey, err := certTestFS.ReadFile("testdata/example.com-key.pem")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name         string
		store        certStore
		debugACMEURL bool
	}{
		{"FileStore", certFileStore{dir: t.TempDir(), testRoots: roots}, false},
		{"FileStore_UnknownCA", certFileStore{dir: t.TempDir()}, true},
		{"StateStore", certStateStore{StateStore: new(mem.Store), testRoots: roots}, false},
		{"StateStore_UnknownCA", certStateStore{StateStore: new(mem.Store)}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.debugACMEURL {
				t.Setenv("TS_DEBUG_ACME_DIRECTORY_URL", "https://acme-staging-v02.api.letsencrypt.org/directory")
			}
			if err := test.store.WriteTLSCertAndKey(testDomain, testCert, testKey); err != nil {
				t.Fatalf("WriteTLSCertAndKey: unexpected error: %v", err)
			}
			kp, err := test.store.Read(testDomain, testNow)
			if err != nil {
				t.Fatalf("Read: unexpected error: %v", err)
			}
			if diff := cmp.Diff(kp.CertPEM, testCert); diff != "" {
				t.Errorf("Certificate (-got, +want):\n%s", diff)
			}
			if diff := cmp.Diff(kp.KeyPEM, testKey); diff != "" {
				t.Errorf("Key (-got, +want):\n%s", diff)
			}
			unexpected, err := test.store.Read(testDomain, testExpired)
			if err != errCertExpired {
				t.Fatalf("Read: expected expiry error: %v", string(unexpected.CertPEM))
			}
			const otherDomain = "other.example.com"
			if err := test.store.WriteTLSCertAndKey(otherDomain, testCert, testKey); err != nil {
				t.Fatalf("WriteTLSCertAndKey: unexpected error: %v", err)
			}
			if _, err := test.store.Read(otherDomain, testNow); !errors.Is(err, errCertInvalid) {
				t.Fatalf("Read(%q) = %v; want errCertInvalid for a name mismatch", otherDomain, err)
			}
		})
	}
}

func TestShouldStartDomainRenewal(t *testing.T) {
	mustMakePair := func(template *x509.Certificate) *ipnlocal.TLSCertKeyPair {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}

		b, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
		if err != nil {
			panic(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: b,
		})

		return &ipnlocal.TLSCertKeyPair{
			Cached:  false,
			CertPEM: certPEM,
			KeyPEM:  []byte("unused"),
		}
	}

	now := time.Unix(1685714838, 0)
	subject := pkix.Name{
		Organization:  []string{"Tailscale, Inc."},
		Country:       []string{"CA"},
		Province:      []string{"ON"},
		Locality:      []string{"Toronto"},
		StreetAddress: []string{"290 Bremner Blvd"},
		PostalCode:    []string{"M5V 3L9"},
	}

	testCases := []struct {
		name      string
		notBefore time.Time
		lifetime  time.Duration
		want      bool
		wantErr   string
	}{
		{
			name:      "should-renew",
			notBefore: now.AddDate(0, 0, -89),
			lifetime:  90 * 24 * time.Hour,
			want:      true,
		},
		{
			name:      "short-lived-renewal",
			notBefore: now.AddDate(0, 0, -7),
			lifetime:  10 * 24 * time.Hour,
			want:      true,
		},
		{
			name:      "no-renew",
			notBefore: now.AddDate(0, 0, -59), // 59 days ago == not 2/3rds of the way through 90 days yet
			lifetime:  90 * 24 * time.Hour,
			want:      false,
		},
	}
	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			ret, err := domainRenewalTimeByExpiry(mustMakePair(&x509.Certificate{
				SerialNumber: big.NewInt(2019),
				Subject:      subject,
				NotBefore:    tt.notBefore,
				NotAfter:     tt.notBefore.Add(tt.lifetime),
			}))

			if tt.wantErr != "" {
				if err == nil {
					t.Errorf("wanted error, got nil")
				} else if err.Error() != tt.wantErr {
					t.Errorf("got err=%q, want %q", err.Error(), tt.wantErr)
				}
			} else {
				renew := now.After(ret)
				if renew != tt.want {
					t.Errorf("got renew=%v (ret=%v), want renew %v", renew, ret, tt.want)
				}
			}
		})
	}
}

func TestDebugACMEDirectoryURL(t *testing.T) {
	for _, tc := range []string{"", "https://acme-staging-v02.api.letsencrypt.org/directory"} {
		const setting = "TS_DEBUG_ACME_DIRECTORY_URL"
		t.Run(tc, func(t *testing.T) {
			t.Setenv(setting, tc)
			e := &extension{}
			ac, err := e.acmeClient(certStateStore{StateStore: new(mem.Store)})
			if err != nil {
				t.Fatalf("acmeClient creation err: %v", err)
			}
			if ac.DirectoryURL != tc {
				t.Fatalf("acmeClient.DirectoryURL = %q, want %q", ac.DirectoryURL, tc)
			}
		})
	}
}

func TestGetCertPEMWithValidity(t *testing.T) {
	const testDomain = "example.com"
	b := ipnlocaltest.NewBackend(t)
	b.SetVarRoot(t.TempDir())
	e := extOf(t, b)

	// Set up netmap with CertDomains so resolveCertDomain works.
	b.ForTest().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{}).View(),
		DNS: tailcfg.DNSConfig{
			CertDomains: []string{testDomain},
		},
	})

	certDirPath, err := certDir(b)
	if err != nil {
		t.Fatalf("certDir error: %v", err)
	}
	if _, err := e.getCertStore(b); err != nil {
		t.Fatalf("getCertStore error: %v", err)
	}
	testRoot, err := certTestFS.ReadFile("testdata/rootCA.pem")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(testRoot) {
		t.Fatal("Unable to add test CA to the cert pool")
	}
	testX509Roots = roots
	defer func() { testX509Roots = nil }()
	tests := []struct {
		name string
		now  time.Time
		// storeCerts is true if the test cert and key should be written to store.
		storeCerts       bool
		readOnlyMode     bool // TS_READ_ONLY_CERTS env var
		wantAsyncRenewal bool // async issuance should be started
		wantIssuance     bool // sync issuance should be started
		wantErr          bool
	}{
		{
			name:             "valid_no_renewal",
			now:              time.Date(2023, time.February, 20, 0, 0, 0, 0, time.UTC),
			storeCerts:       true,
			wantAsyncRenewal: false,
			wantIssuance:     false,
			wantErr:          false,
		},
		{
			name:             "issuance_needed",
			now:              time.Date(2023, time.February, 20, 0, 0, 0, 0, time.UTC),
			storeCerts:       false,
			wantAsyncRenewal: false,
			wantIssuance:     true,
			wantErr:          false,
		},
		{
			name:             "renewal_needed",
			now:              time.Date(2025, time.May, 1, 0, 0, 0, 0, time.UTC),
			storeCerts:       true,
			wantAsyncRenewal: true,
			wantIssuance:     false,
			wantErr:          false,
		},
		{
			name:             "renewal_needed_read_only_mode",
			now:              time.Date(2025, time.May, 1, 0, 0, 0, 0, time.UTC),
			storeCerts:       true,
			readOnlyMode:     true,
			wantAsyncRenewal: false,
			wantIssuance:     false,
			wantErr:          false,
		},
		{
			name:             "no_certs_read_only_mode",
			now:              time.Date(2025, time.May, 1, 0, 0, 0, 0, time.UTC),
			storeCerts:       false,
			readOnlyMode:     true,
			wantAsyncRenewal: false,
			wantIssuance:     false,
			wantErr:          true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.readOnlyMode {
				t.Setenv("TS_CERT_SHARE_MODE", "ro")
			} else {
				t.Setenv("TS_CERT_SHARE_MODE", "")
			}

			os.RemoveAll(certDirPath)
			if tt.storeCerts {
				os.MkdirAll(certDirPath, 0755)
				if err := os.WriteFile(filepath.Join(certDirPath, "example.com.crt"),
					must.Get(certTestFS.ReadFile("testdata/example.com.pem")), 0644); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(certDirPath, "example.com.key"),
					must.Get(certTestFS.ReadFile("testdata/example.com-key.pem")), 0644); err != nil {
					t.Fatal(err)
				}
			}

			b.ForTest().SetClock(tstest.NewClock(tstest.ClockOpts{Start: tt.now}))

			// Every issuance runs in its own goroutine. The result tells
			// the two cases apart. A synchronous caller gets what
			// getCertPEM returned. An async renewal returns the cached
			// cert right away.
			issued := &ipnlocal.TLSCertKeyPair{CertPEM: []byte("issued")}
			var getCertPemWasCalled atomic.Bool
			orig := getCertPEM
			getCertPEM = func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
				getCertPemWasCalled.Store(true)
				return issued, nil
			}
			t.Cleanup(func() { getCertPEM = orig })
			pair, err := b.GetCertPEMWithValidity(context.Background(), testDomain, 0)
			if (err != nil) != tt.wantErr {
				t.Errorf("b.GetCertPemWithValidity got err %v, wants error: '%v'", err, tt.wantErr)
			}
			done := make(chan struct{})
			go func() { e.wg.Wait(); close(done) }()
			select {
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for issuance goroutines to finish")
			case <-done:
			}
			gotIssuance := getCertPemWasCalled.Load() && pair == issued
			gotAsyncRenewal := getCertPemWasCalled.Load() && pair != nil && pair.Cached
			if tt.wantAsyncRenewal != gotAsyncRenewal {
				t.Fatalf("wants getCertPem to be called async: %v, got called %v", tt.wantAsyncRenewal, gotAsyncRenewal)
			}
			if tt.wantIssuance != gotIssuance {
				t.Errorf("wants getCertPem to be called: %v, got called %v", tt.wantIssuance, gotIssuance)
			}
		})
	}
}

// TestGetCertPEMWithValidityTrimsTrailingDot verifies that an SNI
// ServerName with a trailing dot (e.g. "example.com.") resolves to the
// same cached certificate as the dotless form. Per RFC 6066 §3 the SNI
// HostName carries no trailing dot, but some clients send an FQDN with
// one; the cert store keys certs by the dotless domain, so the trailing
// dot must be trimmed before lookup. See tailscale/tailscale#10233.
func TestGetCertPEMWithValidityTrimsTrailingDot(t *testing.T) {
	tstest.AssertNotParallel(t)

	const testDomain = "example.com"
	b := ipnlocaltest.NewBackend(t)
	b.SetVarRoot(t.TempDir())
	e := extOf(t, b)

	// Set up netmap with CertDomains so resolveCertDomain works. Note
	// CertDomains holds the dotless domain, matching what control sends.
	b.ForTest().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{}).View(),
		DNS: tailcfg.DNSConfig{
			CertDomains: []string{testDomain},
		},
	})

	certDirPath, err := certDir(b)
	if err != nil {
		t.Fatalf("certDir error: %v", err)
	}
	if _, err := e.getCertStore(b); err != nil {
		t.Fatalf("getCertStore error: %v", err)
	}
	testRoot, err := certTestFS.ReadFile("testdata/rootCA.pem")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(testRoot) {
		t.Fatal("Unable to add test CA to the cert pool")
	}
	testX509Roots = roots
	defer func() { testX509Roots = nil }()

	// Store a valid, unexpired cached cert under the dotless domain.
	os.MkdirAll(certDirPath, 0755)
	if err := os.WriteFile(filepath.Join(certDirPath, "example.com.crt"),
		must.Get(certTestFS.ReadFile("testdata/example.com.pem")), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certDirPath, "example.com.key"),
		must.Get(certTestFS.ReadFile("testdata/example.com-key.pem")), 0644); err != nil {
		t.Fatal(err)
	}

	// A time at which the stored cert is valid and does not need renewal.
	b.ForTest().SetClock(tstest.NewClock(tstest.ClockOpts{
		Start: time.Date(2023, time.February, 20, 0, 0, 0, 0, time.UTC),
	}))

	// Fail loudly if issuance/renewal is attempted: a trailing-dot lookup
	// must hit the cached cert, not trigger a fresh ACME order.
	orig := getCertPEM
	getCertPEM = func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
		t.Errorf("unexpected getCertPEM call for domain %q; trailing-dot lookup should have hit the cache", domain)
		return nil, nil
	}
	t.Cleanup(func() { getCertPEM = orig })

	pair, err := b.GetCertPEMWithValidity(context.Background(), testDomain+".", 0)
	if err != nil {
		t.Fatalf("GetCertPEMWithValidity(%q) error = %v, want cached cert", testDomain+".", err)
	}
	if pair == nil || !pair.Cached {
		t.Fatalf("GetCertPEMWithValidity(%q) = %+v, want cached cert", testDomain+".", pair)
	}
}

// TestAsyncRenewalDedup checks that only one async renewal for a domain
// is allowed at a time; multiple calls to renew the same domain should
// be de-duplicated.
func TestAsyncRenewalDedup(t *testing.T) {
	tstest.AssertNotParallel(t)

	const domain = "example.com"
	b := ipnlocaltest.NewBackend(t)
	b.SetVarRoot(t.TempDir())
	e := extOf(t, b)

	b.ForTest().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{}).View(),
		DNS: tailcfg.DNSConfig{
			CertDomains: []string{domain},
		},
	})

	certDirPath, err := certDir(b)
	if err != nil {
		t.Fatalf("certDir error: %v", err)
	}
	if _, err := e.getCertStore(b); err != nil {
		t.Fatalf("getCertStore error: %v", err)
	}
	testRoot, err := certTestFS.ReadFile("testdata/rootCA.pem")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(testRoot) {
		t.Fatal("Unable to add test CA to the cert pool")
	}
	testX509Roots = roots
	defer func() { testX509Roots = nil }()

	// Store a valid, cached cert under a time at which it is due for
	// renewal (the same epoch as TestGetCertPEMWithValidity's
	// "renewal_needed" case).
	os.MkdirAll(certDirPath, 0755)
	if err := os.WriteFile(filepath.Join(certDirPath, "example.com.crt"),
		must.Get(certTestFS.ReadFile("testdata/example.com.pem")), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certDirPath, "example.com.key"),
		must.Get(certTestFS.ReadFile("testdata/example.com-key.pem")), 0644); err != nil {
		t.Fatal(err)
	}
	b.ForTest().SetClock(tstest.NewClock(tstest.ClockOpts{
		Start: time.Date(2025, time.May, 1, 0, 0, 0, 0, time.UTC),
	}))

	// Keep the first async renewal in flight so we can observe a second
	// trigger that should be deduplicated.
	renewalStarted := make(chan struct{}, 1)
	renewalComplete := make(chan struct{})
	var completeRenewalOnce sync.Once
	completeFirstRenewal := func() { completeRenewalOnce.Do(func() { close(renewalComplete) }) }
	defer completeFirstRenewal()
	orig := getCertPEM
	getCertPEM = func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
		t.Logf("calling getCertPEM")
		renewalStarted <- struct{}{}
		select {
		case <-renewalComplete:
		case <-ctx.Done():
		}
		return nil, nil
	}
	t.Cleanup(func() { getCertPEM = orig })

	// First trigger starts the async renewal.
	prevGo := e.goroutinesStarted.Load()
	pair, err := b.GetCertPEMWithValidity(context.Background(), domain, 0)
	if err != nil {
		t.Fatalf("first GetCertPEMWithValidity error: %v", err)
	}
	if pair == nil || !pair.Cached {
		t.Fatalf("first GetCertPEMWithValidity = %+v, want cached cert", pair)
	}
	if got := e.goroutinesStarted.Load() - prevGo; got != 1 {
		t.Fatalf("first call spawned %d goroutine(s), want 1 (async renewal started)", got)
	}
	select {
	case <-renewalStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for async renewal to enter getCertPEM")
	}

	// A second trigger while the renewal is still in flight must be
	// deduplicated: no new goroutine.
	prevGo = e.goroutinesStarted.Load()
	pair2, err := b.GetCertPEMWithValidity(context.Background(), domain, 0)
	if err != nil {
		t.Fatalf("second GetCertPEMWithValidity error: %v", err)
	}
	if pair2 == nil || !pair2.Cached {
		t.Fatalf("second GetCertPEMWithValidity = %+v, want cached cert", pair2)
	}
	if got := e.goroutinesStarted.Load() - prevGo; got != 0 {
		t.Fatalf("second call spawned %d goroutine(s), want 0 (deduplicated while renewal in flight)", got)
	}

	// Let the in-flight renewal finish and verify the marker is cleared so
	// a later renewal can be attempted again.
	completeFirstRenewal()
	done := make(chan struct{})
	go func() { e.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for in-flight async renewal goroutine to finish")
	}
	if e.issuanceInFlight(domain) {
		t.Fatal("issuance still recorded as in flight after renewal finished")
	}
}

// issuanceInFlight reports whether an issuance for domain is running.
func (e *extension) issuanceInFlight(domain string) bool {
	e.inflightMu.Lock()
	defer e.inflightMu.Unlock()
	_, ok := e.inflight[domain]
	return ok
}

// TestIssuanceDoesNotWaitOnRenewMu checks that starting and finishing an
// issuance does not block while renewMu is held, since renewMu is held
// across a network fetch.
func TestIssuanceDoesNotWaitOnRenewMu(t *testing.T) {
	tstest.AssertNotParallel(t)

	const domain = "example.com"
	b := ipnlocaltest.NewBackend(t)
	b.SetVarRoot(t.TempDir())
	e := extOf(t, b)
	cs, err := e.getCertStore(b)
	if err != nil {
		t.Fatal(err)
	}
	issued := &ipnlocal.TLSCertKeyPair{CertPEM: []byte("issued")}
	orig := getCertPEM
	getCertPEM = func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
		return issued, nil
	}
	t.Cleanup(func() { getCertPEM = orig })

	e.renewMu.Lock()
	defer e.renewMu.Unlock()
	iss, started, err := e.startIssuance(b, cs, logger.Logf(t.Logf), nil, domain, time.Now(), 0)
	if err != nil || !started {
		t.Fatalf("startIssuance = started %v, err %v; want a new issuance", started, err)
	}
	select {
	case <-iss.done:
		if iss.pair != issued {
			t.Fatalf("issuance finished with %+v, want the issued pair", iss.pair)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("issuance did not finish while renewMu was held")
	}
}

// TestIssuanceDetachedFromCaller checks that an issuance keeps running
// when the caller that started it gives up, that a second caller joins
// it instead of starting another, and that the second caller gets its
// result. See tailscale/tailscale#21759.
func TestIssuanceDetachedFromCaller(t *testing.T) {
	tstest.AssertNotParallel(t)

	const domain = "example.com"
	b := ipnlocaltest.NewBackend(t)
	b.SetVarRoot(t.TempDir())
	e := extOf(t, b)
	b.ForTest().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{}).View(),
		DNS:      tailcfg.DNSConfig{CertDomains: []string{domain}},
	})

	issued := &ipnlocal.TLSCertKeyPair{CertPEM: []byte("issued")}
	entered := make(chan context.Context, 1)
	release := make(chan struct{})
	var calls atomic.Int32
	orig := getCertPEM
	getCertPEM = func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
		calls.Add(1)
		entered <- ctx
		select {
		case <-release:
			return issued, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	t.Cleanup(func() { getCertPEM = orig })

	// The first caller gives up while the issuance is running.
	callerCtx, cancelCaller := context.WithCancel(context.Background())
	firstDone := make(chan error, 1)
	go func() {
		_, err := b.GetCertPEMWithValidity(callerCtx, domain, 0)
		firstDone <- err
	}()
	var issuanceCtx context.Context
	select {
	case issuanceCtx = <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the issuance to start")
	}
	cancelCaller()
	select {
	case err := <-firstDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("first caller got %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first caller did not return after its context was canceled")
	}
	if issuanceCtx.Err() != nil {
		t.Fatal("the issuance's context was canceled along with the caller's")
	}
	if !e.issuanceInFlight(domain) {
		t.Fatal("issuance is not in flight after the caller gave up")
	}

	// A second caller joins the running issuance and gets its result.
	cs, err := e.getCertStore(b)
	if err != nil {
		t.Fatal(err)
	}
	iss, started, err := e.startIssuance(b, cs, logger.Logf(t.Logf), nil, domain, time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if started {
		t.Fatal("second caller started a new issuance instead of joining the running one")
	}
	close(release)
	select {
	case <-iss.done:
		if iss.err != nil || iss.pair == nil || string(iss.pair.CertPEM) != "issued" {
			t.Fatalf("joined issuance finished with pair=%+v err=%v, want the issued pair", iss.pair, iss.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("joined issuance did not finish")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("getCertPEM ran %d times, want 1", got)
	}
	if e.issuanceInFlight(domain) {
		t.Fatal("issuance still recorded as in flight after it finished")
	}
}

// TestAwaitIssuanceHonorsMinValidity checks that a caller with a
// validity requirement that joins an issuance started without one does
// not accept that issuance's cached cert, but runs its own issuance
// once the first finishes.
func TestAwaitIssuanceHonorsMinValidity(t *testing.T) {
	tstest.AssertNotParallel(t)

	const domain = "example.com"
	b := ipnlocaltest.NewBackend(t)
	b.SetVarRoot(t.TempDir())
	e := extOf(t, b)
	cs, err := e.getCertStore(b)
	if err != nil {
		t.Fatal(err)
	}

	cached := &ipnlocal.TLSCertKeyPair{CertPEM: []byte("cached"), Cached: true}
	issued := &ipnlocal.TLSCertKeyPair{CertPEM: []byte("issued")}
	release := make(chan struct{})
	var calls atomic.Int32
	orig := getCertPEM
	getCertPEM = func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
		calls.Add(1)
		if minValidity == 0 {
			// A background renewal that found the cached cert good enough.
			select {
			case <-release:
			case <-ctx.Done():
			}
			return cached, nil
		}
		return issued, nil
	}
	t.Cleanup(func() { getCertPEM = orig })

	// A background renewal is in flight with no validity requirement.
	if _, started, err := e.startIssuance(b, cs, logger.Logf(t.Logf), nil, domain, time.Now(), 0); err != nil || !started {
		t.Fatalf("startIssuance = started %v, err %v; want a new issuance", started, err)
	}

	// A caller that needs an hour of validity must not settle for the
	// cached cert that issuance returns.
	got := make(chan *ipnlocal.TLSCertKeyPair, 1)
	go func() {
		pair, err := e.awaitIssuance(context.Background(), b, cs, logger.Logf(t.Logf), nil, domain, time.Now(), time.Hour)
		if err != nil {
			t.Errorf("awaitIssuance: %v", err)
		}
		got <- pair
	}()
	close(release)
	select {
	case pair := <-got:
		if pair != issued {
			t.Fatalf("awaitIssuance returned %+v, want the pair issued with the caller's validity requirement", pair)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("awaitIssuance did not return")
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("getCertPEM ran %d times, want 2 (the joined renewal, then the caller's own)", n)
	}
}

// TestShutdownCancelsIssuance checks that Shutdown cancels a running
// issuance and that no new one can start afterwards.
func TestShutdownCancelsIssuance(t *testing.T) {
	tstest.AssertNotParallel(t)

	const domain = "example.com"
	b := ipnlocaltest.NewBackend(t)
	b.SetVarRoot(t.TempDir())
	e := extOf(t, b)
	b.ForTest().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{}).View(),
		DNS:      tailcfg.DNSConfig{CertDomains: []string{domain}},
	})

	entered := make(chan struct{}, 1)
	orig := getCertPEM
	getCertPEM = func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
		entered <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	t.Cleanup(func() { getCertPEM = orig })

	done := make(chan error, 1)
	go func() {
		_, err := b.GetCertPEMWithValidity(context.Background(), domain, 0)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the issuance to start")
	}

	shutdownDone := make(chan struct{})
	go func() { e.Shutdown(); close(shutdownDone) }()
	select {
	case <-shutdownDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown did not return; the issuance was not canceled")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("caller got %v, want context.Canceled from the shut-down issuance", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("caller did not return after Shutdown")
	}
	if _, _, err := e.startIssuance(b, nil, t.Logf, nil, domain, time.Now(), 0); err == nil {
		t.Fatal("startIssuance succeeded after Shutdown; want an error")
	}
}

// TestIssuanceErrorNotRelabeledByShutdown checks that an issuance's own
// error is reported as is when it ends during Shutdown, and only a
// context error is attributed to the shutdown.
func TestIssuanceErrorNotRelabeledByShutdown(t *testing.T) {
	tstest.AssertNotParallel(t)

	const domain = "example.com"
	b := ipnlocaltest.NewBackend(t)
	b.SetVarRoot(t.TempDir())
	e := extOf(t, b)
	b.ForTest().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{}).View(),
		DNS:      tailcfg.DNSConfig{CertDomains: []string{domain}},
	})

	caErr := errors.New("403 urn:ietf:params:acme:error:rejectedIdentifier")
	entered := make(chan struct{}, 1)
	orig := getCertPEM
	getCertPEM = func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
		entered <- struct{}{}
		<-ctx.Done()
		// The CA's answer arrived as the context ended.
		return nil, caErr
	}
	t.Cleanup(func() { getCertPEM = orig })

	done := make(chan error, 1)
	go func() {
		_, err := b.GetCertPEMWithValidity(context.Background(), domain, 0)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the issuance to start")
	}
	e.Shutdown()
	select {
	case err := <-done:
		if !errors.Is(err, caErr) {
			t.Fatalf("caller got %v, want the CA's error", err)
		}
		if strings.Contains(err.Error(), "shutdown") {
			t.Fatalf("the CA's error was attributed to shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("caller did not return")
	}
}

func TestCertPendingWarnable(t *testing.T) {
	b := ipnlocaltest.NewBackend(t)
	e := extOf(t, b)

	// currentWarning returns the pending warning's rendered text and
	// domain-list arg, or "", "" if the warnable is currently healthy.
	currentWarning := func() (text, domains string) {
		ws, ok := b.HealthTracker().CurrentState().Warnings[tsconst.HealthWarnableTLSCertPending]
		if !ok {
			return "", ""
		}
		return ws.Text, ws.Args[health.ArgDomains]
	}

	if b.HealthTracker().IsUnhealthy(certPendingWarnable) {
		t.Fatal("warnable unexpectedly unhealthy before any setCertPending")
	}

	e.setCertPending(b, "a.example.com", true)
	if !b.HealthTracker().IsUnhealthy(certPendingWarnable) {
		t.Fatal("warnable not unhealthy after first setCertPending")
	}
	if text, domains := currentWarning(); domains != "a.example.com" ||
		text != "Fetching TLS certificate via ACME for: a.example.com" {
		t.Errorf("after first setCertPending: text=%q domains=%q", text, domains)
	}

	e.setCertPending(b, "b.example.com", true)
	if !b.HealthTracker().IsUnhealthy(certPendingWarnable) {
		t.Fatal("warnable not unhealthy after second setCertPending")
	}
	if text, domains := currentWarning(); domains != "a.example.com, b.example.com" ||
		text != "Fetching TLS certificate via ACME for: a.example.com, b.example.com" {
		t.Errorf("after second setCertPending: text=%q domains=%q", text, domains)
	}

	e.setCertPending(b, "a.example.com", false)
	if !b.HealthTracker().IsUnhealthy(certPendingWarnable) {
		t.Fatal("warnable cleared too early; one domain still pending")
	}
	if text, domains := currentWarning(); domains != "b.example.com" ||
		text != "Fetching TLS certificate via ACME for: b.example.com" {
		t.Errorf("after clearing a.example.com: text=%q domains=%q", text, domains)
	}

	e.setCertPending(b, "b.example.com", false)
	if b.HealthTracker().IsUnhealthy(certPendingWarnable) {
		t.Fatal("warnable still unhealthy after clearing all domains")
	}
	if text, domains := currentWarning(); text != "" || domains != "" {
		t.Errorf("after clearing all domains: text=%q domains=%q", text, domains)
	}
}

func TestServeConfigUsesACMECerts(t *testing.T) {
	tests := []struct {
		name string
		sc   *ipn.ServeConfig
		want bool
	}{
		{"nil", nil, false},
		{"empty", &ipn.ServeConfig{}, false},
		{
			name: "background_web_https",
			sc: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"node.ts.net:443": {},
				},
			},
			want: true,
		},
		{
			// `tailscale serve --http=80`: a Web entry whose TCP
			// handler is plain HTTP never needs a cert.
			name: "background_web_http_only",
			sc: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"node.ts.net:80": {},
				},
			},
			want: false,
		},
		{
			name: "background_web_no_tcp_handler",
			sc: &ipn.ServeConfig{
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"node.ts.net:443": {},
				},
			},
			want: false,
		},
		{
			name: "foreground_web_https",
			sc: &ipn.ServeConfig{
				Foreground: map[string]*ipn.ServeConfig{
					"session1": {
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"node.ts.net:443": {},
						},
					},
				},
			},
			want: true,
		},
		{
			name: "foreground_web_http_only",
			sc: &ipn.ServeConfig{
				Foreground: map[string]*ipn.ServeConfig{
					"session1": {
						TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"node.ts.net:80": {},
						},
					},
				},
			},
			want: false,
		},
		{
			name: "service_web_https",
			sc: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:web": {
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"web.svc.ts.net:443": {},
						},
					},
				},
			},
			want: true,
		},
		{
			// `tailscale serve --service=svc:web --http=80`.
			name: "service_web_http_only",
			sc: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:web": {
						TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
						Web: map[ipn.HostPort]*ipn.WebServerConfig{
							"web.svc.ts.net:80": {},
						},
					},
				},
			},
			want: false,
		},
		{
			// A Service's HTTPS handler does not make the node's own
			// plain-HTTP Web entry on the same port HTTPS.
			name: "service_https_does_not_leak_to_node_http",
			sc: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTP: true}},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					"node.ts.net:443": {},
				},
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:web": {
						TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
					},
				},
			},
			want: false,
		},
		{
			name: "tcp_forward_no_tls",
			sc: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{443: {TCPForward: "127.0.0.1:443"}},
			},
			want: false,
		},
		{
			name: "tls_terminated_tcp",
			sc: &ipn.ServeConfig{
				TCP: map[uint16]*ipn.TCPPortHandler{
					443: {TCPForward: "127.0.0.1:443", TerminateTLS: "node.ts.net"},
				},
			},
			want: true,
		},
		{
			name: "service_tls_terminated_tcp",
			sc: &ipn.ServeConfig{
				Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
					"svc:web": {
						TCP: map[uint16]*ipn.TCPPortHandler{
							443: {TCPForward: "127.0.0.1:443", TerminateTLS: "web.svc.ts.net"},
						},
					},
				},
			},
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v ipn.ServeConfigView
			if tt.sc != nil {
				v = tt.sc.View()
			}
			if got := serveConfigUsesACMECerts(v); got != tt.want {
				t.Errorf("serveConfigUsesACMECerts = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRefreshApplicableCerts(t *testing.T) {
	const (
		certDomain = "node1.example.com"
		byoDomain  = "byo.example.org"
		// httpOnlyDomain is a valid cert domain served only over
		// plain HTTP. It must not be fetched (tailscale/tailscale#21693).
		httpOnlyDomain = "node2.example.com"
		// svcHTTPSDomain and svcHTTPOnlyDomain are Service names,
		// served over HTTPS and plain HTTP respectively.
		svcHTTPSDomain    = "secure.example.com"
		svcHTTPOnlyDomain = "plain.example.com"
	)
	b := ipnlocaltest.NewBackend(t)
	b.SetVarRoot(t.TempDir())
	e := extOf(t, b)

	b.ForTest().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{}).View(),
		AllCaps:  set.Of(nodecap.Funnel),
		DNS: tailcfg.DNSConfig{
			CertDomains: []string{certDomain, httpOnlyDomain, svcHTTPSDomain, svcHTTPOnlyDomain},
		},
	})
	b.ForTest().SetServeConfig((&ipn.ServeConfig{
		TCP: map[uint16]*ipn.TCPPortHandler{
			443: {HTTPS: true},
			80:  {HTTP: true},
		},
		Web: map[ipn.HostPort]*ipn.WebServerConfig{
			ipn.HostPort(certDomain + ":443"): {},
			ipn.HostPort(byoDomain + ":443"):  {},
			// Stale ts.net domain with AllowFunnel must not be treated as BYO.
			ipn.HostPort("old-node.tail123.ts.net:443"): {},
			// Not in CertDomains and no Funnel entry; must be filtered out.
			ipn.HostPort("not-ours.other.tld:443"): {},
			// Plain HTTP; must be filtered out.
			ipn.HostPort(httpOnlyDomain + ":80"): {},
		},
		AllowFunnel: map[ipn.HostPort]bool{
			ipn.HostPort(byoDomain + ":443"):            true,
			ipn.HostPort("old-node.tail123.ts.net:443"): true,
		},
		Services: map[tailcfg.ServiceName]*ipn.ServiceConfig{
			"svc:secure": {
				TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					ipn.HostPort(svcHTTPSDomain + ":443"): {},
				},
			},
			"svc:plain": {
				TCP: map[uint16]*ipn.TCPPortHandler{80: {HTTP: true}},
				Web: map[ipn.HostPort]*ipn.WebServerConfig{
					ipn.HostPort(svcHTTPOnlyDomain + ":80"): {},
				},
			},
		},
	}).View())

	gotCh := make(chan string, 8)
	b.ForTest().ConfigureCerts(func(host string) (*ipnlocal.TLSCertKeyPair, error) {
		gotCh <- host
		return &ipnlocal.TLSCertKeyPair{}, nil
	})

	e.refreshApplicableCerts(context.Background(), b)

	want := set.Of(certDomain, byoDomain, svcHTTPSDomain)
	got := set.Set[string]{}
	for got.Len() < want.Len() {
		select {
		case h := <-gotCh:
			got.Add(h)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for refresh workers; got %v, want %v", got, want)
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("got fetches %v, want %v", got, want)
	}
	select {
	case h := <-gotCh:
		t.Errorf("unexpected extra fetch for %q", h)
	default:
	}
}

// TestAcmeKey_ConcurrentFirstCall verifies that N goroutines racing on
// an empty store all return the key that ends up persisted.
func TestAcmeKey_ConcurrentFirstCall(t *testing.T) {
	e := &extension{}
	cs := certStateStore{StateStore: new(mem.Store)}

	const n = 16
	type result struct {
		key crypto.Signer
		err error
	}
	results := make(chan result, n)
	var start sync.WaitGroup
	start.Add(1)
	for range n {
		go func() {
			start.Wait()
			k, err := e.acmeKey(cs)
			results <- result{k, err}
		}()
	}
	start.Done()

	var keys []crypto.Signer
	for range n {
		r := <-results
		if r.err != nil {
			t.Fatalf("acmeKey: %v", r.err)
		}
		keys = append(keys, r.key)
	}

	persisted, err := cs.ACMEKey()
	if err != nil {
		t.Fatalf("cs.ACMEKey after race: %v", err)
	}
	block, _ := pem.Decode(persisted)
	if block == nil {
		t.Fatal("no PEM block in persisted ACME key")
	}
	want, err := parsePrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parsing persisted key: %v", err)
	}
	ecKey, ok := want.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("persisted key type = %T, want *ecdsa.PrivateKey", want)
	}
	if ecKey.Curve != elliptic.P384() {
		t.Errorf("persisted account key curve = %s, want P-384", ecKey.Curve.Params().Name)
	}
	wantPub, err := x509.MarshalPKIXPublicKey(want.Public())
	if err != nil {
		t.Fatalf("marshaling persisted pubkey: %v", err)
	}
	for i, k := range keys {
		gotPub, err := x509.MarshalPKIXPublicKey(k.Public())
		if err != nil {
			t.Fatalf("marshaling returned key %d: %v", i, err)
		}
		if !bytes.Equal(gotPub, wantPub) {
			t.Errorf("goroutine %d returned a different account key than the persisted one", i)
		}
	}
}

// TestAcmeKey_PreservesExistingP256 verifies that an existing persisted
// P-256 ACME account key continues to be loaded without error or replacement.
func TestAcmeKey_PreservesExistingP256(t *testing.T) {
	e := &extension{}
	cs := certStateStore{StateStore: new(mem.Store)}

	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var pemBuf bytes.Buffer
	if err := encodeECDSAKey(&pemBuf, p256Key); err != nil {
		t.Fatalf("encodeECDSAKey: %v", err)
	}
	if err := cs.WriteACMEKey(pemBuf.Bytes()); err != nil {
		t.Fatalf("WriteACMEKey: %v", err)
	}

	got, err := e.acmeKey(cs)
	if err != nil {
		t.Fatalf("acmeKey: %v", err)
	}
	gotEC, ok := got.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("acmeKey returned %T, want *ecdsa.PrivateKey", got)
	}
	if !gotEC.Equal(p256Key) {
		t.Errorf("acmeKey returned a different key than the persisted P-256 key")
	}
}

// TestServeToggleStartsOneIssuance checks that enabling and resetting
// HTTPS Serve repeatedly, as a service manager restarting a unit every
// few seconds does, starts one issuance and keeps it running across
// every reset. Before this, each reset cancelled the issuance through
// the refresh loop's context and the next enable started a new order,
// so a toggling host sent control one set-dns request per cycle without
// bound. One getCertPEM entry is one ACME order and one set-dns request.
func TestServeToggleStartsOneIssuance(t *testing.T) {
	tstest.AssertNotParallel(t)

	const domain = "example.com"
	b := ipnlocaltest.NewBackend(t)
	b.SetVarRoot(t.TempDir())
	e := extOf(t, b)
	b.ForTest().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{}).View(),
		DNS:      tailcfg.DNSConfig{CertDomains: []string{domain}},
	})
	serving := (&ipn.ServeConfig{
		TCP: map[uint16]*ipn.TCPPortHandler{443: {HTTPS: true}},
		Web: map[ipn.HostPort]*ipn.WebServerConfig{ipn.HostPort(domain + ":443"): {}},
	}).View()
	reset := (&ipn.ServeConfig{}).View()

	var calls atomic.Int32
	entered := make(chan context.Context, 1)
	release := make(chan struct{})
	orig := getCertPEM
	getCertPEM = func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
		calls.Add(1)
		select {
		case entered <- ctx:
		default:
		}
		select {
		case <-release:
			return &ipnlocal.TLSCertKeyPair{CertPEM: []byte("issued")}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	t.Cleanup(func() { getCertPEM = orig })

	enable := func() {
		b.ForTest().SetServeConfig(serving)
		e.updateCertRefreshLoop(b, ipn.Running, serving)
	}
	disable := func() {
		b.ForTest().SetServeConfig(reset)
		e.updateCertRefreshLoop(b, ipn.Running, reset)
	}

	// The first enable starts the issuance.
	enable()
	var issuanceCtx context.Context
	select {
	case issuanceCtx = <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the first enable did not start an issuance")
	}

	// Every later cycle must join it, not restart it.
	for i := 0; i < 10; i++ {
		disable()
		enable()
	}
	// Each enable's refresh runs in its own goroutine; give them all a
	// chance to reach startIssuance before counting. A join starts no
	// issuance, so waiting longer can only raise the count.
	time.Sleep(200 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("getCertPEM entered %d times across 10 Serve toggles, want 1", got)
	}
	if issuanceCtx.Err() != nil {
		t.Fatal("a Serve reset cancelled the issuance in flight")
	}
	if !e.issuanceInFlight(domain) {
		t.Fatal("the issuance is no longer in flight after the toggles")
	}

	// Let it finish; the refresh loop that is still running must drain
	// without starting another.
	close(release)
	disable()
	done := make(chan struct{})
	go func() { e.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("goroutines did not drain after the issuance finished")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("getCertPEM entered %d times in total, want 1", got)
	}
}
