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
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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
	"tailscale.com/tstest/acmetest"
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

			got, err := e.resolveCertDomain(b, b.NetMapNoPeers(), tt.domain)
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

	setFunnel := func(b *ipnlocal.LocalBackend, hosts ...string) {
		funnel := map[ipn.HostPort]bool{}
		for _, h := range hosts {
			funnel[ipn.HostPort(h+":443")] = true
		}
		b.ForTest().SetServeConfig((&ipn.ServeConfig{AllowFunnel: funnel}).View())
	}
	setNetmap := func(b *ipnlocal.LocalBackend, certDomains ...string) {
		b.ForTest().SetNetMap(&netmap.NetworkMap{
			SelfNode: (&tailcfg.Node{}).View(),
			DNS:      tailcfg.DNSConfig{CertDomains: certDomains},
		})
	}

	tests := []struct {
		name     string
		domain   string
		previous *ipnlocal.TLSCertKeyPair
		funnel   []string
		netmap   []string // CertDomains; if nil, no netmap installed
		want     bool
	}{
		{
			name:     "tsnet_renewal",
			domain:   tsNetDomain,
			previous: previous,
			funnel:   []string{tsNetDomain},
			netmap:   []string{tsNetDomain},
			want:     true,
		},
		{
			name:     "tsnet_first_issuance_prefers_dns01",
			domain:   tsNetDomain,
			previous: nil,
			funnel:   []string{tsNetDomain},
			netmap:   []string{tsNetDomain},
			want:     false,
		},
		{
			name:     "tsnet_wildcard_rejected",
			domain:   "*." + tsNetDomain,
			previous: previous,
			funnel:   []string{tsNetDomain},
			netmap:   []string{tsNetDomain},
			want:     false,
		},
		{
			name:     "tsnet_without_funnel_rejected",
			domain:   tsNetDomain,
			previous: previous,
			funnel:   nil,
			netmap:   []string{tsNetDomain},
			want:     false,
		},
		{
			name:     "byo_first_issuance_uses_alpn",
			domain:   byoDomain,
			previous: nil,
			funnel:   []string{byoDomain},
			netmap:   []string{tsNetDomain},
			want:     true,
		},
		{
			name:     "byo_renewal_uses_alpn",
			domain:   byoDomain,
			previous: previous,
			funnel:   []string{byoDomain},
			netmap:   []string{tsNetDomain},
			want:     true,
		},
		{
			name:     "byo_without_funnel_rejected",
			domain:   byoDomain,
			previous: previous,
			funnel:   nil,
			netmap:   []string{tsNetDomain},
			want:     false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := ipnlocaltest.NewBackend(t)
			e := extOf(t, b)
			if tt.netmap != nil {
				setNetmap(b, tt.netmap...)
			}
			setFunnel(b, tt.funnel...)
			if got := e.shouldUseACMETLSALPN01(b, tt.domain, tt.previous, t.Logf); got != tt.want {
				t.Errorf("shouldUseACMETLSALPN01(%q, previous=%v) = %v, want %v",
					tt.domain, tt.previous != nil, got, tt.want)
			}
		})
	}
}

func TestIsBYOFunnelDomain(t *testing.T) {
	setFunnel := func(b *ipnlocal.LocalBackend, hosts ...string) {
		funnel := map[ipn.HostPort]bool{}
		for _, h := range hosts {
			funnel[ipn.HostPort(h+":443")] = true
		}
		b.ForTest().SetServeConfig((&ipn.ServeConfig{AllowFunnel: funnel}).View())
	}
	setNetmap := func(b *ipnlocal.LocalBackend, certDomains ...string) {
		b.ForTest().SetNetMap(&netmap.NetworkMap{
			SelfNode: (&tailcfg.Node{}).View(),
			DNS:      tailcfg.DNSConfig{CertDomains: certDomains},
		})
	}

	tests := []struct {
		name        string
		domain      string
		certDomains []string
		funnel      []string
		want        bool
	}{
		{name: "byo_with_funnel", domain: "foo.com", certDomains: []string{"node.ts.net"}, funnel: []string{"foo.com"}, want: true},
		{name: "byo_without_funnel", domain: "foo.com", certDomains: []string{"node.ts.net"}, want: false},
		{name: "tsnet_exact_match_not_byo", domain: "node.ts.net", certDomains: []string{"node.ts.net"}, funnel: []string{"node.ts.net"}, want: false},
		{name: "wildcard_never_byo", domain: "*.foo.com", certDomains: []string{"node.ts.net"}, funnel: []string{"foo.com"}, want: false},
		{name: "empty_never_byo", domain: "", certDomains: []string{"node.ts.net"}, funnel: []string{"foo.com"}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := ipnlocaltest.NewBackend(t)
			e := extOf(t, b)
			setNetmap(b, tt.certDomains...)
			setFunnel(b, tt.funnel...)
			if got := e.isBYOFunnelDomain(b, tt.domain); got != tt.want {
				t.Errorf("isBYOFunnelDomain(%q) = %v, want %v", tt.domain, got, tt.want)
			}
		})
	}
}

func TestResolveCertDomainBYO(t *testing.T) {
	const (
		tsNetDomain = "node.ts.net"
		byoDomain   = "foo.com"
	)
	b := ipnlocaltest.NewBackend(t)
	e := extOf(t, b)
	b.ForTest().SetNetMap(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{}).View(),
		DNS:      tailcfg.DNSConfig{CertDomains: []string{tsNetDomain}},
	})

	// Without a serve config, BYO is rejected.
	if _, err := e.resolveCertDomain(b, b.NetMapNoPeers(), byoDomain); err == nil {
		t.Fatalf("resolveCertDomain(%q) without serve config: want error, got nil", byoDomain)
	}

	// Web entry alone (no AllowFunnel) is not enough; the gate is Funnel.
	b.ForTest().SetServeConfig((&ipn.ServeConfig{
		Web: map[ipn.HostPort]*ipn.WebServerConfig{
			byoDomain + ":443": {Handlers: map[string]*ipn.HTTPHandler{"/": {Proxy: "http://127.0.0.1:8080"}}},
		},
	}).View())
	if _, err := e.resolveCertDomain(b, b.NetMapNoPeers(), byoDomain); err == nil {
		t.Fatalf("resolveCertDomain(%q) with Web but no Funnel: want error, got nil", byoDomain)
	}

	// With AllowFunnel, BYO is accepted.
	b.ForTest().SetServeConfig((&ipn.ServeConfig{
		Web: map[ipn.HostPort]*ipn.WebServerConfig{
			byoDomain + ":443": {Handlers: map[string]*ipn.HTTPHandler{"/": {Proxy: "http://127.0.0.1:8080"}}},
		},
		AllowFunnel: map[ipn.HostPort]bool{byoDomain + ":443": true},
	}).View())
	got, err := e.resolveCertDomain(b, b.NetMapNoPeers(), byoDomain)
	if err != nil {
		t.Fatalf("resolveCertDomain(%q): %v", byoDomain, err)
	}
	if got != byoDomain {
		t.Errorf("resolveCertDomain(%q) = %q, want %q", byoDomain, got, byoDomain)
	}

	// The ts.net path still works alongside BYO entries.
	got, err = e.resolveCertDomain(b, b.NetMapNoPeers(), tsNetDomain)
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
			ac, err := e.acmeClient(acmeDirNetmap(nil), certStateStore{StateStore: new(mem.Store)})
			if err != nil {
				t.Fatalf("acmeClient creation err: %v", err)
			}
			if ac.DirectoryURL != tc {
				t.Fatalf("acmeClient.DirectoryURL = %q, want %q", ac.DirectoryURL, tc)
			}
		})
	}
}

// acmeDirNetmap returns a netmap whose self node has capMap.
func acmeDirNetmap(capMap tailcfg.NodeCapMap) *netmap.NetworkMap {
	return &netmap.NetworkMap{SelfNode: (&tailcfg.Node{CapMap: capMap}).View()}
}

// acmeDirAttr returns a CapMap setting [nodecap.ACMEDirectoryURL] to u.
func acmeDirAttr(u string) tailcfg.NodeCapMap {
	return tailcfg.NodeCapMap{nodecap.ACMEDirectoryURL: {tailcfg.RawMessage(`"` + u + `"`)}}
}

func TestACMEDirectoryURL(t *testing.T) {
	const (
		ctrlURL  = "https://ca.example.com/acme/acme/directory"
		debugURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
	)
	attr := func(vals ...tailcfg.RawMessage) *netmap.NetworkMap {
		return acmeDirNetmap(tailcfg.NodeCapMap{nodecap.ACMEDirectoryURL: vals})
	}
	tests := []struct {
		name     string
		envknob  string
		nm       *netmap.NetworkMap
		want     string
		wantAttr bool
		wantErr  bool
	}{
		{name: "absent", nm: acmeDirNetmap(nil), want: ""},
		{name: "valid", nm: attr(`"` + ctrlURL + `"`), want: ctrlURL, wantAttr: true},
		{name: "no_netmap", nm: nil, wantErr: true},
		{name: "invalid_self_node", nm: &netmap.NetworkMap{}, wantErr: true},
		{name: "envknob_wins_over_invalid", envknob: debugURL, nm: attr(`"http://ca.example.com"`), want: debugURL},
		{name: "envknob_without_netmap", envknob: debugURL, nm: nil, want: debugURL},
		{name: "no_values", nm: attr(), wantErr: true},
		{name: "multiple_values", nm: attr(`"`+ctrlURL+`"`, `"https://other.example.com/directory"`), wantErr: true},
		{name: "not_a_string", nm: attr(`42`), wantErr: true},
		{name: "malformed_json", nm: attr(`"https://ca.example.com`), wantErr: true},
		{name: "empty_string", nm: attr(`""`), wantErr: true},
		{name: "http", nm: attr(`"http://ca.example.com/directory"`), wantErr: true},
		{name: "relative", nm: attr(`"/acme/directory"`), wantErr: true},
		{name: "port_only", nm: attr(`"https://:443/acme/directory"`), wantErr: true},
		{name: "userinfo", nm: attr(`"https://user:pass@ca.example.com/directory"`), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TS_DEBUG_ACME_DIRECTORY_URL", tt.envknob)
			got, fromAttr, err := acmeDirectoryURL(tt.nm)
			if (err != nil) != tt.wantErr {
				t.Fatalf("acmeDirectoryURL() = %q, %v; wantErr %v", got, err, tt.wantErr)
			}
			if got != tt.want || fromAttr != tt.wantAttr {
				t.Errorf("acmeDirectoryURL() = %q, %v; want %q, %v", got, fromAttr, tt.want, tt.wantAttr)
			}
		})
	}
}

// TestACMEClientHTTPSOnly checks that only a client for a directory named
// by the node attribute refuses plaintext, keeping [http.DefaultClient]'s
// policy, and that envknob and default clients use [http.DefaultClient].
func TestACMEClientHTTPSOnly(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(ts.Close)
	rt := &http.Transport{}
	tstest.Replace(t, &http.DefaultClient, &http.Client{Transport: rt, Timeout: time.Minute})
	tests := []struct {
		name      string
		envknob   string
		nm        *netmap.NetworkMap
		httpsOnly bool
	}{
		{name: "attr", nm: acmeDirNetmap(acmeDirAttr("https://ca.example.com/directory")), httpsOnly: true},
		{name: "attr_mixed_case", nm: acmeDirNetmap(acmeDirAttr("HTTPS://ca.example.com/directory")), httpsOnly: true},
		{name: "envknob", envknob: "https://ca.example.com/directory", nm: acmeDirNetmap(nil)},
		{name: "default", nm: acmeDirNetmap(nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TS_DEBUG_ACME_DIRECTORY_URL", tt.envknob)
			e := &extension{}
			ac, err := e.acmeClient(tt.nm, certStateStore{StateStore: new(mem.Store)})
			if err != nil {
				t.Fatal(err)
			}
			if !tt.httpsOnly {
				if ac.HTTPClient != nil {
					t.Errorf("HTTPClient = %v, want nil (http.DefaultClient)", ac.HTTPClient)
				}
				return
			}
			if hc := ac.HTTPClient; hc.Timeout != time.Minute || hc.Transport != (httpsOnlyTransport{rt}) {
				t.Errorf("HTTPClient = %+v, want http.DefaultClient's policy and transport", hc)
			}
			if _, err := ac.HTTPClient.Get(ts.URL); err == nil || !strings.Contains(err.Error(), "non-https") {
				t.Errorf("plaintext request: err = %v, want non-https refusal", err)
			}
		})
	}
}

// TestGetCertPEMRechecksDomainAfterNetmapChange checks that a netmap
// change between authorizing a domain and issuing for it (such as a
// profile switch while a renewal is queued) stops the request before it
// reaches a CA.
func TestGetCertPEMRechecksDomainAfterNetmapChange(t *testing.T) {
	s := acmetest.Start(t)
	t.Setenv("TS_DEBUG_ACME_DIRECTORY_URL", s.DirectoryURL())
	const domain = "a.example.ts.net"
	b := ipnlocaltest.NewBackend(t)
	b.SetVarRoot(t.TempDir())

	nmA := acmeDirNetmap(nil)
	nmA.DNS.CertDomains = []string{domain}
	nmB := acmeDirNetmap(nil)
	nmB.DNS.CertDomains = []string{"b.example.ts.net"}
	b.ForTest().SetNetMap(nmA)

	orig := getCertPEM
	tstest.Replace(t, &getCertPEM, func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
		b.ForTest().SetNetMap(nmB)
		return orig(ctx, e, b, cs, logf, traceACME, domain, now, minValidity)
	})

	if _, err := b.GetCertPEMWithValidity(t.Context(), domain, 0); err == nil {
		t.Fatal("GetCertPEMWithValidity succeeded for a domain the current netmap doesn't authorize")
	}
	// The account lookup is the client's first request after discovery.
	if n := s.Requests("/new-account"); n != 0 {
		t.Errorf("CA got %d account requests, want 0", n)
	}
}

// TestGetCertPEMTLSALPN01Fallback checks that a failed tls-alpn-01
// challenge falls back to dns-01, but a failure after the CA accepted the
// challenge doesn't, as that would place another order and hide the real
// error.
func TestGetCertPEMTLSALPN01Fallback(t *testing.T) {
	t.Setenv("TS_DEBUG_ACME_DIRECTORY_URL", "")
	const domain = "example.com"
	// The store trusts the cached cert's root, not the CA's.
	tstest.Replace(t, &testX509Roots, x509.NewCertPool())
	testX509Roots.AppendCertsFromPEM(must.Get(certTestFS.ReadFile("testdata/rootCA.pem")))

	tests := []struct {
		name       string
		reject     bool   // reject the tls-alpn-01 challenge
		fail       string // path prefix the CA rejects after the challenge passed
		wantErr    string
		wantOrders int
	}{
		// The CA offers only tls-alpn-01, so the dns-01 retry's order fails.
		{name: "challenge_rejected", reject: true, wantErr: "dns-01 challenge not offered", wantOrders: 2},
		{name: "untrusted", wantErr: x509.UnknownAuthorityError{}.Error(), wantOrders: 1},
		{name: "order_poll_rejected", fail: "/order/", wantErr: "order poll rejected", wantOrders: 1},
		{name: "malformed_chain", fail: "/cert/", wantErr: "certificate chain is empty", wantOrders: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s *acmetest.Server
			ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case tt.fail == "/cert/" && strings.HasPrefix(r.URL.Path, "/cert/"):
					io.WriteString(w, "not a certificate")
				case tt.fail == "/order/" && strings.HasPrefix(r.URL.Path, "/order/"):
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusForbidden)
					io.WriteString(w, `{"type":"urn:ietf:params:acme:error:unauthorized","detail":"order poll rejected"}`)
				default:
					s.ServeHTTP(w, r)
				}
			}))
			ts.StartTLS()
			t.Cleanup(ts.Close)
			s = acmetest.New(ts.URL)
			s.ChallengeType = "tls-alpn-01"
			if tt.reject {
				s.Validate = func(string, string) error { return errors.New("challenge rejected") }
			}
			tstest.Replace(t, &http.DefaultTransport, ts.Client().Transport)

			b := ipnlocaltest.NewBackend(t)
			b.SetVarRoot(t.TempDir())
			nm := acmeDirNetmap(acmeDirAttr(s.DirectoryURL()))
			nm.DNS.CertDomains = []string{domain}
			b.ForTest().SetNetMap(nm)
			b.ForTest().SetServeConfig((&ipn.ServeConfig{AllowFunnel: map[ipn.HostPort]bool{domain + ":443": true}}).View())
			e := extOf(t, b)
			cs := must.Get(e.getCertStore(b))
			if err := cs.WriteTLSCertAndKey(domain, must.Get(certTestFS.ReadFile("testdata/example.com.pem")), must.Get(certTestFS.ReadFile("testdata/example.com-key.pem"))); err != nil {
				t.Fatal(err)
			}

			// A cached cert, valid at now, makes Funnel renewals use
			// tls-alpn-01; the long min validity forces renewal.
			now := time.Date(2023, time.February, 20, 0, 0, 0, 0, time.UTC)
			_, err := getCertPEM(t.Context(), e, b, cs, t.Logf, func(any) {}, domain, now, 100*365*24*time.Hour)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("getCertPEM err = %v, want it to contain %q", err, tt.wantErr)
			}
			if n := s.Requests("/new-order"); n != tt.wantOrders {
				t.Errorf("CA got %d orders, want %d", n, tt.wantOrders)
			}
		})
	}
}

// TestDomainRenewalTimeByARIWindow checks that an empty or reversed ARI
// window is an error, which makes the caller fall back to expiry, rather
// than a panic.
func TestDomainRenewalTimeByARIWindow(t *testing.T) {
	var (
		mu         sync.Mutex
		start, end time.Time
		ts         *httptest.Server
	)
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/directory" {
			fmt.Fprintf(w, `{"newNonce":%q,"newOrder":%q,"renewalInfo":%q}`, ts.URL+"/nonce", ts.URL+"/order", ts.URL+"/ari")
			return
		}
		mu.Lock()
		defer mu.Unlock()
		json.NewEncoder(w).Encode(xacme.RenewalInfo{SuggestedWindow: xacme.RenewalInfoWindow{Start: start, End: end}})
	}))
	t.Cleanup(ts.Close)
	t.Setenv("TS_DEBUG_ACME_DIRECTORY_URL", ts.URL+"/directory")

	b := ipnlocaltest.NewBackend(t)
	e := extOf(t, b)
	cs := certStateStore{StateStore: new(mem.Store)}
	pair := &ipnlocal.TLSCertKeyPair{CertPEM: must.Get(certTestFS.ReadFile("testdata/example.com.pem"))}
	t0 := time.Date(2025, time.May, 1, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name       string
		start, end time.Time
		wantErr    bool
	}{
		{name: "valid", start: t0, end: t0.Add(time.Hour)},
		{name: "empty", start: t0, end: t0, wantErr: true},
		{name: "reversed", start: t0.Add(time.Hour), end: t0, wantErr: true},
		{name: "missing_start", end: t0, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mu.Lock()
			start, end = tt.start, tt.end
			mu.Unlock()
			got, err := e.domainRenewalTimeByARI(b, nil, cs, pair)
			if (err != nil) != tt.wantErr {
				t.Fatalf("domainRenewalTimeByARI() = %v, %v; wantErr %v", got, err, tt.wantErr)
			}
			if err == nil && (got.Before(tt.start) || !got.Before(tt.end)) {
				t.Errorf("renewal time %v outside window [%v, %v)", got, tt.start, tt.end)
			}
		})
	}
}

// TestDomainRenewalTimeByARINodeAttr checks that ARI asks the CA named by
// the netmap it's given, not the backend's, and that a CA that doesn't
// advertise renewalInfo is an error.
func TestDomainRenewalTimeByARINodeAttr(t *testing.T) {
	t.Setenv("TS_DEBUG_ACME_DIRECTORY_URL", "")
	var ts *httptest.Server
	ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/directory":
			fmt.Fprintf(w, `{"newNonce":%q,"newOrder":%q,"renewalInfo":%q}`, ts.URL+"/nonce", ts.URL+"/order", ts.URL+"/ari")
		case "/no-ari/directory":
			fmt.Fprintf(w, `{"newNonce":%q,"newOrder":%q}`, ts.URL+"/nonce", ts.URL+"/order")
		default:
			now := time.Now()
			json.NewEncoder(w).Encode(xacme.RenewalInfo{SuggestedWindow: xacme.RenewalInfoWindow{Start: now, End: now.Add(time.Hour)}})
		}
	}))
	t.Cleanup(ts.Close)
	tstest.Replace(t, &http.DefaultTransport, ts.Client().Transport)

	b := ipnlocaltest.NewBackend(t) // has no netmap of its own
	e := extOf(t, b)
	cs := certStateStore{StateStore: new(mem.Store)}
	pair := &ipnlocal.TLSCertKeyPair{CertPEM: must.Get(certTestFS.ReadFile("testdata/example.com.pem"))}
	if _, err := e.domainRenewalTimeByARI(b, acmeDirNetmap(acmeDirAttr(ts.URL+"/directory")), cs, pair); err != nil {
		t.Errorf("domainRenewalTimeByARI: %v", err)
	}
	noARI := acmeDirNetmap(acmeDirAttr(ts.URL + "/no-ari/directory"))
	_, err := e.domainRenewalTimeByARI(b, noARI, cs, pair)
	if err == nil || !strings.Contains(err.Error(), "renewalInfo") {
		t.Errorf("domainRenewalTimeByARI without renewalInfo: err = %v, want a renewalInfo error", err)
	}
	// Without ARI, renewal falls back to expiry: not yet for a fresh cert.
	if renew, err := e.shouldStartDomainRenewal(b, noARI, cs, "example.com", time.Date(2023, time.February, 20, 0, 0, 0, 0, time.UTC), pair, 0); err != nil || renew {
		t.Errorf("shouldStartDomainRenewal without ARI = %v, %v; want false, nil", renew, err)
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

			// Set to true if getCertPEM is called. GetCertPEM can be called in
			// a goroutine for async renewal or in the main goroutine if
			// issuance is required to obtain valid TLS credentials.
			getCertPemWasCalled := false
			orig := getCertPEM
			getCertPEM = func(ctx context.Context, e *extension, b *ipnlocal.LocalBackend, cs certStore, logf logger.Logf, traceACME func(any), domain string, now time.Time, minValidity time.Duration) (*ipnlocal.TLSCertKeyPair, error) {
				getCertPemWasCalled = true
				return nil, nil
			}
			t.Cleanup(func() { getCertPEM = orig })
			prevGo := e.goroutinesStarted.Load()
			_, err = b.GetCertPEMWithValidity(context.Background(), testDomain, 0)
			if (err != nil) != tt.wantErr {
				t.Errorf("b.GetCertPemWithValidity got err %v, wants error: '%v'", err, tt.wantErr)
			}
			// GetCertPEMWithValidity spawns one tracked goroutine (via
			// extension.Go) iff it kicked off async renewal.
			gotAsyncRenewal := e.goroutinesStarted.Load()-prevGo != 0
			if gotAsyncRenewal {
				done := make(chan struct{})
				go func() { e.wg.Wait(); close(done) }()
				select {
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for async renewal goroutine to finish")
				case <-done:
				}
			}
			// Verify that async renewal was triggered if expected.
			if tt.wantAsyncRenewal != gotAsyncRenewal {
				t.Fatalf("wants getCertPem to be called async: %v, got called %v", tt.wantAsyncRenewal, gotAsyncRenewal)
			}
			// Verify that (non-async) issuance was started if expected.
			gotIssuance := getCertPemWasCalled && !gotAsyncRenewal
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
		<-renewalComplete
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
	if e.renewingCertDomains.Contains(domain) {
		t.Fatal("renewingCertDomains still contains domain after renewal finished")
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
			// Not in CertDomains and no Funnel entry; must be filtered out.
			ipn.HostPort("not-ours.other.tld:443"): {},
			// Plain HTTP; must be filtered out.
			ipn.HostPort(httpOnlyDomain + ":80"): {},
		},
		AllowFunnel: map[ipn.HostPort]bool{
			ipn.HostPort(byoDomain + ":443"): true,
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

// TestLockDomain_SameDomainReturnsSameMutex verifies the repeat
// calls for the same domain return the same mutex, and different
// domains get distinct mutexes.
func TestLockDomain_SameDomainReturnsSameMutex(t *testing.T) {
	const domA, domB = "a.example.com", "b.example.com"
	e := &extension{}
	a1 := e.lockDomain(domA)
	a2 := e.lockDomain(domA)
	b := e.lockDomain(domB)
	if a1 != a2 {
		t.Errorf("lockDomain(%q) second call = %p, want %p", domA, a2, a1)
	}
	if a1 == b {
		t.Errorf("lockDomain(%q) = lockDomain(%q) = %p, want different", domA, domB, a1)
	}
}

// TestLockDomain_PerDomainConcurrency verifies a lock on one
// domain doesn't block another, and the same domain blocks while held
// and is acquireable again after release.
func TestLockDomain_PerDomainConcurrency(t *testing.T) {
	const domA, domB = "a.example.com", "b.example.com"
	e := &extension{}

	aLock := e.lockDomain(domA)
	aLock.Lock()

	bLock := e.lockDomain(domB)
	if !bLock.TryLock() {
		t.Errorf("lockDomain(%q).TryLock() = false while %q held, want true", domB, domA)
	} else {
		bLock.Unlock()
	}

	if aLock.TryLock() {
		t.Errorf("lockDomain(%q).TryLock() = true while held, want false", domA)
	}

	aLock.Unlock()

	if !aLock.TryLock() {
		t.Errorf("lockDomain(%q).TryLock() = false after release, want true", domA)
	}
	aLock.Unlock()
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
