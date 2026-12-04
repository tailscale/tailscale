// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package derphttp_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// TestBareIPCert tests that a DERP node can be reached by IP address
// alone, with no DNS name, using a CA-issued cert whose only SANs are
// IP addresses (as LetsEncrypt's short-lived IP certs are).
func TestBareIPCert(t *testing.T) {
	ca, caKey := newTestCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	tests := []struct {
		name      string
		listen    string // listen address
		certIPs   []string
		node      tailcfg.DERPNode // RegionID and DERPPort filled in
		wantError bool
	}{
		{
			name:    "v4-hostname",
			listen:  "127.0.0.1:0",
			certIPs: []string{"127.0.0.1"},
			node:    tailcfg.DERPNode{HostName: "127.0.0.1"},
		},
		{
			name:    "v4-hostname-and-ipv4",
			listen:  "127.0.0.1:0",
			certIPs: []string{"127.0.0.1"},
			node:    tailcfg.DERPNode{HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none"},
		},
		{
			name:    "v4-certname",
			listen:  "127.0.0.1:0",
			certIPs: []string{"127.0.0.1"},
			node:    tailcfg.DERPNode{HostName: "derp.invalid", CertName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none"},
		},
		{
			name:      "v4-wrong-ip",
			listen:    "127.0.0.1:0",
			certIPs:   []string{"127.0.0.2"},
			node:      tailcfg.DERPNode{HostName: "127.0.0.1"},
			wantError: true,
		},
		{
			name:    "v6-hostname",
			listen:  "[::1]:0",
			certIPs: []string{"::1"},
			node:    tailcfg.DERPNode{HostName: "::1"},
		},
		{
			name:    "v6-hostname-and-ipv6",
			listen:  "[::1]:0",
			certIPs: []string{"::1"},
			node:    tailcfg.DERPNode{HostName: "::1", IPv4: "none", IPv6: "::1"},
		},
		{
			name:    "v6-certname",
			listen:  "[::1]:0",
			certIPs: []string{"::1"},
			node:    tailcfg.DERPNode{HostName: "derp.invalid", CertName: "::1", IPv4: "none", IPv6: "::1"},
		},
		{
			name:      "v4-certname-wrong-ip",
			listen:    "127.0.0.1:0",
			certIPs:   []string{"127.0.0.2"},
			node:      tailcfg.DERPNode{HostName: "derp.invalid", CertName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none"},
			wantError: true,
		},
		{
			name:      "v6-wrong-ip",
			listen:    "[::1]:0",
			certIPs:   []string{"::2"},
			node:      tailcfg.DERPNode{HostName: "::1"},
			wantError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", tt.listen)
			if err != nil {
				t.Skipf("Listen: %v", err)
			}
			defer ln.Close()

			leaf := newTestLeaf(t, ca, caKey, tt.certIPs)
			ds := derpserver.New(key.NewNode(), t.Logf)
			defer ds.Close()
			mux := http.NewServeMux()
			mux.Handle("/derp", derpserver.Handler(ds))
			hs := &http.Server{
				Handler: mux,
				TLSConfig: &tls.Config{
					GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
						if _, err := netip.ParseAddr(tt.node.HostName); err == nil && hi.ServerName != "" {
							t.Errorf("unexpected SNI %q", hi.ServerName)
						}
						return leaf, nil
					},
				},
			}
			ds.ModifyTLSConfigToAddMetaCert(hs.TLSConfig)
			go hs.ServeTLS(ln, "", "")
			defer hs.Close()

			node := tt.node
			node.RegionID = 900
			node.DERPPort = ln.Addr().(*net.TCPAddr).Port
			reg := &tailcfg.DERPRegion{RegionID: 900, RegionCode: "test", Nodes: []*tailcfg.DERPNode{&node}}

			dc := derphttp.NewRegionClient(key.NewNode(), t.Logf, netmon.NewStatic(), func() *tailcfg.DERPRegion { return reg })
			defer dc.Close()
			dc.TLSConfig = &tls.Config{RootCAs: roots}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err = dc.Connect(ctx)
			if tt.wantError {
				if err == nil {
					t.Fatal("Connect succeeded; want error")
				}
				t.Logf("got expected error: %v", err)
				return
			}
			if err != nil {
				t.Fatalf("Connect: %v", err)
			}
		})
	}
}

func newTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv
}

// newTestLeaf returns a cert signed by ca with only IP address SANs,
// like a LetsEncrypt IP address cert.
func newTestLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, ips []string) *tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, s := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.ParseIP(s))
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &priv.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: priv, Leaf: leaf}
}
