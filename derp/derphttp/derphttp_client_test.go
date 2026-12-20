// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package derphttp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/key"
)

func TestConnectNon101ResponseBodyBounded(t *testing.T) {
	const (
		serverResponseBodySize = 1 << 20

		// The error wraps the %q-quoted body in a fixed prefix: caller, target URL,
		// and HTTP status. That's 102 bytes for an IPv4 loopback URL with a 5-digit
		// ephemeral port; an [::1] fallback or a shorter port only shrink it, so 102
		// is an upper bound.
		maxErrPrefixLen = 102
		maxWantLen      = maxErrBodyBytes + maxErrPrefixLen
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		// Write far more than the client's cap, to test that it bounds the read.
		w.Write(bytes.Repeat([]byte("A"), serverResponseBodySize))
	}))
	defer srv.Close()

	c, err := NewClient(key.NewNode(), srv.URL+"/derp", t.Logf, netmon.NewStatic())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	err = c.Connect(context.Background())
	if err == nil {
		t.Fatal("Connect succeeded against a server that never sent 101; want error")
	}
	msg := err.Error()

	msgLen := len(msg)
	if msgLen > maxWantLen {
		t.Errorf("error string is %d bytes (server sent a %d byte body); want <= %d. "+
			"Is the io.LimitReader around the response body still there?",
			msgLen, serverResponseBodySize, maxWantLen)
	}
	// The server sends far more than the cap, so a short message means the read was truncated too aggressively.
	if msgLen < maxErrBodyBytes {
		t.Errorf("error string is too short: %d bytes; want >= %d", msgLen, maxErrBodyBytes)
	}
	if !strings.Contains(msg, "400 Bad Request") {
		t.Errorf("error %q does not include the HTTP status", msg)
	}
}

func TestConnectTLSMetrics(t *testing.T) {
	if !buildfeatures.HasClientMetrics {
		t.Skip("client metrics disabled")
	}

	tests := []struct {
		name         string
		useTLS       bool
		serverCurves []tls.CurveID
		wantPQ       int64
		wantClassic  int64
	}{
		{
			name:   "https_pq",
			useTLS: true,
			wantPQ: 1,
		},
		{
			name:         "https_classic",
			useTLS:       true,
			serverCurves: []tls.CurveID{tls.X25519, tls.CurveP256},
			wantClassic:  1,
		},
		{
			name:   "http",
			useTLS: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ds := derpserver.New(key.NewNode(), t.Logf)
			defer ds.Close()

			hs := httptest.NewUnstartedServer(derpserver.Handler(ds))
			if tt.useTLS {
				if tt.serverCurves != nil {
					hs.TLS = &tls.Config{CurvePreferences: tt.serverCurves}
				}
				hs.StartTLS()
			} else {
				hs.Start()
			}
			defer hs.Close()

			pqBefore := metricConnectTLSPQ.Value()
			classicBefore := metricConnectTLSClassic.Value()

			c, err := NewClient(key.NewNode(), hs.URL+"/derp", t.Logf, netmon.NewStatic())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if tt.useTLS {
				roots := x509.NewCertPool()
				roots.AddCert(hs.Certificate())
				c.TLSConfig = &tls.Config{RootCAs: roots}
			}

			if err := c.Connect(context.Background()); err != nil {
				t.Fatalf("Connect: %v", err)
			}

			if got := metricConnectTLSPQ.Value() - pqBefore; got != tt.wantPQ {
				t.Errorf("metricConnectTLSPQ delta = %d; want %d", got, tt.wantPQ)
			}
			if got := metricConnectTLSClassic.Value() - classicBefore; got != tt.wantClassic {
				t.Errorf("metricConnectTLSClassic delta = %d; want %d", got, tt.wantClassic)
			}
		})
	}
}

type closeTrackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func newTestTLSCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func TestDialRegionTLSClosesConnOnFailure(t *testing.T) {
	reg := &tailcfg.DERPRegion{
		RegionID: 900,
		Nodes: []*tailcfg.DERPNode{{
			Name:     "900a",
			RegionID: 900,
			HostName: "derp.invalid",
			IPv4:     "192.0.2.1",
			IPv6:     "none",
		}},
	}

	t.Run("handshake_error", func(t *testing.T) {
		tstest.ResourceCheck(t)

		var dialed *closeTrackingConn
		var serverWG sync.WaitGroup
		defer serverWG.Wait()

		c := NewNetcheckClient(t.Logf, netmon.NewStatic())
		c.SetURLDialer(func(ctx context.Context, proto, addr string) (net.Conn, error) {
			client, server := net.Pipe()
			serverWG.Add(1)
			go func() {
				defer serverWG.Done()
				defer server.Close()
				var buf [4096]byte
				_, _ = server.Read(buf[:])
			}()
			dialed = &closeTrackingConn{Conn: client}
			return dialed, nil
		})

		_, _, _, err := c.DialRegionTLS(context.Background(), reg)
		if err == nil {
			t.Fatal("DialRegionTLS succeeded; want handshake error")
		}
		if dialed == nil {
			t.Fatal("dialer was not called")
		}
		if !dialed.closed.Load() {
			t.Fatal("dialed conn left open after TLS handshake error")
		}
	})

	t.Run("context_canceled_during_handshake", func(t *testing.T) {
		tstest.ResourceCheck(t)

		var dialed *closeTrackingConn
		var serverWG sync.WaitGroup
		helloRead := make(chan struct{})
		releaseServer := make(chan struct{})
		defer func() {
			close(releaseServer)
			serverWG.Wait()
		}()

		c := NewNetcheckClient(t.Logf, netmon.NewStatic())
		c.SetURLDialer(func(ctx context.Context, proto, addr string) (net.Conn, error) {
			client, server := net.Pipe()
			serverWG.Add(1)
			go func() {
				defer serverWG.Done()
				defer server.Close()
				var buf [4096]byte
				_, _ = server.Read(buf[:])
				close(helloRead)
				<-releaseServer
			}()
			dialed = &closeTrackingConn{Conn: client}
			return dialed, nil
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var dialWG sync.WaitGroup
		var err error
		dialWG.Add(1)
		go func() {
			defer dialWG.Done()
			_, _, _, err = c.DialRegionTLS(ctx, reg)
		}()

		<-helloRead
		cancel()
		dialWG.Wait()

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DialRegionTLS error = %v; want context.Canceled", err)
		}
		if dialed == nil {
			t.Fatal("dialer was not called")
		}
		if !dialed.closed.Load() {
			t.Fatal("dialed conn left open after context cancellation during TLS handshake")
		}
	})

	t.Run("context_canceled_after_handshake_success", func(t *testing.T) {
		tstest.ResourceCheck(t)

		cert := newTestTLSCert(t, "derp.invalid")
		nodeReg := &tailcfg.DERPRegion{
			RegionID: 900,
			Nodes: []*tailcfg.DERPNode{{
				Name:             "900a",
				RegionID:         900,
				HostName:         "derp.invalid",
				IPv4:             "192.0.2.1",
				IPv6:             "none",
				InsecureForTests: true,
			}},
		}

		var dialed *closeTrackingConn
		var serverWG sync.WaitGroup
		serverDone := make(chan struct{})
		defer func() {
			close(serverDone)
			serverWG.Wait()
		}()

		c := NewNetcheckClient(t.Logf, netmon.NewStatic())
		c.SetURLDialer(func(ctx context.Context, proto, addr string) (net.Conn, error) {
			client, server := net.Pipe()
			serverWG.Add(1)
			go func() {
				defer serverWG.Done()
				tlsSrv := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}})
				defer tlsSrv.Close()
				if err := tlsSrv.Handshake(); err != nil {
					return
				}
				<-serverDone
			}()
			dialed = &closeTrackingConn{Conn: client}
			return dialed, nil
		})

		ctx, cancel := context.WithCancel(context.Background())
		tlsConn, connClose, _, err := c.DialRegionTLS(ctx, nodeReg)
		if err != nil {
			cancel()
			t.Fatalf("DialRegionTLS: %v", err)
		}
		defer connClose.Close()

		// Canceling ctx after a successful handshake must not close the returned conn.
		cancel()
		if dialed.closed.Load() {
			t.Fatal("dialed conn was closed when ctx was canceled after handshake succeeded")
		}
		if !tlsConn.ConnectionState().HandshakeComplete {
			t.Fatal("expected completed TLS handshake")
		}
		connClose.Close()
		if !dialed.closed.Load() {
			t.Fatal("expected connClose.Close to close dialed conn")
		}
	})
}
