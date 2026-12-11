// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package derphttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"tailscale.com/derp/derpserver"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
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

// closeRecorderConn records whether Close was called.
type closeRecorderConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeRecorderConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// TestDialRegionTLSClosesConnOnHandshakeError tests that DialRegionTLS closes
// the TCP connection it dialed when the TLS handshake fails. It used to leak
// one file descriptor per failed handshake; see tailscale/tailscale#22904.
func TestDialRegionTLSClosesConnOnHandshakeError(t *testing.T) {
	// A server that accepts TCP connections and closes them right away, like
	// a captive portal or middlebox that lets TCP connect and then drops TLS.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	var conn *closeRecorderConn
	c := NewNetcheckClient(t.Logf, netmon.NewStatic())
	defer c.Close()
	c.dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		nc, err := new(net.Dialer).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		conn = &closeRecorderConn{Conn: nc}
		return conn, nil
	}

	reg := &tailcfg.DERPRegion{
		RegionID: 900,
		Nodes: []*tailcfg.DERPNode{{
			RegionID: 900,
			HostName: "127.0.0.1", // an IPv4 literal, so only one dial happens
			DERPPort: ln.Addr().(*net.TCPAddr).Port,
		}},
	}
	if _, _, _, err := c.DialRegionTLS(context.Background(), reg); err == nil {
		t.Fatal("DialRegionTLS succeeded against a server that closes every connection; want error")
	}
	if conn == nil {
		t.Fatal("dialer was not called")
	}
	if !conn.closed.Load() {
		t.Error("DialRegionTLS returned an error without closing its TCP connection")
	}
}
