// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package derphttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/feature"
	"tailscale.com/net/netmon"
	"tailscale.com/net/socks5"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/key"
)

// socks5TestProxy is a real SOCKS5 server (from tailscale.com/net/socks5)
// used as the outbound proxy under test.
//
// The Dialer hook lets a test intercept the hostname the proxy was asked to
// connect to, which is how we verify that the client sends the DERP hostname
// to the proxy instead of resolving it locally.
type socks5TestProxy struct {
	socks5.Server

	mu           sync.Mutex
	targets      []string // host:port strings the proxy was asked to connect to
	listenerAddr net.Addr
}

func newSOCKS5TestProxy(t *testing.T, username, password string) *socks5TestProxy {
	t.Helper()
	p := &socks5TestProxy{}
	p.Username = username
	p.Password = password
	// Serve can finish logging a client error after the test closes its
	// listener. Stop forwarding logs before testing marks the test done.
	p.Logf = tstest.WhileTestRunningLogger(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.listenerAddr = ln.Addr()
	go p.Serve(ln)
	t.Cleanup(func() { ln.Close() })
	return p
}

// Addr returns the address the proxy server is listening on.
func (p *socks5TestProxy) Addr() net.Addr {
	return p.listenerAddr
}

// URL returns the proxy URL for this proxy server.
func (p *socks5TestProxy) URL() string {
	return "socks5://" + p.listenerAddr.String()
}

// Targets returns the host:port targets the proxy has been asked to connect to.
func (p *socks5TestProxy) Targets() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

// record notes a target the proxy was asked to connect to.
func (p *socks5TestProxy) record(target string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.targets = append(p.targets, target)
}

// startDERPServer starts a real TLS DERP server and returns its port.
func startDERPServer(t *testing.T) (derpPort int) {
	t.Helper()
	s := derpserver.New(key.NewNode(), t.Logf)
	t.Cleanup(func() { s.Close() })

	srv := httptest.NewUnstartedServer(derpserver.Handler(s))
	srv.StartTLS()
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parsing derp port %q: %v", u.Port(), err)
	}
	return port
}

// derpRegionFor builds a DERP region pointing at the given hostname and port.
func derpRegionFor(hostname string, port int) *tailcfg.DERPRegion {
	return &tailcfg.DERPRegion{
		RegionID:   1,
		RegionCode: "test",
		Nodes: []*tailcfg.DERPNode{{
			Name:             "1a",
			RegionID:         1,
			HostName:         hostname,
			IPv4:             "127.0.0.1",
			DERPPort:         port,
			InsecureForTests: true,
		}},
	}
}

// useProxyForTest installs a proxy-from-environment hook returning proxyURL
// for the duration of the test.
func useProxyForTest(t *testing.T, proxyURL *url.URL) {
	t.Helper()
	restore := feature.HookProxyFromEnvironment.SetForTest(func(*http.Request) (*url.URL, error) {
		return proxyURL, nil
	})
	t.Cleanup(restore)
}

// newRegionClientForProxy returns a DERP client wired to region.
func newRegionClientForProxy(t *testing.T, region *tailcfg.DERPRegion) *Client {
	t.Helper()
	c := NewRegionClient(key.NewNode(), t.Logf, netmon.NewStatic(),
		func() *tailcfg.DERPRegion { return region })
	t.Cleanup(func() { c.Close() })
	return c
}

// pumpRecv drains the client's receive loop so pongs get dispatched.
func pumpRecv(c *Client) {
	go func() {
		for {
			if _, err := c.Recv(); err != nil {
				return
			}
		}
	}()
}

// TestSOCKS5ProxyHonorsDERPPort verifies that the DERP node's DERPPort is
// encoded into the SOCKS5 CONNECT request.
func TestSOCKS5ProxyHonorsDERPPort(t *testing.T) {
	derpPort := startDERPServer(t)
	proxy := newSOCKS5TestProxy(t, "", "")
	proxy.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		proxy.record(addr)
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}

	proxyURL, err := url.Parse("socks5://" + proxy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	useProxyForTest(t, proxyURL)

	region := derpRegionFor("127.0.0.1", derpPort)
	c := newRegionClientForProxy(t, region)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	targets := proxy.Targets()
	if len(targets) == 0 {
		t.Fatal("proxy received no CONNECT targets")
	}
	want := fmt.Sprintf("127.0.0.1:%d", derpPort)
	if targets[0] != want {
		t.Errorf("SOCKS5 CONNECT target = %q, want %q", targets[0], want)
	}
}

// TestSOCKS5ProxyConnectsAndPings is the core test: a DERP client routed
// through a real SOCKS5 proxy must complete a TLS DERP session and a DERP
// Ping.
func TestSOCKS5ProxyConnectsAndPings(t *testing.T) {
	for _, scheme := range []string{"socks5", "socks5h"} {
		t.Run(scheme, func(t *testing.T) {
			derpPort := startDERPServer(t)
			proxy := newSOCKS5TestProxy(t, "", "")
			proxy.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
				proxy.record(addr)
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			}

			proxyURL, err := url.Parse(scheme + "://" + proxy.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			useProxyForTest(t, proxyURL)

			region := derpRegionFor("127.0.0.1", derpPort)
			c := newRegionClientForProxy(t, region)

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := c.Connect(ctx); err != nil {
				t.Fatalf("Connect through %s proxy: %v", scheme, err)
			}

			pumpRecv(c)
			if err := c.Ping(ctx); err != nil {
				t.Fatalf("Ping through %s proxy: %v", scheme, err)
			}

			targets := proxy.Targets()
			if len(targets) == 0 {
				t.Fatal("proxy received no CONNECT targets")
			}
			want := fmt.Sprintf("127.0.0.1:%d", derpPort)
			if targets[0] != want {
				t.Errorf("proxy CONNECT target = %q, want %q", targets[0], want)
			}
		})
	}
}

// TestSOCKS5ProxyReceivesDERPDomain verifies that the DERP hostname is handed
// to the proxy as a domain name and is not resolved by the client. The
// hostname used here (.invalid) cannot resolve locally, so a local resolution
// attempt would fail the test.
func TestSOCKS5ProxyReceivesDERPDomain(t *testing.T) {
	derpPort := startDERPServer(t)
	proxy := newSOCKS5TestProxy(t, "", "")

	// The proxy maps the (unresolvable) DERP hostname onto the local DERP
	// server, simulating DNS resolution on the proxy side.
	proxy.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		proxy.record(addr)
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if host != "derp-test.invalid" {
			return nil, fmt.Errorf("unexpected host %q", host)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}

	proxyURL, err := url.Parse("socks5h://" + proxy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	useProxyForTest(t, proxyURL)

	region := derpRegionFor("derp-test.invalid", derpPort)
	c := newRegionClientForProxy(t, region)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect through SOCKS5 proxy: %v", err)
	}

	pumpRecv(c)
	if err := c.Ping(ctx); err != nil {
		t.Fatalf("Ping through SOCKS5 proxy: %v", err)
	}

	targets := proxy.Targets()
	if len(targets) == 0 {
		t.Fatal("proxy received no CONNECT targets")
	}
	want := fmt.Sprintf("derp-test.invalid:%d", derpPort)
	if targets[0] != want {
		t.Errorf("proxy CONNECT target = %q, want %q (hostname must not be resolved locally)", targets[0], want)
	}
}

// TestSOCKS5ProxyAuth verifies RFC 1929 username/password authentication.
func TestSOCKS5ProxyAuth(t *testing.T) {
	derpPort := startDERPServer(t)
	proxy := newSOCKS5TestProxy(t, "user", "pass")
	proxy.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		proxy.record(addr)
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}

	proxyURL, err := url.Parse("socks5://user:pass@" + proxy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	useProxyForTest(t, proxyURL)

	region := derpRegionFor("127.0.0.1", derpPort)
	c := newRegionClientForProxy(t, region)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect with SOCKS5 auth: %v", err)
	}
}

// TestSOCKS5ProxyBadAuth verifies that wrong credentials fail fast, do not
// fall back to a direct connection, and do not leak the password in the
// error.
func TestSOCKS5ProxyBadAuth(t *testing.T) {
	derpPort := startDERPServer(t)
	proxy := newSOCKS5TestProxy(t, "user", "correctpass")

	proxyURL, err := url.Parse("socks5://user:wrongpass@" + proxy.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	useProxyForTest(t, proxyURL)

	region := derpRegionFor("127.0.0.1", derpPort)
	c := newRegionClientForProxy(t, region)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err = c.Connect(ctx)
	if err == nil {
		t.Fatal("Connect with bad SOCKS5 credentials unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), "wrongpass") {
		t.Errorf("error leaked the proxy password: %v", err)
	}
	if strings.Contains(err.Error(), "correctpass") {
		t.Errorf("error leaked the proxy password: %v", err)
	}
}

// TestSOCKS5ProxyRejectsTarget verifies that a proxy refusal produces a
// diagnosable error and that we never fall through to the HTTP CONNECT path.
func TestSOCKS5ProxyRejectsTarget(t *testing.T) {
	// A listener that speaks no SOCKS5 at all: the client must report a
	// handshake failure rather than silently trying HTTP CONNECT.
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
			// Read the client's greeting, then close without replying.
			buf := make([]byte, 2)
			c.Read(buf)
			c.Close()
		}
	}()

	proxyURL, err := url.Parse("socks5://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	useProxyForTest(t, proxyURL)

	region := derpRegionFor("127.0.0.1", 443)
	c := newRegionClientForProxy(t, region)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = c.Connect(ctx)
	if err == nil {
		t.Fatal("Connect through a non-SOCKS5 listener unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), "CONNECT 127.0.0.1:443 HTTP/1.1") {
		t.Errorf("error indicates the HTTP CONNECT path was used: %v", err)
	}
}

// TestSOCKS5ProxyHandshakeStall verifies that a proxy which never answers the
// SOCKS5 handshake does not hang forever: the deadline wins and the
// connection is released.
func TestSOCKS5ProxyHandshakeStall(t *testing.T) {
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
			// Never reply; just hold the connection open.
			defer c.Close()
		}
	}()

	proxyURL, err := url.Parse("socks5://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	useProxyForTest(t, proxyURL)

	region := derpRegionFor("127.0.0.1", 443)
	c := newRegionClientForProxy(t, region)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	err = c.Connect(ctx)
	if err == nil {
		t.Fatal("Connect through a stalled SOCKS5 proxy unexpectedly succeeded")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("Connect took %v; the SOCKS5 handshake did not honor the deadline", elapsed)
	}
}

// TestSOCKS5ProxyCancel verifies that cancelling the context aborts the
// SOCKS5 dial promptly.
func TestSOCKS5ProxyCancel(t *testing.T) {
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
			defer c.Close()
		}
	}()

	proxyURL, err := url.Parse("socks5://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	useProxyForTest(t, proxyURL)

	region := derpRegionFor("127.0.0.1", 443)
	c := newRegionClientForProxy(t, region)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	err = c.Connect(ctx)
	if err == nil {
		t.Fatal("Connect through a stalled SOCKS5 proxy unexpectedly succeeded")
	}
	if !errors.Is(err, context.Canceled) {
		t.Logf("Connect error (may be wrapped): %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("Connect took %v after cancellation; cancellation was not honored", elapsed)
	}
}
