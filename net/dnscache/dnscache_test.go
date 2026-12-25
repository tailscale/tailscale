// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dnscache

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"tailscale.com/tstest"
)

var dialTest = flag.String("dial-test", "", "if non-empty, addr:port to test dial")

func TestDialer(t *testing.T) {
	if *dialTest == "" {
		t.Skip("skipping; --dial-test is blank")
	}
	r := &Resolver{Logf: t.Logf}
	var std net.Dialer
	dialer := Dialer(std.DialContext, r)
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := dialer(ctx, "tcp", *dialTest)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("dialed in %v", time.Since(t0))
	c.Close()
}

func TestDialCall_DNSWasTrustworthy(t *testing.T) {
	type step struct {
		ip  netip.Addr // IP we pretended to dial
		err error      // the dial error or nil for success
	}
	mustIP := netip.MustParseAddr
	errFail := errors.New("some connect failure")
	tests := []struct {
		name  string
		steps []step
		want  bool
	}{
		{
			name: "no-info",
			want: false,
		},
		{
			name: "previous-dial",
			steps: []step{
				{mustIP("2003::1"), nil},
				{mustIP("2003::1"), errFail},
			},
			want: true,
		},
		{
			name: "no-previous-dial",
			steps: []step{
				{mustIP("2003::1"), errFail},
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &dialer{
				pastConnect: map[netip.Addr]time.Time{},
			}
			dc := &dialCall{
				d: d,
			}
			for _, st := range tt.steps {
				dc.noteDialResult(st.ip, st.err)
			}
			got := dc.dnsWasTrustworthy()
			if got != tt.want {
				t.Errorf("got %v; want %v", got, tt.want)
			}
		})
	}
}

func TestDialCall_uniqueAddrs(t *testing.T) {
	dc := &dialCall{}
	mustIP := netip.MustParseAddr
	errFail := errors.New("some connect failure")
	dc.noteDialResult(mustIP("2003::1"), errFail)
	dc.noteDialResult(mustIP("2003::2"), errFail)
	got := dc.uniqueAddrs([]netip.Addr{
		mustIP("2003::1"),
		mustIP("2003::2"),
		mustIP("2003::2"),
		mustIP("2003::3"),
		mustIP("2003::3"),
		mustIP("2003::4"),
		mustIP("2003::4"),
	}, 443)
	want := []netip.AddrPort{
		netip.AddrPortFrom(mustIP("2003::3"), 443),
		netip.AddrPortFrom(mustIP("2003::4"), 443),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v; want %v", got, want)
	}
}

func TestResolverAllHostStaticResult(t *testing.T) {
	r := &Resolver{
		Logf:       t.Logf,
		SingleHost: "foo.bar",
		SingleHostStaticResult: []netip.Addr{
			netip.MustParseAddr("2001:4860:4860::8888"),
			netip.MustParseAddr("2001:4860:4860::8844"),
			netip.MustParseAddr("8.8.8.8"),
			netip.MustParseAddr("8.8.4.4"),
		},
	}
	ip4, ip6, allIPs, err := r.LookupIP(context.Background(), "foo.bar")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ip4.String(), "8.8.8.8"; got != want {
		t.Errorf("ip4 got %q; want %q", got, want)
	}
	if got, want := ip6.String(), "2001:4860:4860::8888"; got != want {
		t.Errorf("ip4 got %q; want %q", got, want)
	}
	if got, want := fmt.Sprintf("%q", allIPs), `["2001:4860:4860::8888" "2001:4860:4860::8844" "8.8.8.8" "8.8.4.4"]`; got != want {
		t.Errorf("allIPs got %q; want %q", got, want)
	}

	_, _, _, err = r.LookupIP(context.Background(), "bad")
	if got, want := fmt.Sprint(err), `dnscache: unexpected hostname "bad" doesn't match expected "foo.bar"`; got != want {
		t.Errorf("bad dial error got %q; want %q", got, want)
	}
}

func TestShouldTryBootstrap(t *testing.T) {
	tstest.Replace(t, &debug, func() bool { return true })

	type step struct {
		ip  netip.Addr // IP we pretended to dial
		err error      // the dial error or nil for success
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	deadlineExceeded, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()

	ctx := context.Background()
	errFailed := errors.New("some failure")

	cacheWithFallback := &Resolver{
		Logf: t.Logf,
		LookupIPFallback: func(_ context.Context, _ string) ([]netip.Addr, error) {
			panic("unimplemented")
		},
	}
	cacheNoFallback := &Resolver{Logf: t.Logf}

	testCases := []struct {
		name       string
		steps      []step
		ctx        context.Context
		err        error
		noFallback bool
		want       bool
	}{
		{
			name: "no-error",
			ctx:  ctx,
			err:  nil,
			want: false,
		},
		{
			name: "canceled",
			ctx:  canceled,
			err:  errFailed,
			want: false,
		},
		{
			name: "deadline-exceeded",
			ctx:  deadlineExceeded,
			err:  errFailed,
			want: false,
		},
		{
			name:       "no-fallback",
			ctx:        ctx,
			err:        errFailed,
			noFallback: true,
			want:       false,
		},
		{
			name: "dns-was-trustworthy",
			ctx:  ctx,
			err:  errFailed,
			steps: []step{
				{netip.MustParseAddr("2003::1"), nil},
				{netip.MustParseAddr("2003::1"), errFailed},
			},
			want: false,
		},
		{
			name: "should-bootstrap",
			ctx:  ctx,
			err:  errFailed,
			want: true,
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			d := &dialer{
				pastConnect: map[netip.Addr]time.Time{},
			}
			if tt.noFallback {
				d.dnsCache = cacheNoFallback
			} else {
				d.dnsCache = cacheWithFallback
			}
			dc := &dialCall{d: d}
			for _, st := range tt.steps {
				dc.noteDialResult(st.ip, st.err)
			}
			got := d.shouldTryBootstrap(tt.ctx, tt.err, dc)
			if got != tt.want {
				t.Errorf("got %v; want %v", got, tt.want)
			}
		})
	}
}

func TestSingleHostStaticResult(t *testing.T) {
	v4 := netip.MustParseAddr("0.0.0.1")
	v6 := netip.MustParseAddr("2001::a")

	tests := []struct {
		name    string
		static  []netip.Addr
		wantIP  netip.Addr
		wantIP6 netip.Addr
		wantAll []netip.Addr
	}{
		{
			name:    "just-v6",
			static:  []netip.Addr{v6},
			wantIP:  v6,
			wantIP6: v6,
			wantAll: []netip.Addr{v6},
		},
		{
			name:    "just-v4",
			static:  []netip.Addr{v4},
			wantIP:  v4,
			wantIP6: netip.Addr{},
			wantAll: []netip.Addr{v4},
		},
		{
			name:    "v6-then-v4",
			static:  []netip.Addr{v6, v4},
			wantIP:  v4,
			wantIP6: v6,
			wantAll: []netip.Addr{v6, v4},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &Resolver{
				SingleHost:             "example.com",
				SingleHostStaticResult: tt.static,
			}
			ip, ip6, all, err := r.LookupIP(context.Background(), "example.com")
			if err != nil {
				t.Fatal(err)
			}
			if ip != tt.wantIP {
				t.Errorf("got ip %v; want %v", ip, tt.wantIP)
			}
			if ip6 != tt.wantIP6 {
				t.Errorf("got ip6 %v; want %v", ip6, tt.wantIP6)
			}
			if !slices.Equal(all, tt.wantAll) {
				t.Errorf("got all %v; want %v", all, tt.wantAll)
			}
		})
	}
}

type persistCall struct {
	host, resolver string
	ips            []netip.Addr
}

func TestDiskCacheHooks(t *testing.T) {
	mustIPs := func(ss ...string) (ips []netip.Addr) {
		for _, s := range ss {
			ips = append(ips, netip.MustParseAddr(s))
		}
		return ips
	}
	errFailed := errors.New("some resolution failure")

	t.Run("persist-on-success", func(t *testing.T) {
		var calls []persistCall
		defer HookPersistResolution.SetForTest(func(host, resolver string, ips []netip.Addr) {
			calls = append(calls, persistCall{host, resolver, ips})
		})()
		r := &Resolver{
			Logf: t.Logf,
			LookupIPForTest: func(ctx context.Context, host string) ([]netip.Addr, error) {
				return mustIPs("1.1.1.1", "2600::1"), nil
			},
		}
		if _, _, _, err := r.LookupIP(t.Context(), "ctrl.example.com"); err != nil {
			t.Fatal(err)
		}
		want := []persistCall{{"ctrl.example.com", "forward", mustIPs("1.1.1.1", "2600::1")}}
		if !reflect.DeepEqual(calls, want) {
			t.Errorf("persist calls = %+v; want %+v", calls, want)
		}
	})

	t.Run("disk-hit-before-derp", func(t *testing.T) {
		defer HookLookupDiskCache.SetForTest(func(host string) ([]netip.Addr, bool) {
			if host != "ctrl.example.com" {
				t.Errorf("disk lookup host = %q; want ctrl.example.com", host)
			}
			return mustIPs("2.2.2.2"), true
		})()
		var persisted []persistCall
		defer HookPersistResolution.SetForTest(func(host, resolver string, ips []netip.Addr) {
			persisted = append(persisted, persistCall{host, resolver, ips})
		})()
		r := &Resolver{
			Logf: t.Logf,
			LookupIPForTest: func(ctx context.Context, host string) ([]netip.Addr, error) {
				return nil, errFailed
			},
			LookupIPFallback: func(ctx context.Context, host string) ([]netip.Addr, error) {
				t.Error("DERP fallback used despite disk cache hit")
				return nil, errFailed
			},
		}
		hits0 := metricDiskFallbackHit.Value()
		ip, _, _, err := r.LookupIP(t.Context(), "ctrl.example.com")
		if err != nil {
			t.Fatal(err)
		}
		if want := netip.MustParseAddr("2.2.2.2"); ip != want {
			t.Errorf("ip = %v; want %v", ip, want)
		}
		if d := metricDiskFallbackHit.Value() - hits0; d != 1 {
			t.Errorf("disk fallback hit metric delta = %d; want 1", d)
		}
		if len(persisted) != 0 {
			t.Errorf("disk-sourced result was re-persisted: %+v", persisted)
		}
	})

	t.Run("disk-miss-uses-derp", func(t *testing.T) {
		defer HookLookupDiskCache.SetForTest(func(host string) ([]netip.Addr, bool) {
			return nil, false
		})()
		var persisted []persistCall
		defer HookPersistResolution.SetForTest(func(host, resolver string, ips []netip.Addr) {
			persisted = append(persisted, persistCall{host, resolver, ips})
		})()
		r := &Resolver{
			Logf: t.Logf,
			LookupIPForTest: func(ctx context.Context, host string) ([]netip.Addr, error) {
				return nil, errFailed
			},
			LookupIPFallback: func(ctx context.Context, host string) ([]netip.Addr, error) {
				return mustIPs("3.3.3.3"), nil
			},
		}
		miss0 := metricDiskFallbackMiss.Value()
		derp0 := metricDERPFallbackOK.Value()
		ip, _, _, err := r.LookupIP(t.Context(), "ctrl.example.com")
		if err != nil {
			t.Fatal(err)
		}
		if want := netip.MustParseAddr("3.3.3.3"); ip != want {
			t.Errorf("ip = %v; want %v", ip, want)
		}
		if d := metricDiskFallbackMiss.Value() - miss0; d != 1 {
			t.Errorf("disk fallback miss metric delta = %d; want 1", d)
		}
		if d := metricDERPFallbackOK.Value() - derp0; d != 1 {
			t.Errorf("DERP fallback ok metric delta = %d; want 1", d)
		}
		want := []persistCall{{"ctrl.example.com", "fallback", mustIPs("3.3.3.3")}}
		if !reflect.DeepEqual(persisted, want) {
			t.Errorf("persist calls = %+v; want %+v", persisted, want)
		}
	})

	t.Run("no-fallback-keeps-original-error", func(t *testing.T) {
		defer HookLookupDiskCache.SetForTest(func(host string) ([]netip.Addr, bool) {
			return nil, false
		})()
		r := &Resolver{
			Logf: t.Logf,
			LookupIPForTest: func(ctx context.Context, host string) ([]netip.Addr, error) {
				return nil, errFailed
			},
			LookupIPFallback: func(ctx context.Context, host string) ([]netip.Addr, error) {
				return nil, ErrNoFallback
			},
		}
		derp0 := metricDERPFallbackOK.Value()
		_, _, _, err := r.LookupIP(t.Context(), "other.example.com")
		if !errors.Is(err, errFailed) {
			t.Errorf("err = %v; want original error %v", err, errFailed)
		}
		if d := metricDERPFallbackOK.Value() - derp0; d != 0 {
			t.Errorf("DERP fallback ok metric delta = %d; want 0", d)
		}
	})
}

func newTestCert(t *testing.T, dnsName string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, parsed
}

// startTLSServer starts a TLS server on 127.0.0.1 serving cert and
// returns its port.
func startTLSServer(t *testing.T, cert tls.Certificate) (port string) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	_, port, err = net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestTLSDialerHostVerifiedHook(t *testing.T) {
	lo := netip.MustParseAddr("127.0.0.1")
	resolver := &Resolver{
		Logf: t.Logf,
		LookupIPForTest: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{lo}, nil
		},
	}
	var std net.Dialer

	type verifiedCall struct {
		host string
		ip   netip.Addr
	}
	var got []verifiedCall
	defer HookHostVerified.SetForTest(func(host string, ip netip.Addr) {
		got = append(got, verifiedCall{host, ip})
	})()

	t.Run("verified", func(t *testing.T) {
		got = nil
		cert, parsed := newTestCert(t, "ctrl.example.com")
		port := startTLSServer(t, cert)
		pool := x509.NewCertPool()
		pool.AddCert(parsed)

		td := TLSDialer(std.DialContext, resolver, &tls.Config{RootCAs: pool})
		c, err := td(t.Context(), "tcp", "ctrl.example.com:"+port)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		want := []verifiedCall{{"ctrl.example.com", lo}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("verified calls = %+v; want %+v", got, want)
		}
	})

	t.Run("insecure-no-hook", func(t *testing.T) {
		got = nil
		cert, _ := newTestCert(t, "other.example.com")
		port := startTLSServer(t, cert)

		// Handshake succeeds due to InsecureSkipVerify, but without
		// certificate verification the hook must not fire.
		td := TLSDialer(std.DialContext, resolver, &tls.Config{InsecureSkipVerify: true})
		c, err := td(t.Context(), "tcp", "ctrl.example.com:"+port)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if len(got) != 0 {
			t.Errorf("hook fired despite InsecureSkipVerify: %+v", got)
		}
	})

	t.Run("intercepted-no-hook", func(t *testing.T) {
		got = nil
		cert, _ := newTestCert(t, "ctrl.example.com")
		port := startTLSServer(t, cert)

		// An interception-tolerant config in the style of controlhttp:
		// a VerifyConnection hook that swallows all verification
		// errors, because Noise doesn't need TLS to be honest. The
		// handshake succeeds even though the cert chain is untrusted,
		// and the hook must not fire. (Regression test for the review
		// concern that VerifyConnection != nil was treated as proof of
		// verification.)
		td := TLSDialer(std.DialContext, resolver, &tls.Config{
			InsecureSkipVerify: true,
			VerifyConnection:   func(tls.ConnectionState) error { return nil },
		})
		c, err := td(t.Context(), "tcp", "ctrl.example.com:"+port)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if len(got) != 0 {
			t.Errorf("hook fired on intercepted connection: %+v", got)
		}
	})

	t.Run("bad-cert-no-hook", func(t *testing.T) {
		got = nil
		cert, parsed := newTestCert(t, "other.example.com")
		port := startTLSServer(t, cert)
		pool := x509.NewCertPool()
		pool.AddCert(parsed)

		// Cert is trusted but for the wrong name: handshake fails and
		// the hook must not fire.
		td := TLSDialer(std.DialContext, resolver, &tls.Config{RootCAs: pool})
		if c, err := td(t.Context(), "tcp", "ctrl.example.com:"+port); err == nil {
			c.Close()
			t.Fatal("dial unexpectedly succeeded with wrong-name cert")
		}
		if len(got) != 0 {
			t.Errorf("hook fired despite failed verification: %+v", got)
		}
	})
}

func TestDialerRefreshesStaleCache(t *testing.T) {
	ipA := netip.MustParseAddr("192.0.2.1")
	ipB := netip.MustParseAddr("192.0.2.2")

	var (
		dnsAnswer = ipA
		lookups   int
		reachable = map[netip.Addr]bool{ipA: true}
		dialed    []netip.Addr
	)
	r := &Resolver{
		UseLastGood: true,
		LookupIPForTest: func(ctx context.Context, host string) ([]netip.Addr, error) {
			lookups++
			return []netip.Addr{dnsAnswer}, nil
		},
	}
	fwd := func(ctx context.Context, network, address string) (net.Conn, error) {
		ip := netip.MustParseAddrPort(address).Addr()
		dialed = append(dialed, ip)
		if !reachable[ip] {
			return nil, fmt.Errorf("can't reach %v", ip)
		}
		c1, c2 := net.Pipe()
		c2.Close()
		return c1, nil
	}
	dial := Dialer(fwd, r)

	check := func(name string, wantErr bool, wantLookups int, wantDialed ...netip.Addr) {
		t.Helper()
		dialed = nil
		c, err := dial(t.Context(), "tcp", "example.com:443")
		if c != nil {
			c.Close()
		}
		if (err != nil) != wantErr {
			t.Errorf("%s: err = %v; want error = %v", name, err, wantErr)
		}
		if lookups != wantLookups {
			t.Errorf("%s: lookups = %d; want %d", name, lookups, wantLookups)
		}
		if !slices.Equal(dialed, wantDialed) {
			t.Errorf("%s: dialed %v; want %v", name, dialed, wantDialed)
		}
	}

	check("first", false, 1, ipA)
	check("cached", false, 1, ipA)

	// The host moves. The cached IP fails, so the dialer should look the
	// host up again and dial the new IP.
	dnsAnswer = ipB
	reachable = map[netip.Addr]bool{ipB: true}
	check("moved", false, 2, ipA, ipB)
	check("cached-after-move", false, 2, ipB)

	// The host is unreachable but its DNS hasn't changed. The dialer
	// should look it up once more but not redial the same IP.
	reachable = nil
	check("unreachable", true, 3, ipB)
}

func TestDialerLeavesCachedIPsUnmodified(t *testing.T) {
	ipA := netip.MustParseAddr("192.0.2.1")
	ipB := netip.MustParseAddr("192.0.2.2")

	dnsAnswer := []netip.Addr{ipA}
	r := &Resolver{
		LookupIPForTest: func(ctx context.Context, host string) ([]netip.Addr, error) {
			// Copy so the cache entry doesn't alias the expected IPs.
			return slices.Clone(dnsAnswer), nil
		},
	}
	fwd := func(ctx context.Context, network, address string) (net.Conn, error) {
		if ip := netip.MustParseAddrPort(address).Addr(); ip != ipB {
			return nil, fmt.Errorf("can't reach %v", ip)
		}
		c1, c2 := net.Pipe()
		c2.Close()
		return c1, nil
	}
	if _, _, _, err := r.LookupIP(t.Context(), "example.com"); err != nil {
		t.Fatal(err)
	}

	// The cached IP fails, so the dialer refreshes the cache and races
	// the new answer, skipping the IP that already failed.
	dnsAnswer = []netip.Addr{ipA, ipB}
	c, err := Dialer(fwd, r)(t.Context(), "tcp", "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	_, _, got, err := r.LookupIP(t.Context(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, dnsAnswer) {
		t.Errorf("cached IPs = %v; want %v", got, dnsAnswer)
	}
}

// startFailingTLSServer listens on 127.0.0.1:0, accepts TCP connections, and
// fails every TLS handshake (simulating a DNS-filtering sinkhole).
func startFailingTLSServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				srv := tls.Server(c, &tls.Config{
					GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
						return nil, errors.New("sinkhole: no cert")
					},
				})
				_ = srv.Handshake()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

func TestTLSDialerInvalidatesBadCachedIP(t *testing.T) {
	const host = "ctrl.example.com"
	badIP := netip.MustParseAddr("198.51.100.1")
	goodIP := netip.MustParseAddr("198.51.100.2")

	badPort := startFailingTLSServer(t)
	cert, parsed := newTestCert(t, host)
	goodPort := startTLSServer(t, cert)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)

	var std net.Dialer
	fwd := func(ctx context.Context, network, addr string) (net.Conn, error) {
		ap := netip.MustParseAddrPort(addr)
		switch ap.Addr() {
		case badIP:
			return std.DialContext(ctx, network, "127.0.0.1:"+badPort)
		case goodIP:
			return std.DialContext(ctx, network, "127.0.0.1:"+goodPort)
		default:
			return nil, fmt.Errorf("unexpected IP %v", ap.Addr())
		}
	}

	dnsAnswer := []netip.Addr{badIP}
	dnsErr := error(nil)
	r := &Resolver{
		UseLastGood: true,
		Logf:        t.Logf,
		LookupIPForTest: func(ctx context.Context, h string) ([]netip.Addr, error) {
			if dnsErr != nil {
				return nil, dnsErr
			}
			return dnsAnswer, nil
		},
	}

	td := TLSDialer(fwd, r, &tls.Config{RootCAs: pool})

	// First dial hits badIP: TCP succeeds, TLS fails.
	if c, err := td(t.Context(), "tcp", host+":443"); err == nil {
		c.Close()
		t.Fatal("first TLSDialer succeeded; want TLS handshake error")
	}

	// The never-verified badIP must not poison UseLastGood when DNS fails.
	dnsErr = errors.New("dns down")
	if _, _, _, err := r.LookupIP(t.Context(), host); err == nil {
		t.Fatal("LookupIP returned badIP from UseLastGood after TLS failure; want error")
	}

	// Once DNS recovers (e.g. after switching networks), TLSDialer resolves
	// goodIP immediately instead of serving badIP from cache.
	dnsErr = nil
	dnsAnswer = []netip.Addr{goodIP}
	c, err := td(t.Context(), "tcp", host+":443")
	if err != nil {
		t.Fatalf("second TLSDialer after DNS recovery: %v", err)
	}
	c.Close()
}

func TestTLSDialerTriesFallbackOnTLSFailure(t *testing.T) {
	const host = "ctrl.example.com"
	badIP := netip.MustParseAddr("198.51.100.1")
	goodIP := netip.MustParseAddr("198.51.100.2")

	badPort := startFailingTLSServer(t)
	cert, parsed := newTestCert(t, host)
	goodPort := startTLSServer(t, cert)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)

	var std net.Dialer
	fwd := func(ctx context.Context, network, addr string) (net.Conn, error) {
		ap := netip.MustParseAddrPort(addr)
		switch ap.Addr() {
		case badIP:
			return std.DialContext(ctx, network, "127.0.0.1:"+badPort)
		case goodIP:
			return std.DialContext(ctx, network, "127.0.0.1:"+goodPort)
		default:
			return nil, fmt.Errorf("unexpected IP %v", ap.Addr())
		}
	}

	r := &Resolver{
		UseLastGood: true,
		Logf:        t.Logf,
		LookupIPForTest: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return []netip.Addr{badIP}, nil
		},
		LookupIPFallback: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return []netip.Addr{goodIP}, nil
		},
	}

	td := TLSDialer(fwd, r, &tls.Config{RootCAs: pool})
	c, err := td(t.Context(), "tcp", host+":443")
	if err != nil {
		t.Fatalf("TLSDialer did not recover via LookupIPFallback: %v", err)
	}
	c.Close()
}

func TestTLSDialerPreservesLastGoodWhenPreviouslySucceeded(t *testing.T) {
	const host = "ctrl.example.com"
	goodIP := netip.MustParseAddr("198.51.100.2")

	cert, parsed := newTestCert(t, host)
	goodPort := startTLSServer(t, cert)
	pool := x509.NewCertPool()
	pool.AddCert(parsed)

	var std net.Dialer
	failDial := false
	fwd := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if failDial {
			return nil, errors.New("network unreachable")
		}
		return std.DialContext(ctx, network, "127.0.0.1:"+goodPort)
	}

	dnsDown := false
	r := &Resolver{
		UseLastGood: true,
		Logf:        t.Logf,
		LookupIPForTest: func(ctx context.Context, h string) ([]netip.Addr, error) {
			if dnsDown {
				return nil, errors.New("dns down")
			}
			return []netip.Addr{goodIP}, nil
		},
	}

	td := TLSDialer(fwd, r, &tls.Config{RootCAs: pool})
	c, err := td(t.Context(), "tcp", host+":443")
	if err != nil {
		t.Fatalf("initial TLSDialer: %v", err)
	}
	c.Close()

	// Later transient dial failure + DNS outage must still keep goodIP
	// available for UseLastGood.
	failDial = true
	dnsDown = true
	if c, err := td(t.Context(), "tcp", host+":443"); err == nil {
		c.Close()
		t.Fatal("dial during outage succeeded; want error")
	}
	ip, _, _, err := r.LookupIP(t.Context(), host)
	if err != nil || ip != goodIP {
		t.Fatalf("LookupIP with UseLastGood = (%v, %v); want (%v, nil)", ip, err, goodIP)
	}
}

func TestExpireAllPreservesLastGood(t *testing.T) {
	const host = "ctrl.example.com"
	ip1 := netip.MustParseAddr("198.51.100.1")
	ip2 := netip.MustParseAddr("198.51.100.2")

	lookups := 0
	var nextIPs []netip.Addr
	var nextErr error
	r := &Resolver{
		UseLastGood: true,
		LookupIPForTest: func(ctx context.Context, h string) ([]netip.Addr, error) {
			lookups++
			return nextIPs, nextErr
		},
	}

	nextIPs = []netip.Addr{ip1}
	ip, _, _, err := r.LookupIP(t.Context(), host)
	if err != nil || ip != ip1 {
		t.Fatalf("first LookupIP = (%v, %v); want (%v, nil)", ip, err, ip1)
	}

	// ExpireAll forces revalidation, while preserving ip1 as UseLastGood if DNS is down.
	r.ExpireAll()
	nextErr = errors.New("dns down")
	ip, _, _, err = r.LookupIP(t.Context(), host)
	if err != nil || ip != ip1 {
		t.Fatalf("LookupIP after ExpireAll with DNS down = (%v, %v); want (%v, nil)", ip, err, ip1)
	}
	if lookups != 2 {
		t.Fatalf("lookups = %d; want 2", lookups)
	}

	// Once DNS is back, ExpireAll allows the new IP to be picked up.
	r.ExpireAll()
	nextErr = nil
	nextIPs = []netip.Addr{ip2}
	ip, _, _, err = r.LookupIP(t.Context(), host)
	if err != nil || ip != ip2 {
		t.Fatalf("LookupIP after ExpireAll with DNS back = (%v, %v); want (%v, nil)", ip, err, ip2)
	}
}

func TestUncacheableSinkholeIPsNotCached(t *testing.T) {
	cases := []struct {
		name      string
		ip        string
		wantCache bool
	}{
		{"unspecified-v4", "0.0.0.0", false},
		{"unspecified-v6", "::", false},
		{"multicast-v4", "224.0.0.1", false},
		{"private-rfc1918", "192.168.1.1", false},
		{"loopback-v4", "127.0.0.1", true},
		{"loopback-v6", "::1", true},
		{"linklocal-v4", "169.254.1.1", true},
		{"linklocal-v6", "fe80::1", true},
		{"cgnat", "100.64.0.1", true},
		{"public-v4", "198.51.100.10", true},
		{"public-v6", "2001:db8::1", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.ip)
			lookups := 0
			r := &Resolver{
				LookupIPForTest: func(ctx context.Context, host string) ([]netip.Addr, error) {
					lookups++
					return []netip.Addr{addr}, nil
				},
			}
			if _, _, _, err := r.LookupIP(t.Context(), "ctrl.example.com"); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := r.LookupIP(t.Context(), "ctrl.example.com"); err != nil {
				t.Fatal(err)
			}
			wantLookups := 2
			if tc.wantCache {
				wantLookups = 1
			}
			if lookups != wantLookups {
				t.Errorf("lookups for %s = %d; want %d", tc.ip, lookups, wantLookups)
			}
		})
	}
}

func TestUnverifiedTTLClampedUntilMarkVerified(t *testing.T) {
	const host = "ctrl.example.com"
	ip := netip.MustParseAddr("198.51.100.10")
	r := &Resolver{
		TTL: 10 * time.Minute,
		LookupIPForTest: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return []netip.Addr{ip}, nil
		},
	}
	if _, _, _, err := r.LookupIP(t.Context(), host); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	unverifiedExp := r.ipCache[host].expires
	r.mu.Unlock()
	if rem := time.Until(unverifiedExp); rem > unverifiedTTL+time.Second {
		t.Fatalf("unverified remaining TTL = %v; want <= %v", rem, unverifiedTTL)
	}

	r.MarkVerified(host)
	r.mu.Lock()
	verifiedExp := r.ipCache[host].expires
	verified := r.ipCache[host].dialSucceeded
	r.mu.Unlock()
	if !verified {
		t.Fatal("dialSucceeded = false after MarkVerified; want true")
	}
	if rem := time.Until(verifiedExp); rem < 9*time.Minute {
		t.Fatalf("verified remaining TTL = %v; want ~10m", rem)
	}
}

func TestTLSDialerInsecureCertNotPromotedToVerified(t *testing.T) {
	const host = "ctrl.example.com"
	portalIP := netip.MustParseAddr("198.51.100.55")
	cert, _ := newTestCert(t, "portal.example.com")
	portalPort := startTLSServer(t, cert)

	var std net.Dialer
	fwd := func(ctx context.Context, network, addr string) (net.Conn, error) {
		return std.DialContext(ctx, network, "127.0.0.1:"+portalPort)
	}

	dnsDown := false
	r := &Resolver{
		UseLastGood: true,
		LookupIPForTest: func(ctx context.Context, h string) ([]netip.Addr, error) {
			if dnsDown {
				return nil, errors.New("dns down")
			}
			return []netip.Addr{portalIP}, nil
		},
	}

	// Simulate controlhttp's InsecureSkipVerify config against a captive portal's
	// self-signed cert: TLS handshake succeeds, but the cert is invalid for host,
	// so the entry must NOT be marked verified.
	td := TLSDialer(fwd, r, &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection:   func(tls.ConnectionState) error { return nil },
	})
	c, err := td(t.Context(), "tcp", host+":443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	// When the higher layer rejects the HTTP/Noise response and calls Invalidate,
	// the unverified portal IP must be deleted (not kept for UseLastGood).
	r.Invalidate(host)
	dnsDown = true
	if _, _, _, err := r.LookupIP(t.Context(), host); err == nil {
		t.Fatal("LookupIP returned unverified portal IP from UseLastGood after Invalidate; want error")
	}
}
