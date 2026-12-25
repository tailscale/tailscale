// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/dns"
	"tailscale.com/net/tsdial"
)

type hostBaseConfigFunc func() (dns.OSConfig, error)

func (f hostBaseConfigFunc) GetBaseConfig() (dns.OSConfig, error) { return f() }
func (hostBaseConfigFunc) SetDNS(dns.OSConfig) error              { return nil }
func (hostBaseConfigFunc) SupportsSplitDNS() bool                 { return false }
func (hostBaseConfigFunc) Close() error                           { return nil }

func waitBaseDiscovery(t *testing.T, h *hostNetwork) {
	t.Helper()
	h.baseDNSCache.mu.Lock()
	pending, done := h.baseDNSCache.pending, h.baseDNSCache.done
	h.baseDNSCache.mu.Unlock()
	if pending {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("DNS discovery did not settle")
		}
	}
}

func TestHostBaseDNSCache(t *testing.T) {
	var now atomic.Int64
	start := time.Now().UnixNano()
	now.Store(start)
	var calls atomic.Int32
	old, next := netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("198.51.100.53")
	config := &transportDNSConfigurator{config: dns.OSConfig{Nameservers: []netip.Addr{old}}}
	h := &hostNetwork{}
	h.baseDNSCache.now = func() time.Time { return time.Unix(0, now.Load()) }
	h.transportDNS.Store(&hostTransportDNSConfig{configurator: hostBaseConfigFunc(func() (dns.OSConfig, error) { calls.Add(1); return config.GetBaseConfig() })})
	expect := func(want netip.Addr) {
		t.Helper()
		servers, err := h.baseDNSServers(t.Context())
		if want.IsValid() {
			if err != nil || len(servers) != 1 || servers[0].Addr() != want {
				t.Fatal("DNS cache", servers, err)
			}
		} else if err == nil || len(servers) != 0 {
			t.Fatal("invalidated DNS cache was reused", servers, err)
		}
	}
	expect(old)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			servers, err := h.baseDNSServers(t.Context())
			if err != nil || len(servers) != 1 || servers[0].Addr() != old {
				t.Error(servers, err)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("hot DNS lookups repeated native discovery", calls.Load())
	}
	config.set(dns.OSConfig{}, errors.New("temporary discovery outage"))
	now.Add(int64(2 * time.Second))
	expect(old)
	waitBaseDiscovery(t, h)
	expect(old)
	now.Store(start + int64(4900*time.Millisecond))
	expect(old)
	waitBaseDiscovery(t, h)
	now.Store(start + int64(5100*time.Millisecond))
	expect(netip.Addr{}) // a negative retry TTL cannot extend the stale bound
	now.Add(int64(6 * time.Second))
	expect(netip.Addr{}) // transient failures never extend last-good lifetime
	config.set(dns.OSConfig{Nameservers: []netip.Addr{next}}, nil)
	h.baseDNSEpoch.Add(1)
	expect(next)
	// An explicit empty configuration clears last-good state after refresh.
	config.set(dns.OSConfig{}, nil)
	now.Add(int64(2 * time.Second))
	_, _ = h.baseDNSServers(t.Context())
	waitBaseDiscovery(t, h)
	expect(netip.Addr{})
	config.set(dns.OSConfig{Nameservers: []netip.Addr{next}}, nil)
	h.baseDNSEpoch.Add(1)
	expect(next)
	config.set(dns.OSConfig{}, errors.New("new network discovery outage"))
	h.baseDNSEpoch.Add(1)
	expect(netip.Addr{}) // never send the new network questions to an old resolver
}

func TestHostBaseDNSDiscoveryBounded(t *testing.T) {
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	h := &hostNetwork{}
	h.transportDNS.Store(&hostTransportDNSConfig{configurator: hostBaseConfigFunc(func() (dns.OSConfig, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return dns.OSConfig{Nameservers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}, nil
	})})
	probe := func() {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		if servers, err := h.baseDNSServers(ctx); !errors.Is(err, context.DeadlineExceeded) || len(servers) != 0 {
			t.Error("native discovery ignored caller deadline", servers, err)
		}
	}
	probe()
	<-entered
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(probe)
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("blocked discovery spawned per-query workers", calls.Load())
	}
	once.Do(func() { close(release) })
	waitBaseDiscovery(t, h)
	if servers, err := h.baseDNSServers(t.Context()); err != nil || len(servers) != 1 {
		t.Fatal("discovery did not recover", servers, err)
	}
}

func TestHostBaseDNSDiscardLateEpoch(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	var calls atomic.Int32
	h := &hostNetwork{}
	h.transportDNS.Store(&hostTransportDNSConfig{configurator: hostBaseConfigFunc(func() (dns.OSConfig, error) {
		ip := netip.MustParseAddr("198.51.100.53")
		if calls.Add(1) == 1 {
			<-release
			ip = netip.MustParseAddr("192.0.2.53")
		}
		return dns.OSConfig{Nameservers: []netip.Addr{ip}}, nil
	})})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := h.baseDNSServers(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("fixture did not block", err)
	}
	h.baseDNSEpoch.Add(1)
	once.Do(func() { close(release) })
	ctx, cancel = context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	servers, err := h.baseDNSServers(ctx)
	if err != nil || len(servers) != 1 || servers[0].Addr() != netip.MustParseAddr("198.51.100.53") {
		t.Fatal("late former-network DNS populated new epoch", servers, err)
	}
	if calls.Load() != 2 {
		t.Fatal("new epoch did not perform fresh discovery", calls.Load())
	}
}

func TestHostBaseDNSRejectsRecursiveAppFallback(t *testing.T) {
	var dials atomic.Int32
	dialer := &tsdial.Dialer{}
	defer dialer.Close()
	dialer.SetSystemDialer(func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("unexpected dial")
	})
	h := &hostNetwork{primary: &Server{dialer: dialer}, base: dns.OSConfig{Nameservers: []netip.Addr{netip.MustParseAddr("127.0.0.3")}}}
	if _, err := h.queryBaseDNS(t.Context(), mustDNSQuery(t, "private.example."), "udp"); !errors.Is(err, errHostInvalidBaseDNS) {
		t.Error("recursive application fallback was not rejected", err)
	}
	if dials.Load() != 0 {
		t.Fatal("recursive application fallback reached its own stub")
	}
}

func TestHostBaseDNSResolvedDoesNotReuseStalePolicy(t *testing.T) {
	var now atomic.Int64
	now.Store(time.Now().UnixNano())
	config := &transportDNSConfigurator{config: dns.OSConfig{
		Nameservers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
	}}
	h := &hostNetwork{}
	h.baseDNSCache.now = func() time.Time { return time.Unix(0, now.Load()) }
	h.transportDNS.Store(&hostTransportDNSConfig{underlay: config.GetBaseConfig})
	if servers, err := h.baseDNSServers(t.Context()); err != nil || len(servers) != 1 {
		t.Fatalf("initial plaintext DNS: %v, %v", servers, err)
	}
	// A discovery failure after the cache TTL must not authorize plaintext DNS.
	// Neither a policy rejection nor an unreadable policy can use stale servers.
	discoveryErr := errors.New("DNS policy temporarily unreadable")
	for _, wantErr := range []error{discoveryErr, dns.ErrGetBaseConfigNotSupported} {
		config.set(dns.OSConfig{}, wantErr)
		now.Add(int64(2 * time.Second))
		if servers, err := h.baseDNSServers(t.Context()); !errors.Is(err, wantErr) || len(servers) != 0 {
			t.Fatalf("got stale DNS or wrong error: %v, %v; want %v", servers, err, wantErr)
		}
	}
}
