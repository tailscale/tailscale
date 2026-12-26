// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package osrouter

import (
	"net/netip"
	"os"
	"reflect"
	"testing"

	"tailscale.com/net/tstun"
	"tailscale.com/wgengine/router"
)

func TestAIXRouteArgs(t *testing.T) {
	gw4 := netip.MustParseAddr("100.64.0.1")
	gw6 := netip.MustParseAddr("fd7a:115c:a1e0::1")

	addTests := []struct {
		prefix string
		gw     netip.Addr
		want   []string
	}{
		{
			prefix: "100.64.0.0/10",
			gw:     gw4,
			want:   []string{"/usr/sbin/route", "-q", "-n", "add", "-net", "100.64.0.0/10", "-interface", "100.64.0.1"},
		},
		{
			prefix: "100.100.100.100/32",
			gw:     gw4,
			want:   []string{"/usr/sbin/route", "-q", "-n", "add", "-host", "100.100.100.100", "-interface", "100.64.0.1"},
		},
		{
			prefix: "fd7a:115c:a1e0::/48",
			gw:     gw6,
			want:   []string{"/usr/sbin/route", "-q", "-n", "add", "-inet6", "-net", "fd7a:115c:a1e0::/48", "-cloning", "-interface", "fd7a:115c:a1e0::1"},
		},
		{
			prefix: "fd7a:115c:a1e0::53/128",
			gw:     gw6,
			want:   []string{"/usr/sbin/route", "-q", "-n", "add", "-inet6", "-host", "fd7a:115c:a1e0::53", "-cloning", "-interface", "fd7a:115c:a1e0::1"},
		},
		{
			prefix: "::/0",
			gw:     gw6,
			want:   []string{"/usr/sbin/route", "-q", "-n", "add", "-inet6", "default", "-cloning", "-interface", "fd7a:115c:a1e0::1"},
		},
	}
	for _, tc := range addTests {
		got := aixRouteAddArgs(netip.MustParsePrefix(tc.prefix), tc.gw)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("aixRouteAddArgs(%s) = %q, want %q", tc.prefix, got, tc.want)
		}
	}

	delTests := []struct {
		prefix string
		want   []string
	}{
		{
			prefix: "100.64.0.0/10",
			want:   []string{"/usr/sbin/route", "-q", "-n", "delete", "-net", "100.64.0.0/10", "-if", "tap0"},
		},
		{
			prefix: "100.100.100.100/32",
			want:   []string{"/usr/sbin/route", "-q", "-n", "delete", "-host", "100.100.100.100", "-if", "tap0"},
		},
		{
			prefix: "fd7a:115c:a1e0::/48",
			want:   []string{"/usr/sbin/route", "-q", "-n", "delete", "-inet6", "-net", "fd7a:115c:a1e0::/48", "-if", "tap0"},
		},
		{
			prefix: "fd7a:115c:a1e0::53/128",
			want:   []string{"/usr/sbin/route", "-q", "-n", "delete", "-inet6", "-host", "fd7a:115c:a1e0::53", "-if", "tap0"},
		},
		{
			prefix: "::/0",
			want:   []string{"/usr/sbin/route", "-q", "-n", "delete", "-inet6", "default", "-if", "tap0"},
		},
	}
	for _, tc := range delTests {
		got := aixRouteDelArgs(netip.MustParsePrefix(tc.prefix), "tap0")
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("aixRouteDelArgs(%s) = %q, want %q", tc.prefix, got, tc.want)
		}
	}
}

func TestAIXRouterLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root on AIX")
	}

	dev, name, err := tstun.New(t.Logf, "tap")
	if err != nil {
		t.Fatalf("tstun.New: %v", err)
	}
	defer dev.Close()

	if !interfaceInUse(name) {
		t.Errorf("interfaceInUse(%q) = false while device is open, want true", name)
	}

	r, err := router.New(t.Logf, dev, nil, nil, nil)
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}
	if err := r.Up(); err != nil {
		t.Fatalf("router.Up: %v", err)
	}

	// Empty Set should succeed.
	if err := r.Set(&router.Config{}); err != nil {
		t.Fatalf("router.Set(empty): %v", err)
	}

	cfg := &router.Config{
		LocalAddrs: []netip.Prefix{
			netip.MustParsePrefix("100.64.251.1/32"),
			netip.MustParsePrefix("fd7a:115c:a1e0::fb01/128"),
		},
		Routes: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("100.100.100.100/32"),
			netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
			netip.MustParsePrefix("fd7a:115c:a1e0::53/128"),
		},
	}
	if err := r.Set(cfg); err != nil {
		t.Fatalf("router.Set(cfg): %v", err)
	}
	// Repeating the same config should be a no-op.
	if err := r.Set(cfg); err != nil {
		t.Fatalf("router.Set(cfg) second time: %v", err)
	}

	// Updating routes (removing one, adding another).
	cfg2 := &router.Config{
		LocalAddrs: cfg.LocalAddrs,
		Routes: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("192.168.251.0/24"),
			netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
		},
	}
	if err := r.Set(cfg2); err != nil {
		t.Fatalf("router.Set(cfg2): %v", err)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("router.Close: %v", err)
	}
}
