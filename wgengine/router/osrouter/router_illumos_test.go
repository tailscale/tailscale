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

func TestIllumosRouteArgs(t *testing.T) {
	gw4 := netip.MustParseAddr("100.64.0.1")
	gw6 := netip.MustParseAddr("fd7a:115c:a1e0::1")

	tests := []struct {
		op     string
		prefix string
		gw     netip.Addr
		want   []string
	}{
		{
			op:     "add",
			prefix: "100.64.0.0/10",
			gw:     gw4,
			want:   []string{"/usr/sbin/route", "-n", "add", "-net", "100.64.0.0/10", "100.64.0.1", "-interface"},
		},
		{
			op:     "delete",
			prefix: "100.100.100.100/32",
			gw:     gw4,
			want:   []string{"/usr/sbin/route", "-n", "delete", "-host", "100.100.100.100", "100.64.0.1", "-interface"},
		},
		{
			op:     "add",
			prefix: "fd7a:115c:a1e0::/48",
			gw:     gw6,
			want:   []string{"/usr/sbin/route", "-n", "add", "-inet6", "fd7a:115c:a1e0::/48", "fd7a:115c:a1e0::1", "-interface"},
		},
		{
			op:     "delete",
			prefix: "fd7a:115c:a1e0::53/128",
			gw:     gw6,
			want:   []string{"/usr/sbin/route", "-n", "delete", "-inet6", "-host", "fd7a:115c:a1e0::53", "fd7a:115c:a1e0::1", "-interface"},
		},
		{
			op:     "add",
			prefix: "::/0",
			gw:     gw6,
			want:   []string{"/usr/sbin/route", "-n", "add", "-inet6", "default", "fd7a:115c:a1e0::1", "-interface"},
		},
	}
	for _, tc := range tests {
		got := illumosRouteArgs(tc.op, netip.MustParsePrefix(tc.prefix), tc.gw)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("illumosRouteArgs(%q, %s) = %q, want %q", tc.op, tc.prefix, got, tc.want)
		}
	}
}

func TestIllumosRouterLive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root on illumos")
	}
	if _, err := os.Stat("/dev/tun"); err != nil {
		t.Skipf("/dev/tun not available: %v", err)
	}

	dev, name, err := tstun.New(t.Logf, "tun")
	if err != nil {
		t.Fatalf("tstun.New: %v", err)
	}

	if !interfaceInUse(name) {
		dev.Close()
		t.Fatalf("interfaceInUse(%q) = false while open, want true", name)
	}

	r, err := router.New(t.Logf, dev, nil, nil, nil)
	if err != nil {
		dev.Close()
		t.Fatalf("router.New: %v", err)
	}
	if err := r.Up(); err != nil {
		dev.Close()
		t.Fatalf("router.Up: %v", err)
	}

	if err := r.Set(&router.Config{}); err != nil {
		dev.Close()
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
		dev.Close()
		t.Fatalf("router.Set(cfg): %v", err)
	}
	if err := r.Set(cfg); err != nil {
		dev.Close()
		t.Fatalf("router.Set(cfg) repeat: %v", err)
	}

	// Update addresses and routes.
	cfg2 := &router.Config{
		LocalAddrs: []netip.Prefix{
			netip.MustParsePrefix("100.64.251.2/32"),
			netip.MustParsePrefix("fd7a:115c:a1e0::fb02/128"),
		},
		Routes: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("192.168.251.0/24"),
			netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
		},
	}
	if err := r.Set(cfg2); err != nil {
		dev.Close()
		t.Fatalf("router.Set(cfg2): %v", err)
	}

	if err := r.Close(); err != nil {
		dev.Close()
		t.Fatalf("router.Close: %v", err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("dev.Close: %v", err)
	}
	if interfaceInUse(name) {
		t.Errorf("interfaceInUse(%q) = true after Close, want false", name)
	}
}
