// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin || freebsd

package osrouter

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/net/netmon"
	"tailscale.com/net/routetable"
	"tailscale.com/net/tsaddr"
	"tailscale.com/wgengine/router"
)

func TestBSDRouterRestoresMissingRoute(t *testing.T) {
	dir := t.TempDir()
	routeFile := filepath.Join(dir, "cgnat")
	t.Setenv("PATH", dir)
	t.Setenv("TEST_ROUTE_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "route"), []byte(`#!/bin/sh
if [ "$3" != add ] || [ "$7" != utun42 ]; then
	echo "unexpected route command: $*" >&2
	exit 1
fi
case "$5" in
	100.64.0.0/10) route_file="$TEST_ROUTE_DIR/cgnat" ;;
	2001:db8::1/128) route_file="$TEST_ROUTE_DIR/ipv6" ;;
	*) echo "unexpected route: $*" >&2; exit 1 ;;
esac
if [ -f "$route_file" ]; then
	echo "route: writing to routing socket: File exists" >&2
	exit 1
fi
> "$route_file"
`), 0700); err != nil {
		t.Fatal(err)
	}

	cgnat := tsaddr.CGNATRange()
	v6Host := netip.MustParsePrefix("2001:db8::1/128")
	cfg := &router.Config{
		LocalAddrs: mustCIDRs("100.64.0.1/32"),
		Routes:     []netip.Prefix{cgnat, v6Host},
	}
	var snapshotErr error
	r := &userspaceBSDRouter{
		logf:    t.Logf,
		tunname: "utun42",
		local:   cfg.LocalAddrs,
		getRoutes: func(int) ([]routetable.RouteEntry, error) {
			if snapshotErr != nil {
				return nil, snapshotErr
			}
			// A route to the same network on a different interface doesn't
			// count as the route through the tunnel.
			entries := []routetable.RouteEntry{
				{Dst: routetable.RouteDestination{Prefix: cgnat}, Interface: "en0"},
			}
			for _, route := range []struct {
				prefix netip.Prefix
				file   string
			}{
				{cgnat, routeFile},
				{v6Host, filepath.Join(dir, "ipv6")},
			} {
				if _, err := os.Stat(route.file); err == nil {
					entries = append(entries, routetable.RouteEntry{
						Dst:       routetable.RouteDestination{Prefix: route.prefix},
						Interface: "utun42",
					})
				} else if !os.IsNotExist(err) {
					return nil, err
				}
			}
			return entries, nil
		},
	}
	if err := r.Set(cfg); err != nil {
		t.Fatalf("initial Set: %v", err)
	}
	if err := r.Set(cfg); err != nil {
		t.Fatalf("Set with healthy routes: %v", err)
	}
	snapshotErr = errors.New("route snapshot unavailable")
	if err := r.Set(cfg); err != nil {
		t.Fatalf("Set with unavailable snapshot: %v", err)
	}
	snapshotErr = nil

	// Simulate another process removing the route without altering the config.
	if err := os.Remove(routeFile); err != nil {
		t.Fatal(err)
	}
	if err := r.Set(cfg); err != nil {
		t.Fatalf("second Set: %v", err)
	}
	if _, err := os.Stat(routeFile); err != nil {
		t.Fatalf("Set with unchanged config did not restore the route: %v", err)
	}
	if err := os.Remove(routeFile); err != nil {
		t.Fatal(err)
	}
	r.onLinkChange(&netmon.ChangeDelta{})
	if _, err := os.Stat(routeFile); err != nil {
		t.Fatalf("link change did not restore the route: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(routeFile); err != nil {
		t.Fatal(err)
	}
	// A callback already queued by netmon can still run after Close.
	r.onLinkChange(&netmon.ChangeDelta{})
	if _, err := os.Stat(routeFile); !os.IsNotExist(err) {
		t.Fatalf("route file after callback on closed router: stat error = %v, want not exist", err)
	}
}
