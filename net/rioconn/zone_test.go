// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn

import (
	"net"
	"testing"
	"time"
)

func TestZoneCache(t *testing.T) {
	ift, err := net.Interfaces()
	if err != nil {
		t.Fatalf("net.Interfaces: %v", err)
	}
	if len(ift) == 0 {
		t.Skip("no network interfaces")
	}

	var zc zoneCache
	for _, ifi := range ift {
		if got, ok := zc.index(ifi.Name); !ok || got != uint32(ifi.Index) {
			t.Errorf("index(%q) = (%d, %v); want (%d, true)", ifi.Name, got, ok, ifi.Index)
		}
		if got, ok := zc.name(uint32(ifi.Index)); !ok || got != ifi.Name {
			t.Errorf("name(%d) = (%q, %v); want (%q, true)", ifi.Index, got, ok, ifi.Name)
		}
	}
	if got, ok := zc.index("nonexistent-interface-name"); ok {
		t.Errorf("index of a nonexistent interface = (%d, true); want false", got)
	}
	if got, ok := zc.name(0xDEADBEEF); ok {
		t.Errorf("name of a nonexistent interface = (%q, true); want false", got)
	}
}

func TestZoneCacheRefresh(t *testing.T) {
	var zc zoneCache
	zc.refresh(zoneCacheTTL)
	fetched := zc.lastFetched
	if fetched.IsZero() {
		t.Fatal("the cache was not populated")
	}

	// A fresh cache is not refreshed, whether or not the lookup hits...
	zc.index("nonexistent-interface-name")
	zc.name(0xDEADBEEF)
	if !zc.lastFetched.Equal(fetched) {
		t.Error("a fresh cache was refreshed")
	}

	// ...but a miss refreshes one that is older than [zoneCacheMinRefresh]...
	fetched = fetched.Add(-2 * zoneCacheMinRefresh)
	zc.lastFetched = fetched
	if _, ok := zc.name(1); ok && !zc.lastFetched.Equal(fetched) {
		t.Error("a lookup that hit refreshed the cache")
	}
	zc.name(0xDEADBEEF)
	if zc.lastFetched.Equal(fetched) {
		t.Error("a lookup that missed did not refresh the cache")
	}

	// ...and any lookup refreshes one that is older than [zoneCacheTTL].
	fetched = time.Now().Add(-2 * zoneCacheTTL)
	zc.lastFetched = fetched
	zc.refresh(zoneCacheTTL)
	if zc.lastFetched.Equal(fetched) {
		t.Error("a stale cache was not refreshed")
	}
}

func TestZoneFromInterfaceIndex(t *testing.T) {
	iface := firstInterface(t)
	if got := zoneFromInterfaceIndex(uint32(iface.Index)); got != iface.Name {
		t.Errorf("zoneFromInterfaceIndex(%d) = %q; want %q", iface.Index, got, iface.Name)
	}
	if got, want := zoneFromInterfaceIndex(0xDEADBEEF), "3735928559"; got != want {
		t.Errorf("zoneFromInterfaceIndex(0xDEADBEEF) = %q; want %q", got, want)
	}
}
