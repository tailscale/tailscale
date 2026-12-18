// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_resolved

package dns

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
	"tailscale.com/net/tsaddr"
	"tailscale.com/util/dnsname"
)

func TestResolvedManagerNameOwnerChangedSignal(t *testing.T) {
	m := &resolvedManager{logf: t.Logf}
	tests := []struct {
		name   string
		signal *dbus.Signal
		want   bool
	}{
		{
			name: "nil-signal",
		},
		{
			name:   "empty-body",
			signal: nameOwnerChangedSignal(),
		},
		{
			name:   "short-body",
			signal: nameOwnerChangedSignal(dbusResolvedObject, "previous owner"),
		},
		{
			name:   "long-body",
			signal: nameOwnerChangedSignal(dbusResolvedObject, "previous owner", "new owner", "extra"),
		},
		{
			name:   "wrong-new-owner-type",
			signal: nameOwnerChangedSignal(dbusResolvedObject, "previous owner", 123),
		},
		{
			name: "wrong-signal-path",
			signal: &dbus.Signal{
				Path: "/wrong/path",
				Name: dbusInterface + "." + dbusOwnerSignal,
				Body: []any{dbusResolvedObject, "previous owner", "new owner"},
			},
		},
		{
			name:   "wrong-bus-name",
			signal: nameOwnerChangedSignal("org.example.service", "previous owner", "new owner"),
		},
		{
			name:   "resolved-stopped",
			signal: nameOwnerChangedSignal(dbusResolvedObject, "previous owner", ""),
		},
		{
			name:   "resolved-restarted",
			signal: nameOwnerChangedSignal(dbusResolvedObject, "previous owner", "new owner"),
			want:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := m.isResolvedRestartSignal(tt.signal); got != tt.want {
				t.Errorf("isResolvedRestartSignal() = %v, want %v", got, tt.want)
			}
		})
	}
}

func nameOwnerChangedSignal(body ...any) *dbus.Signal {
	return &dbus.Signal{
		Path: dbusPath,
		Name: dbusInterface + "." + dbusOwnerSignal,
		Body: body,
	}
}

func TestParseResolvedDNS(t *testing.T) {
	const tsIfIdx = 7

	ip4 := func(s string) []byte { return netip.MustParseAddr(s).AsSlice() }
	ip6 := func(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

	ifNames := map[int]string{
		2: "eth0",
		3: "wlan0",
	}
	ifNameByIndex := func(idx int) (string, error) {
		name, ok := ifNames[idx]
		if !ok {
			return "", errors.New("no such interface")
		}
		return name, nil
	}

	// D-Bus Properties.Get returns a(iiay) as [][]any.
	raw := [][]any{
		{int32(0), int32(unix.AF_INET), ip4("1.1.1.1")},                           // global
		{int32(tsIfIdx), int32(unix.AF_INET), ip4("192.168.1.53")},                // tailscale link: skip
		{int32(2), int32(unix.AF_INET), tsaddr.TailscaleServiceIP().AsSlice()},    // quad-100 v4: skip
		{int32(2), int32(unix.AF_INET6), tsaddr.TailscaleServiceIPv6().AsSlice()}, // quad-100 v6: skip
		{int32(2), int32(unix.AF_INET), ip4("127.0.0.53")},                        // resolved stub: skip
		{int32(2), int32(unix.AF_INET), ip4("127.0.0.54")},                        // resolved stub: skip
		{int32(2), int32(unix.AF_INET), ip4("192.168.1.1")},                       // eth0 v4
		{int32(2), int32(unix.AF_INET6), ip6("2001:4860:4860::8888")},             // eth0 v6
		{int32(3), int32(unix.AF_INET), ip4("192.168.1.1")},                       // duplicate: skip
		{int32(3), int32(unix.AF_UNSPEC), ip4("8.8.8.8")},                         // unknown family: skip
		{int32(0), int32(unix.AF_INET6), ip6("fe80::1")},                          // link-local without ifindex: skip
		{int32(99), int32(unix.AF_INET6), ip6("fe80::1")},                         // link-local unknown ifindex: skip
		{int32(2), int32(unix.AF_INET6), ip6("fe80::1")},                          // link-local on eth0: zone eth0
		{int32(2), int32(unix.AF_INET6), ip6("fe80::1")},                          // duplicate link-local on eth0: skip
		{int32(3), int32(unix.AF_INET6), ip6("fe80::1")},                          // link-local on wlan0: zone wlan0
	}
	v := dbus.MakeVariant(raw)

	got, err := parseResolvedDNS(v.Value(), tsIfIdx, ifNameByIndex)
	if err != nil {
		t.Fatalf("parseResolvedDNS: %v", err)
	}
	want := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("192.168.1.1"),
		netip.MustParseAddr("2001:4860:4860::8888"),
		netip.MustParseAddr("fe80::1%eth0"),
		netip.MustParseAddr("fe80::1%wlan0"),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseResolvedDomains(t *testing.T) {
	const tsIfIdx = 7

	raw := [][]any{
		{int32(tsIfIdx), "corp.ts.net", false}, // tailscale link: skip
		{int32(2), "internal.example", true},   // routing-only: skip
		{int32(2), "lan.example", false},       // search domain
		{int32(3), "lan.example.", false},      // duplicate: skip
		{int32(0), "corp.example", false},      // global search domain
	}
	v := dbus.MakeVariant(raw)

	got, err := parseResolvedDomains(v.Value(), tsIfIdx)
	if err != nil {
		t.Fatalf("parseResolvedDomains: %v", err)
	}
	want := []dnsname.FQDN{"lan.example.", "corp.example."}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
