// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_resolved

package dns

import (
	"context"
	"net/netip"
	"testing"

	"github.com/godbus/dbus/v5"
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

// fakeResolvedObject is a dbus.BusObject that records the arguments of
// SetLinkDefaultRoute calls and succeeds on every call.
type fakeResolvedObject struct {
	dbus.BusObject
	defaultRoute []bool
}

func (f *fakeResolvedObject) CallWithContext(ctx context.Context, method string, flags dbus.Flags, args ...any) *dbus.Call {
	if method == dbusResolvedInterface+".SetLinkDefaultRoute" {
		f.defaultRoute = append(f.defaultRoute, args[1].(bool))
	}
	return &dbus.Call{}
}

func TestResolvedSetLinkDefaultRoute(t *testing.T) {
	tests := []struct {
		name   string
		config OSConfig
		want   bool
	}{
		{
			name:   "empty-config",
			config: OSConfig{},
			want:   false,
		},
		{
			name: "nameservers-no-match-domains",
			config: OSConfig{
				Nameservers: []netip.Addr{netip.MustParseAddr("100.100.100.100")},
			},
			want: true,
		},
		{
			name: "nameservers-with-match-domains",
			config: OSConfig{
				Nameservers:  []netip.Addr{netip.MustParseAddr("100.100.100.100")},
				MatchDomains: []dnsname.FQDN{"ts.net."},
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &resolvedManager{logf: t.Logf, ifidx: 1}
			f := &fakeResolvedObject{}
			if err := m.setConfigOverDBus(context.Background(), f, tt.config); err != nil {
				t.Fatal(err)
			}
			if len(f.defaultRoute) != 1 || f.defaultRoute[0] != tt.want {
				t.Errorf("SetLinkDefaultRoute calls = %v, want [%v]", f.defaultRoute, tt.want)
			}
		})
	}
}
