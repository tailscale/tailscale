// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipn

import (
	"encoding/json"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"testing"

	"tailscale.com/feature/buildfeatures"
)

func TestParseSubnetMapping(t *testing.T) {
	for _, s := range []string{
		"192.168.23.0/24=192.168.0.0/24",
		"172.16.1.128/25=10.22.1.0/25",
		"10.2.0.8/30=192.168.0.4/30",
	} {
		m, err := ParseSubnetMapping(s)
		if err != nil || m.String() != s {
			t.Errorf("ParseSubnetMapping(%q) = %v, %v", s, m, err)
		}
	}
	for _, s := range []string{
		"", "192.168.23.0/24", "192.168.23.0/24=", "=192.168.0.0/24",
		"192.168.23.0/24=192.168.0.0/24=10.1.0.0/24",
		"192.168.23.1/24=192.168.0.0/24", "192.168.23.0/24=192.168.0.1/24",
		"192.168.23.0/24=192.168.23.0/24", "192.168.23.0/24=192.168.0.0/26",
		"10.0.0.0/7=172.16.0.0/7", "192.168.0.0/15=10.0.0.0/15",
		"10.0.0.2/31=192.168.0.2/31", "10.0.0.2/32=192.168.0.2/32",
		"127.0.0.0/24=192.168.0.0/24", "100.64.0.0/24=10.0.0.0/24",
		"fd00::/24=fd01::/24", "::ffff:192.168.1.0/120=::ffff:192.168.0.0/120",
	} {
		if m, err := ParseSubnetMapping(s); err == nil {
			t.Errorf("ParseSubnetMapping(%q) accepted %v", s, m)
		}
	}
}

func TestValidateSubnetMappings(t *testing.T) {
	virtual := netip.MustParsePrefix("192.168.23.0/24")
	m := SubnetMapping{Virtual: virtual, Real: netip.MustParsePrefix("192.168.0.0/24")}
	tests := []struct {
		name     string
		mappings []SubnetMapping
		route    string
		noSNAT   bool
		wantErr  string
	}{
		{name: "off", noSNAT: true},
		{name: "one", mappings: []SubnetMapping{m}},
		{name: "two", mappings: []SubnetMapping{m, m}, wantErr: "only one"},
		{name: "invalid-typed", mappings: []SubnetMapping{{Virtual: virtual}}, wantErr: "RFC 1918"},
		{name: "source-preservation", mappings: []SubnetMapping{m}, noSNAT: true, wantErr: "source NAT"},
		{name: "equal", mappings: []SubnetMapping{m}, route: virtual.String(), wantErr: "overlaps"},
		{name: "broader", mappings: []SubnetMapping{m}, route: "192.168.0.0/16", wantErr: "overlaps"},
		{name: "narrower", mappings: []SubnetMapping{m}, route: "192.168.23.13/32", wantErr: "overlaps"},
		{name: "disjoint", mappings: []SubnetMapping{m}, route: "192.168.24.0/24"},
		{name: "exit", mappings: []SubnetMapping{m}, route: "0.0.0.0/0"},
		{name: "v6", mappings: []SubnetMapping{m}, route: "fd00::/64"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Prefs{SubnetMappings: tt.mappings, NoSNAT: tt.noSNAT}
			if tt.route != "" {
				p.AdvertiseRoutes = []netip.Prefix{netip.MustParsePrefix(tt.route)}
			}
			err := p.View().ValidateSubnetMappings()
			if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("ValidateSubnetMappings() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestSubnetMappingProfilePersistence(t *testing.T) {
	m, err := ParseSubnetMapping("192.168.23.0/24=192.168.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	p := &Prefs{AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}}
	p.ApplyEdits(&MaskedPrefs{Prefs: Prefs{SubnetMappings: []SubnetMapping{m}}, SubnetMappingsSet: true})
	p.ApplyEdits(&MaskedPrefs{Prefs: Prefs{Hostname: "router"}, HostnameSet: true})

	var roundTrip Prefs
	if err := PrefsFromBytes(p.ToBytes(), &roundTrip); err != nil {
		t.Fatal(err)
	}
	if !p.Equals(&roundTrip) || !slices.Equal(roundTrip.SubnetMappings, []SubnetMapping{m}) {
		t.Fatalf("mappings not preserved on reload: %v", roundTrip.SubnetMappings)
	}
	// Older readers see only the ordinary advertised routes in their known field.
	var legacy struct{ AdvertiseRoutes []netip.Prefix }
	if err := json.Unmarshal(p.ToBytes(), &legacy); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(legacy.AdvertiseRoutes, p.AdvertiseRoutes) || slices.Contains(legacy.AdvertiseRoutes, m.Virtual) {
		t.Fatalf("legacy route list: %v", legacy.AdvertiseRoutes)
	}
	clone := p.Clone()
	clone.SubnetMappings[0].Real = m.Virtual
	if p.Equals(clone) || p.View().SubnetMappings().At(0) != m {
		t.Fatal("cloning or comparing preferences lost mapping identity")
	}
	p.ApplyEdits(&MaskedPrefs{SubnetMappingsSet: true})
	if len(p.SubnetMappings) != 0 || !slices.Equal(p.AdvertiseRoutes, legacy.AdvertiseRoutes) {
		t.Fatalf("clearing the mapping changed the wrong fields: %v", p)
	}
}

func TestConfigSubnetMappings(t *testing.T) {
	var cfg ConfigVAlpha
	if err := json.Unmarshal([]byte(`{"subnetMappings":[{"virtual":"192.168.23.0/24","real":"192.168.0.0/24"}]}`), &cfg); err != nil {
		t.Fatal(err)
	}
	mp, err := cfg.ToPrefs()
	if runtime.GOOS == "linux" && buildfeatures.HasNetstack && buildfeatures.HasAdvertiseRoutes {
		if err != nil || !mp.SubnetMappingsSet || !slices.Equal(mp.SubnetMappings, cfg.SubnetMappings) {
			t.Fatalf("valid mapping: prefs=%v, err=%v", mp.Pretty(), err)
		}
	} else if err == nil {
		t.Fatal("accepted mapping on unsupported platform")
	}
	cfg.DisableSNAT = "true"
	if _, err := cfg.ToPrefs(); err == nil || !strings.Contains(err.Error(), "source NAT") {
		t.Fatalf("mapping with disabled SNAT: %v", err)
	}
	cfg.SubnetMappings = []SubnetMapping{}
	mp, err = cfg.ToPrefs()
	if err != nil || !mp.SubnetMappingsSet || len(mp.SubnetMappings) != 0 {
		t.Fatalf("explicit clear: prefs=%v, err=%v", mp.Pretty(), err)
	}
	cfg.SubnetMappings = nil
	mp, err = cfg.ToPrefs()
	if err != nil || mp.SubnetMappingsSet {
		t.Fatalf("omitted mappings: prefs=%v, err=%v", mp.Pretty(), err)
	}
}
