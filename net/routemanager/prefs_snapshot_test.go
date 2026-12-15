// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package routemanager

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func allPeerAllowedIPs(rm *RouteManager) map[key.NodePublic][]netip.Prefix {
	out := make(map[key.NodePublic][]netip.Prefix)
	for id, p := range rm.peers {
		if ips, ok := rm.PeerAllowedIPs(id); ok {
			out[p.Key] = ips
		}
	}
	return out
}

func checkAllowedIPDiff(t *testing.T, rm *RouteManager, stage func(*Mutation)) {
	t.Helper()
	before := allPeerAllowedIPs(rm)
	m := rm.Begin()
	stage(m)
	got := m.Commit().AllowedIPs
	after := allPeerAllowedIPs(rm)
	want := make(PeersWithRouteChanges)
	for k, ips := range before {
		if !slices.Equal(ips, after[k]) {
			want[k] = after[k]
		}
	}
	for k, ips := range after {
		if !slices.Equal(ips, before[k]) {
			want[k] = ips
		}
	}
	if len(got) != len(want) {
		t.Fatalf("changed peers: got %d, want %d", len(got), len(want))
	}
	for k, ips := range want {
		v, ok := got[k]
		if !ok || !slices.Equal(v, ips) {
			t.Fatalf("incorrect allowed-IP diff for %v: got %v, want %v", k, v, ips)
		}
	}
}

func TestSnapshotPredicateFields(t *testing.T) {
	for _, tt := range []struct {
		typ       reflect.Type
		predicate string
		fields    map[string]bool
	}{
		{
			typ:       reflect.TypeFor[Prefs](),
			predicate: "peerPrefsMayChangeAllowedIPs",
			fields: map[string]bool{
				"ExitNodeID":       true,
				"ExitNodeSelected": false,
				"RouteAll":         true,
			},
		},
		{
			typ:       reflect.TypeFor[TailnetConfig](),
			predicate: "peerConfigMayChangeAllowedIPs",
			fields: map[string]bool{
				"DisableIPv4": true,
				"OneCGNAT":    false,
			},
		},
	} {
		for field := range tt.typ.Fields() {
			if _, ok := tt.fields[field.Name]; !ok {
				t.Errorf("%s.%s is unreviewed. Check whether %s needs updating, then add the field to this test with its predicate usage.", tt.typ.Name(), field.Name, tt.predicate)
			}
		}
		for name := range tt.fields {
			if _, ok := tt.typ.FieldByName(name); !ok {
				t.Errorf("%s.%s no longer exists. Check whether %s needs updating, then remove the field from this test.", tt.typ.Name(), name, tt.predicate)
			}
		}
	}
}

// checkSnapshotPredicates verifies that every change in eligibility is
// covered by the predicate for the setting that changed.
func checkSnapshotPredicates(t *testing.T, rm *RouteManager, prefs Prefs, cfg TailnetConfig) {
	t.Helper()
	withPrefs := &RouteManager{prefs: prefs, cfg: rm.cfg}
	withConfig := &RouteManager{prefs: rm.prefs, cfg: cfg}
	for id, p := range rm.peers {
		for prefix, kind := range rm.contribs(p) {
			eligible := rm.eligible(id, prefix, kind)
			if eligible != withPrefs.eligible(id, prefix, kind) && !peerPrefsMayChangeAllowedIPs(p, rm.prefs, prefs) {
				t.Fatalf("prefs change %+v -> %+v changes eligibility for peer %v prefix %v without a snapshot", rm.prefs, prefs, id, prefix)
			}
			if eligible != withConfig.eligible(id, prefix, kind) && !peerConfigMayChangeAllowedIPs(p, rm.cfg, cfg) {
				t.Fatalf("config change %+v -> %+v changes eligibility for peer %v prefix %v without a snapshot", rm.cfg, cfg, id, prefix)
			}
		}
	}
}

func TestRoutePrefsSnapshotTransitions(t *testing.T) {
	p1, p2 := peer1(), peer2()
	p2.Routes = []netip.Prefix{pfx("192.168.0.0/24"), pfx("0.0.0.0/0"), pfx("::/0")}
	p3 := peerView{ID: 3, Key: key.NewNode().Public(), SelfAddrs: []netip.Prefix{pfx("fd7a:115c:a1e0::3/128")}, Routes: []netip.Prefix{pfx("0.0.0.0/0"), pfx("::/0")}}
	prefs := []Prefs{{}, {RouteAll: true}, {ExitNodeSelected: true}, {ExitNodeID: 2, ExitNodeSelected: true}, {ExitNodeID: 3, ExitNodeSelected: true, RouteAll: true}}
	configs := []TailnetConfig{{}, {OneCGNAT: true}, {DisableIPv4: true}, {OneCGNAT: true, DisableIPv4: true}}
	for _, before := range prefs {
		for _, cfgBefore := range configs {
			for _, after := range prefs {
				for _, cfgAfter := range configs {
					rm := New(t.Logf)
					m := rm.Begin()
					m.upsertPeer(p1)
					m.upsertPeer(p2)
					m.upsertPeer(p3)
					m.SetExtraAllowedIPs(map[tailcfg.NodeID][]netip.Prefix{1: {pfx("100.64.0.1/32"), pfx("192.168.0.0/24")}})
					m.SetPrefs(before)
					m.SetTailnetConfig(cfgBefore)
					m.Commit()
					checkSnapshotPredicates(t, rm, after, cfgAfter)
					checkAllowedIPDiff(t, rm, func(m *Mutation) {
						m.SetPrefs(after)
						m.SetTailnetConfig(cfgAfter)
					})
					// Repeated setting changes, removal, key rotation and extra
					// prefixes in one transaction still compare against its start.
					checkAllowedIPDiff(t, rm, func(m *Mutation) {
						m.SetPrefs(before)
						rotated := p1
						rotated.Key = key.NewNode().Public()
						m.upsertPeer(rotated)
						m.RemovePeer(2)
						m.SetTailnetConfig(cfgBefore)
						m.SetExtraAllowedIPs(nil)
						m.SetPrefs(after)
						m.SetTailnetConfig(cfgAfter)
					})
				}
			}
		}
	}
}
