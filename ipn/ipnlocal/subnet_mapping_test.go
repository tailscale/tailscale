// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"testing"

	"go4.org/netipx"
	"tailscale.com/control/controlclient"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/ipn"
	"tailscale.com/ipn/conffile"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/wgengine/wgcfg"
)

type recordingSubnetNetstack struct {
	tsd.NetstackImpl
	updates      []tsd.SubnetMappingConfig
	state        *netmon.State
	onUpdate     func(tsd.SubnetMappingConfig)
	lanAvailable bool
}

func (ns *recordingSubnetNetstack) UpdateSubnetMapping(cfg tsd.SubnetMappingConfig, state *netmon.State) bool {
	ns.updates = append(ns.updates, cfg)
	ns.state = state
	if ns.onUpdate != nil {
		ns.onUpdate(cfg)
	}
	return ns.lanAvailable
}
func (*recordingSubnetNetstack) UpdateNetstackIPs(*netmap.NetworkMap)             {}
func (*recordingSubnetNetstack) UpdateIPServiceMappings(netmap.IPServiceMappings) {}
func (*recordingSubnetNetstack) UpdateActiveVIPServices(views.Slice[string])      {}

func TestSubnetMappingBackend(t *testing.T) {
	if runtime.GOOS != "linux" || !buildfeatures.HasNetstack || !buildfeatures.HasAdvertiseRoutes {
		t.Skip("requires a supported subnet router build")
	}
	sys := tsd.NewSystemWithBus(eventbustest.NewBus(t))
	ns := new(recordingSubnetNetstack)
	sys.Set(ns)
	b := newTestLocalBackendWithSys(t, sys)
	b.mu.Lock()
	defer b.mu.Unlock()
	m := ipn.SubnetMapping{Virtual: netip.MustParsePrefix("192.168.23.0/24"), Real: netip.MustParsePrefix("192.168.0.0/24")}
	ordinary := netip.MustParsePrefix("172.20.0.0/24")
	p := b.pm.CurrentPrefs().AsStruct()
	p.WantRunning = true
	p.LoggedOut = false
	p.AdvertiseRoutes = []netip.Prefix{ordinary}
	p.SubnetMappings = []ipn.SubnetMapping{m}
	setPrefs := func() {
		t.Helper()
		if err := b.pm.SetPrefs(p.View(), ipn.NetworkProfile{}); err != nil {
			t.Fatal(err)
		}
		b.updateFilterLocked(b.pm.CurrentPrefs())
	}
	setMap := func(cached bool, allowed, primary []netip.Prefix) {
		t.Helper()
		self := (&tailcfg.Node{ID: 1, StableID: "router", AllowedIPs: allowed, PrimaryRoutes: primary}).View()
		b.subnetMappingLiveMap = !cached
		b.setNetMapLocked(&netmap.NetworkMap{Cached: cached, SelfNode: self})
		b.updateFilterLocked(b.pm.CurrentPrefs())
	}
	wantMapping := func(active bool) {
		t.Helper()
		if len(ns.updates) == 0 {
			t.Fatal("netstack received no mapping")
		}
		cfg := ns.updates[len(ns.updates)-1]
		if cfg.Active != active || cfg.Mapping != m {
			t.Fatalf("netstack got %+v, want %v active=%v", cfg, m, active)
		}
	}
	setPrefs()
	wantMapping(false)
	hi := new(tailcfg.Hostinfo)
	b.applyPrefsToHostinfoLocked(hi, p.View())
	if !slices.Equal(hi.RoutableIPs, []netip.Prefix{ordinary, m.Virtual}) {
		t.Fatalf("Hostinfo advertises %v", hi.RoutableIPs)
	}
	if got := fmt.Sprint(b.metrics.advertisedRoutes); buildfeatures.HasUserMetrics && got != "2" {
		t.Fatalf("advertised route gauge = %s, want 2", got)
	}
	for _, ranges := range []views.Slice[netipx.IPRange]{b.lastFilterInputs.LocalNets, b.lastFilterInputs.LogNets} {
		contains := func(ip netip.Addr) bool {
			return ranges.ContainsFunc(func(r netipx.IPRange) bool { return r.Contains(ip) })
		}
		if !contains(m.Virtual.Addr()) || contains(m.Real.Addr()) || !contains(ordinary.Addr()) {
			t.Fatalf("unexpected filter ranges %v", ranges.AsSlice())
		}
	}
	b.setStateLocked(ipn.Running)
	exact := []netip.Prefix{m.Virtual}
	setMap(true, exact, exact)
	wantMapping(false)
	setMap(false, []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}, nil)
	wantMapping(false)
	setMap(false, exact, nil)
	wantMapping(true)
	if buildfeatures.HasHealth {
		if !b.health.IsUnhealthy(warnSubnetMappingLAN) {
			t.Fatal("missing health warning for an approved mapping without a LAN")
		}
		ns.lanAvailable = true
		b.refreshSubnetMappingLocked()
		if b.health.IsUnhealthy(warnSubnetMappingLAN) {
			t.Fatal("LAN recovery left the health warning active")
		}
		ns.lanAvailable = false
		b.refreshSubnetMappingLocked()
		setMap(false, nil, nil)
		if b.health.IsUnhealthy(warnSubnetMappingLAN) {
			t.Fatal("inactive mapping retained a LAN health warning")
		}
		ns.lanAvailable = true
		setMap(false, exact, nil)
	}
	nm := b.currentNode().NetMap()
	routes := b.routerConfigLocked(&wgcfg.Config{}, p.View(), nm)
	if !slices.Equal(routes.SubnetRoutes, []netip.Prefix{ordinary}) {
		t.Fatalf("ordinary OS subnet routes = %v", routes.SubnetRoutes)
	}
	before := len(ns.updates)
	setMap(false, exact, exact)
	if len(ns.updates) != before {
		t.Fatal("primary election changed an active mapping")
	}
	b.setStateLocked(ipn.Stopped)
	wantMapping(false)
	b.setStateLocked(ipn.Running)
	wantMapping(true)
	b.pm.SwitchToNewProfile()
	wantMapping(false)
	// Even with identical preferences the new profile must wait for
	// its own live map before using the old profile's approved prefix.
	setPrefs()
	b.refreshSubnetMappingLocked()
	wantMapping(false)
	setMap(false, exact, nil)
	wantMapping(true)
	setMap(false, nil, nil)
	wantMapping(false)
	setMap(false, exact, nil)
	wantMapping(true)
	// The OS interface snapshot changes independently of the control map.
	newInterfaces := &netmon.State{}
	delta, err := netmon.NewChangeDelta(b.interfaceState, newInterfaces, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	b.mu.Unlock()
	b.linkChange(delta)
	b.mu.Lock()
	if ns.state != newInterfaces {
		t.Fatal("netstack did not receive the current interface state")
	}
	// The reserved alias must survive until the old filter stops admitting it.
	sawInactive, sawClear := false, false
	ns.onUpdate = func(cfg tsd.SubnetMappingConfig) {
		visible := b.lastFilterInputs.LocalNets.ContainsFunc(func(r netipx.IPRange) bool { return r.Contains(m.Virtual.Addr()) })
		switch {
		case cfg.Mapping == m && !cfg.Active:
			sawInactive = true
			if !visible {
				t.Error("alias deactivated after filter withdrawal")
			}
		case !cfg.Mapping.Virtual.IsValid():
			sawClear = true
			if visible {
				t.Error("alias released while old filter still accepts it")
			}
		}
	}
	p.SubnetMappings = nil
	setPrefs()
	if !sawInactive || !sawClear {
		t.Fatalf("deactivation=%v release=%v", sawInactive, sawClear)
	}
	ns.onUpdate = nil
	if last := ns.updates[len(ns.updates)-1]; last != (tsd.SubnetMappingConfig{}) {
		t.Fatalf("mapping surviving removal: %+v", last)
	}
	b.applyPrefsToHostinfoLocked(hi, p.View())
	if !slices.Equal(hi.RoutableIPs, []netip.Prefix{ordinary}) {
		t.Fatalf("Hostinfo after removal: %v", hi.RoutableIPs)
	}
}

func TestSubnetMappingRejectedBeforeConfigSideEffects(t *testing.T) {
	b := newTestLocalBackend(t)
	b.mu.Lock()
	defer b.mu.Unlock()
	m := ipn.SubnetMapping{Virtual: netip.MustParsePrefix("192.168.23.0/24"), Real: netip.MustParsePrefix("192.168.0.0/24")}
	p := b.pm.CurrentPrefs().AsStruct()
	p.SubnetMappings = []ipn.SubnetMapping{m}
	conf := new(conffile.Config)
	conf.Parsed.SubnetMappings = []ipn.SubnetMapping{m}
	if err := b.checkPrefsLocked(p); err == nil {
		t.Fatal("CheckPrefs accepted a mapping without a netstack")
	}
	if err := b.initPrefsFromConfig(conf); err == nil {
		t.Fatal("startup accepted a mapping without a netstack")
	}
	if err := b.setConfigLocked(conf); err == nil {
		t.Fatal("reload accepted a mapping without a netstack")
	}
	if b.conf == conf || b.pm.CurrentPrefs().SubnetMappings().Len() != 0 {
		t.Fatal("failed config changed daemon state")
	}
}

func TestSubnetMappingInvalidStartKeepsControl(t *testing.T) {
	b := newLocalBackendWithTestControl(t, false, func(tb testing.TB, opts controlclient.Options) controlclient.Client {
		return newClient(tb, opts)
	})
	if err := b.Start(ipn.Options{}); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	cc := b.cc
	b.mu.Unlock()
	if cc == nil {
		t.Fatal("missing initial control client")
	}
	p := b.Prefs().AsStruct()
	p.NoSNAT = true
	p.SubnetMappings = []ipn.SubnetMapping{{
		Virtual: netip.MustParsePrefix("192.168.23.0/24"),
		Real:    netip.MustParsePrefix("192.168.0.0/24"),
	}}
	if _, err := b.EditPrefs(&ipn.MaskedPrefs{Prefs: *p, SubnetMappingsSet: true, NoSNATSet: true}); err == nil {
		t.Fatal("EditPrefs accepted mapping without SNAT")
	}
	if err := b.Start(ipn.Options{UpdatePrefs: p}); err == nil {
		t.Fatal("Start accepted mapping without SNAT")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cc != cc || b.pm.CurrentPrefs().SubnetMappings().Len() != 0 {
		t.Fatal("rejected mapping changed control client or prefs")
	}
}

func TestSubnetMappingStartWithOlderClient(t *testing.T) {
	if runtime.GOOS != "linux" || !buildfeatures.HasNetstack || !buildfeatures.HasAdvertiseRoutes {
		t.Skip("requires a supported subnet router build")
	}
	sys := tsd.NewSystemWithBus(eventbustest.NewBus(t))
	sys.Set(new(recordingSubnetNetstack))
	b := newLocalBackendWithSysAndTestControl(t, false, sys, func(tb testing.TB, opts controlclient.Options) controlclient.Client {
		return newClient(tb, opts)
	})
	m := ipn.SubnetMapping{Virtual: netip.MustParsePrefix("192.168.23.0/24"), Real: netip.MustParsePrefix("192.168.0.0/24")}
	p := b.Prefs().AsStruct()
	p.SubnetMappings = []ipn.SubnetMapping{m}
	p.ControlURL = ipn.DefaultControlURL
	if err := b.Start(ipn.Options{UpdatePrefs: p}); err != nil {
		t.Fatal(err)
	}
	// An older CLI omits the field when sending the full set of up flags.
	p.SubnetMappings = nil
	p.Hostname = "router"
	p.ControlURL = "https://login.tailscale.com"
	if err := b.Start(ipn.Options{UpdatePrefs: p}); err != nil {
		t.Fatal(err)
	}
	if got := b.Prefs(); got.Hostname() != p.Hostname || !slices.Equal(got.SubnetMappings().AsSlice(), []ipn.SubnetMapping{m}) {
		t.Fatalf("after Start: hostname %q, mappings %v", got.Hostname(), got.SubnetMappings())
	}
	if p.SubnetMappings != nil {
		t.Fatal("Start mutated caller preferences")
	}

	// Validate the merged preferences before shutting down control.
	b.mu.Lock()
	cc := b.cc
	b.mu.Unlock()
	p.NoSNAT = true
	if err := b.Start(ipn.Options{UpdatePrefs: p}); err == nil {
		t.Fatal("accepted NoSNAT with a retained mapping")
	}
	b.mu.Lock()
	same := b.cc == cc && cc != nil
	b.mu.Unlock()
	if !same {
		t.Fatal("failed Start disconnected control")
	}
	p.ControlURL = "https://control.example.com"
	if err := b.Start(ipn.Options{UpdatePrefs: p}); err != nil {
		t.Fatal(err)
	}
	if got := b.Prefs().SubnetMappings(); got.Len() != 0 {
		t.Fatalf("mapping followed control server change: %v", got)
	}
}

func TestSubnetMappingStartWithoutNetstack(t *testing.T) {
	b := newLocalBackendWithTestControl(t, false, func(tb testing.TB, opts controlclient.Options) controlclient.Client {
		return newClient(tb, opts)
	})
	p := b.Prefs().AsStruct()
	m := ipn.SubnetMapping{
		Virtual: netip.MustParsePrefix("192.168.23.0/24"),
		Real:    netip.MustParsePrefix("192.168.0.0/24"),
	}
	p.SubnetMappings = []ipn.SubnetMapping{m}
	b.mu.Lock()
	err := b.pm.SetPrefs(p.View(), ipn.NetworkProfile{})
	b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Start(ipn.Options{}); err != nil {
		t.Fatal(err)
	}
	if b.Prefs().SubnetMappings().Len() != 1 {
		t.Fatal("startup discarded the saved mapping")
	}
	b.mu.Lock()
	advertised := slices.Contains(b.hostinfo.RoutableIPs, m.Virtual)
	b.mu.Unlock()
	if advertised {
		t.Fatal("advertised a mapping without a netstack")
	}
	// Older clients omit the mapping on up. A retained mapping must
	// neither prevent unrelated edits nor become an ordinary route.
	update := b.Prefs().AsStruct()
	update.SubnetMappings = nil
	if err := b.Start(ipn.Options{UpdatePrefs: update}); err != nil {
		t.Fatalf("Start with omitted mapping: %v", err)
	}
	if _, err := b.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{Hostname: "router"}, HostnameSet: true}); err != nil {
		t.Fatal(err)
	}
	if got := b.Prefs(); got.Hostname() != "router" || !slices.Equal(got.SubnetMappings().AsSlice(), []ipn.SubnetMapping{m}) {
		t.Fatalf("after hostname edit: hostname %q, mappings %v", got.Hostname(), got.SubnetMappings())
	}
	update.AdvertiseRoutes = []netip.Prefix{m.Virtual}
	if err := b.Start(ipn.Options{UpdatePrefs: update}); err == nil {
		t.Fatal("accepted manual advertisement of the saved prefix")
	}
	update.AdvertiseRoutes = nil
	update.SubnetMappings = []ipn.SubnetMapping{{Virtual: netip.MustParsePrefix("192.168.24.0/24"), Real: m.Real}}
	if err := b.Start(ipn.Options{UpdatePrefs: update}); err == nil {
		t.Fatal("accepted a replacement mapping without netstack")
	}
	update.SubnetMappings = []ipn.SubnetMapping{m}
	update.ControlURL = "https://control.example.com"
	if err := b.Start(ipn.Options{UpdatePrefs: update}); err == nil {
		t.Fatal("accepted an inactive mapping for another control server")
	}
	if _, err := b.EditPrefs(&ipn.MaskedPrefs{SubnetMappingsSet: true}); err != nil {
		t.Fatal(err)
	}
	if b.Prefs().SubnetMappings().Len() != 0 {
		t.Fatal("saved mapping not cleared")
	}
}
