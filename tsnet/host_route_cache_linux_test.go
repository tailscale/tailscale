// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
)

func TestHostNetworkIdleRouteRepair(t *testing.T) {
	h := recoveryTestHost(t, HostOptions{})
	h.disableIPv6 = false
	if err := h.beginRecovery(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		h.close()
		if h.cleanupErr != nil {
			t.Error(h.cleanupErr)
		}
	}()
	if err := h.installRules(); err != nil {
		t.Fatal(err)
	}
	h.identityWanted = map[string]bool{}
	identity := &hostIdentity{table: 6001, mark: 1 << 24}
	h.identities["fixture"] = identity
	if err := h.installIdentityTable(identity); err != nil {
		t.Fatal(err)
	}
	uplink, err := netlink.LinkByName("test-uplink")
	if err != nil {
		t.Fatal(err)
	}
	source := netip.MustParseAddr("2001:db8:ffff::1")
	address := &netlink.Addr{IPNet: prefixIPNet(netip.PrefixFrom(source, 128)), Flags: unix.IFA_F_NODAD}
	if err := netlink.AddrAdd(uplink, address); err != nil {
		t.Fatal(err)
	}
	defer netlink.AddrDel(uplink, address)
	// Hundreds of synthetic owned destinations exercise the inventory cost.
	// These are kernel route fixtures, not hundreds of real control-plane peers.
	for i := range 400 {
		prefix := netip.MustParsePrefix(fmt.Sprintf("2001:db8:1234::%x/128", i+1))
		active := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(prefix), LinkIndex: uplink.Attrs().Index, Src: source.AsSlice(), MTU: 1280, Priority: 10}
		if err := h.replaceHostRoute(&active); err != nil {
			t.Fatal(err)
		}
		h.routes[prefix.String()] = active
		guard := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(prefix), Type: unix.RTN_BLACKHOLE, Priority: 100}
		if err := h.replaceHostRoute(&guard); err != nil {
			t.Fatal(err)
		}
		h.routes[prefix.String()+"#guard"] = guard
		active.Table = identity.table
		if err := h.putIdentityRoute(active); err != nil {
			t.Fatal(err)
		}
	}
	updates, quit := make(chan netlink.RouteUpdate, 16384), make(chan struct{})
	if err := netlink.RouteSubscribe(updates, quit); err != nil {
		t.Fatal(err)
	}
	defer close(quit)
	repair := func() {
		h.routeInventory = map[hostRouteKey]netlink.Route{}
		defer func() { h.routeInventory = nil }()
		if err := h.ensureRules(); err != nil {
			t.Fatal(err)
		}
		for _, table := range []map[string]netlink.Route{h.routes, h.identityRoutes} {
			for _, r := range table {
				if err := h.replaceHostRoute(&r); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	start := time.Now()
	for range 10 {
		repair()
	}
	t.Logf("10 inventory/repair batches with 400 IPv6 destinations: %v", time.Since(start))
	quiet := time.NewTimer(100 * time.Millisecond)
	defer quiet.Stop()
loop:
	for {
		select {
		case update := <-updates:
			if update.Type == unix.RTM_NEWROUTE && (update.Table == hostRouteTable || update.Table == identity.table) {
				t.Fatal("idle repair rewrote an unchanged route", update.Route)
			}
		case <-quiet.C:
			break loop
		}
	}
	// Inventory must still repair a genuinely missing owned route.
	missing := h.routes["2001:db8:1234::1/128"]
	if err := netlink.RouteDel(&missing); err != nil {
		t.Fatal(err)
	}
	repair()
	routes, err := netlink.RouteListFiltered(unix.AF_INET6, &netlink.Route{Table: hostRouteTable}, netlink.RT_FILTER_TABLE)
	found := false
	for _, actual := range routes {
		found = found || hostRouteKernelSame(missing, actual)
	}
	if err != nil || !found {
		t.Fatal("inventory did not repair a missing route", err)
	}
}

// An owned route's protocol tag does not make changes to its forwarding
// attributes equivalent. Repair must remove those changes, not just inventory
// the destination, metric and interface.
func TestHostNetworkRouteAttributeRepair(t *testing.T) {
	h := recoveryTestHost(t, HostOptions{})
	h.disableIPv6 = false
	if err := h.beginRecovery(); err != nil {
		t.Fatal(err)
	}
	defer h.close()
	if err := h.installRules(); err != nil {
		t.Fatal(err)
	}
	link, err := netlink.LinkByName("test-uplink")
	if err != nil {
		t.Fatal(err)
	}
	wanted := netlink.Route{Family: unix.AF_INET6, Table: hostRouteTable, Protocol: hostRouteProtocol,
		Dst: prefixIPNet(netip.MustParsePrefix("2001:db8:1234::1/128")), LinkIndex: link.Attrs().Index, MTU: 1280, Priority: 10}
	if err := h.replaceHostRoute(&wanted); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"hoplimit", "encapsulation"} {
		t.Run(field, func(t *testing.T) {
			changed := wanted
			if field == "hoplimit" {
				changed.Hoplimit = 1
			} else {
				changed.Encap = &netlink.SEG6Encap{Mode: 1, Segments: []net.IP{net.ParseIP("2001:db8:5678::1")}}
			}
			if err := netlink.RouteReplace(&changed); err != nil {
				if field == "encapsulation" && (errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.EAFNOSUPPORT)) {
					t.Skipf("kernel SRv6 unavailable: %v", err)
				}
				t.Fatal(err)
			}
			h.routeInventory = map[hostRouteKey]netlink.Route{}
			defer func() { h.routeInventory = nil }()
			if err := h.ensureRules(); err != nil {
				t.Fatal(err)
			}
			actual := h.routeInventory[hostRouteKernelKey(wanted)]
			if field == "hoplimit" && actual.Hoplimit != 1 || field == "encapsulation" && actual.Encap == nil {
				t.Fatal("mutation not installed", actual)
			}
			if err := h.replaceHostRoute(&wanted); err != nil {
				t.Fatal(err)
			}
			routes, err := netlink.RouteListFiltered(unix.AF_INET6, &netlink.Route{Table: hostRouteTable}, netlink.RT_FILTER_TABLE)
			if err != nil {
				t.Fatal(err)
			}
			for _, actual := range routes {
				if hostRouteKernelKey(actual) == hostRouteKernelKey(wanted) {
					if actual.Hoplimit != 0 || actual.Encap != nil {
						t.Errorf("repair retained mutated route: %v", actual)
					}
					return
				}
			}
			t.Fatal("repaired route missing")
		})
	}
}

func TestHostRouteKernelComparison(t *testing.T) {
	base := netlink.Route{Family: unix.AF_INET6, Table: hostRouteTable, Protocol: hostRouteProtocol,
		Dst: prefixIPNet(netip.MustParsePrefix("2001:db8::1/128")), LinkIndex: 7, MTU: 1280, Priority: 10}
	for _, tt := range []struct {
		name   string
		change func(*netlink.Route)
	}{
		{"hoplimit", func(r *netlink.Route) { r.Hoplimit = 1 }},
		{"encapsulation", func(r *netlink.Route) { r.Encap = &netlink.SEG6Encap{Mode: 1} }},
		{"rtt", func(r *netlink.Route) { r.Rtt = 10 }},
		{"window", func(r *netlink.Route) { r.Window = 1000 }},
		{"congestion", func(r *netlink.Route) { r.Congctl = "reno" }},
		{"flags", func(r *netlink.Route) { r.Flags = unix.RTNH_F_ONLINK }},
		{"fast-open", func(r *netlink.Route) { r.FastOpenNoCookie = 1 }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changed := base
			tt.change(&changed)
			if hostRouteKernelSame(base, changed) {
				t.Fatal("forwarding mutation compared equal")
			}
		})
	}
	// Equivalent API and kernel representations must remain idle.
	for _, tt := range []struct {
		name               string
		configured, kernel netlink.Route
	}{
		{"unicast", netlink.Route{Dst: base.Dst}, netlink.Route{Family: unix.AF_INET6, Dst: base.Dst, Type: unix.RTN_UNICAST}},
		{"blackhole", netlink.Route{Family: unix.AF_INET6, Type: unix.RTN_BLACKHOLE}, netlink.Route{Family: unix.AF_INET6, Type: unix.RTN_BLACKHOLE, Priority: 1024, LinkIndex: 1}},
		{"ipv4-source", netlink.Route{Src: net.IPv4(192, 0, 2, 1)}, netlink.Route{Family: unix.AF_INET, Src: net.IP{192, 0, 2, 1}, Type: unix.RTN_UNICAST}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if !hostRouteKernelSame(tt.configured, tt.kernel) {
				t.Fatal("kernel representation compared different")
			}
		})
	}
}
