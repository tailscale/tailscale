// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
)

func TestHostNetworkRepairRefusesForeignRouting(t *testing.T) {
	h := recoveryTestHost(t, HostOptions{})
	h.disableIPv6 = false
	h.identityWanted = map[string]bool{}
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
	identity := &hostIdentity{table: 6001, mark: 1 << 24}
	h.identities["fixture"] = identity
	if err := h.installIdentityTable(identity); err != nil {
		t.Fatal(err)
	}
	for _, family := range h.families() {
		for _, table := range []int{hostRouteTable, identity.table} {
			for _, kind := range []string{"replacement", "additional-route", "additional-rule"} {
				t.Run(fmt.Sprintf("%d/%d/%s", family, table, kind), func(t *testing.T) {
					var foreignRoute *netlink.Route
					var foreignRule *netlink.Rule
					var restore *netlink.Route
					if kind == "additional-rule" {
						foreignRule = netlink.NewRule()
						foreignRule.Family, foreignRule.Table, foreignRule.Priority = family, table, 8000
						if err := netlink.RuleAdd(foreignRule); err != nil {
							t.Fatal(err)
						}
						defer netlink.RuleDel(foreignRule)
					} else {
						prefix := netip.MustParsePrefix("10.92.0.0/16")
						if family == unix.AF_INET6 {
							prefix = netip.MustParsePrefix("2001:db8:92::/48")
						}
						foreignRoute = &netlink.Route{Table: table, Dst: prefixIPNet(prefix), Family: family, Type: unix.RTN_BLACKHOLE, Protocol: unix.RTPROT_STATIC, Priority: 200}
						if kind == "replacement" {
							if table == hostRouteTable {
								prefix = netip.MustParsePrefix("100.64.0.0/10")
								if family == unix.AF_INET6 {
									prefix = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
								}
							} else {
								prefix = netip.MustParsePrefix("0.0.0.0/0")
								if family == unix.AF_INET6 {
									prefix = netip.MustParsePrefix("::/0")
								}
								foreignRoute.Priority = 0
							}
							foreignRoute.Dst = prefixIPNet(prefix)
							owned := *foreignRoute
							owned.Protocol = hostRouteProtocol
							restore = &owned
						}
						if err := netlink.RouteReplace(foreignRoute); err != nil {
							t.Fatal(err)
						}
						defer func() {
							if err := netlink.RouteDel(foreignRoute); err != nil {
								t.Error(err)
							}
							if restore != nil {
								if err := h.replaceHostRoute(restore); err != nil {
									t.Error(err)
								}
							}
						}()
					}
					if err := h.ensureRules(); !errors.Is(err, errHostOwnershipConflict) {
						t.Fatalf("repair accepted foreign %s: %v", kind, err)
					}
					if _, err := os.Stat(h.recovery.path); err != nil {
						t.Fatal("conflict discarded recovery journal", err)
					}
					if foreignRoute != nil {
						routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
						if err != nil || !slices.ContainsFunc(routes, func(r netlink.Route) bool { return r.Protocol == unix.RTPROT_STATIC }) {
							t.Fatal("repair replaced the foreign route", err)
						}
					} else {
						rules, err := netlink.RuleList(family)
						if err != nil || !slices.ContainsFunc(rules, func(r netlink.Rule) bool { r.Family = family; return hostRuleSame(r, *foreignRule) }) {
							t.Fatal("repair removed the foreign policy rule", err)
						}
					}
				})
				if err := h.ensureRules(); err != nil {
					t.Fatal("repair did not recover after removing the foreign object", err)
				}
			}
		}
	}
	// A rule referencing an unused identity table must be rejected before
	// allocating that table, even though its priority is outside our range.
	foreign := netlink.NewRule()
	foreign.Family, foreign.Priority, foreign.Table = unix.AF_INET, 8001, 6002
	if err := netlink.RuleAdd(foreign); err != nil {
		t.Fatal(err)
	}
	defer netlink.RuleDel(foreign)
	if err := h.installIdentityTable(&hostIdentity{table: 6002, mark: 2 << 24}); !errors.Is(err, errHostOwnershipConflict) {
		t.Fatal("new identity adopted a foreign table reference", err)
	}
	if h.ownsRecoveredTable(6002) {
		t.Fatal("failed preflight journaled a foreign table as owned")
	}
}
