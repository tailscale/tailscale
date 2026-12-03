// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/net/dns"
	"tailscale.com/types/logger"
)

func TestHostRecoveryJournalWriteFailure(t *testing.T) {
	r := &hostRecovery{path: t.TempDir(), journal: hostRecoveryJournal{Version: 1, Sysctls: map[string][]byte{"original": []byte("0")}}}
	before := r.journal
	if err := r.update(func(j *hostRecoveryJournal) bool {
		j.Sysctls["original"] = []byte("1")
		j.Tables = append(j.Tables, hostRouteTable)
		return true
	}); err == nil {
		t.Fatal("journal write unexpectedly succeeded")
	}
	if !reflect.DeepEqual(before, r.journal) {
		t.Fatal("unsaved intent became owned in memory")
	}
}

func recoveryTestHost(t *testing.T, opts HostOptions) *hostNetwork {
	t.Helper()
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	if opts.StatePath == "" {
		dir := t.TempDir()
		opts = HostOptions{StatePath: filepath.Join(dir, "tailscaled.state"), StateDir: dir, TunName: "tscrash0", Logf: logger.Discard}
	}
	return &hostNetwork{opts: opts, disableIPv6: true, routes: map[string]netlink.Route{}, identities: map[string]*hostIdentity{}, identityRoutes: map[string]netlink.Route{}}
}
func replySysctlValues(t *testing.T) map[string][]byte {
	t.Helper()
	values := map[string][]byte{}
	for _, path := range hostReplySysctls {
		value, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		values[path] = value
	}
	return values
}
func assertReplySysctls(t *testing.T, want map[string][]byte) {
	t.Helper()
	for path, value := range want {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, value) {
			t.Errorf("original sysctl %s not restored: got %q want %q: %v", path, got, value, err)
		}
	}
}
func assertNoHostRecoveryResources(t *testing.T, r *hostRecovery) {
	t.Helper()
	for _, table := range r.journal.Tables {
		for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
			routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
			if err != nil || len(routes) != 0 {
				t.Errorf("table %d remains: %v, %v", table, routes, err)
			}
		}
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range rules {
			if rule.Priority >= hostIdentityPriority && rule.Priority <= hostRulePriority {
				t.Errorf("owned rule remains: %v", rule)
			}
		}
	}
	for _, chain := range r.journal.Chains {
		h := &hostNetwork{}
		if _, exists, err := h.ownedChainSnapshot(chain.Bin, chain.Table, chain.Name); err != nil || exists {
			t.Errorf("owned chain remains: %+v, %v", chain, err)
		}
	}
	if _, err := os.Stat(r.path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("completed recovery journal remains: %v", err)
	}
}

func TestHostNetworkRecoveryPreservesGuardsAndOriginalSysctls(t *testing.T) {
	h := recoveryTestHost(t, HostOptions{})
	original := replySysctlValues(t)
	if err := h.beginRecovery(); err != nil {
		t.Fatal(err)
	}
	if err := h.installRules(); err != nil {
		t.Fatal(err)
	}
	if err := h.enableReplyMarks(); err != nil {
		t.Fatal(err)
	}
	if err := h.underlayReplyFirewall(nil); err != nil {
		t.Fatal(err)
	}
	guard := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(netip.MustParsePrefix("10.90.0.0/16")), Type: unix.RTN_BLACKHOLE, Priority: 100}
	if err := h.replaceHostRoute(&guard); err != nil {
		t.Fatal(err)
	}
	h.routes["subnet#guard"] = guard
	unknown := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(netip.MustParsePrefix("0.0.0.0/0")), Type: unix.RTN_BLACKHOLE, Priority: 10}
	if err := h.replaceHostRoute(&unknown); err != nil {
		t.Fatal(err)
	}
	h.routes["unknown"] = unknown
	if err := CleanupHost(h.opts); err == nil {
		t.Fatal("cleanup acquired a live owner's lock")
	}
	// Model process death without running in-memory cleanup. The actual daemon
	// SIGKILL test below separately covers real TUN lifetime and DNS restoration.
	if err := h.recovery.lock.Close(); err != nil {
		t.Fatal(err)
	}
	wrong := h.opts
	wrong.StatePath += "-other"
	if err := CleanupHost(wrong); err == nil {
		t.Fatal("another state path adopted the reservation")
	}
	next := recoveryTestHost(t, h.opts)
	if err := next.beginRecovery(); err != nil {
		t.Fatal(err)
	}
	if routes, err := netlink.RouteGet(net.ParseIP("10.90.0.1")); err == nil && len(routes) > 0 {
		t.Fatal("startup recovery opened a routing gap", routes)
	}
	if routes, err := netlink.RouteGet(net.ParseIP("192.0.2.1")); err == nil && len(routes) > 0 {
		t.Fatal("recovery lost the unknown-owner default guard", routes)
	}
	assertReplySysctls(t, original)
	if err := next.installRules(); err != nil {
		t.Fatal("restart could not adopt its own rules", err)
	}
	if err := next.enableReplyMarks(); err != nil {
		t.Fatal(err)
	}
	for path, value := range next.sysctls {
		if !bytes.Equal(value, original[path]) {
			t.Fatal("restart recaptured a modified sysctl as original", path)
		}
	}
	next.close()
	if next.cleanupErr != nil {
		t.Fatal(next.cleanupErr)
	}
	assertReplySysctls(t, original)
	assertNoHostRecoveryResources(t, next.recovery)
}

func TestHostNetworkRecoveryRefusesForeignObjects(t *testing.T) {
	for _, foreign := range []string{"route", "chain"} {
		t.Run(foreign, func(t *testing.T) {
			h := recoveryTestHost(t, HostOptions{})
			original := replySysctlValues(t)
			if err := h.beginRecovery(); err != nil {
				t.Fatal(err)
			}
			if err := h.installRules(); err != nil {
				t.Fatal(err)
			}
			if err := h.enableReplyMarks(); err != nil {
				t.Fatal(err)
			}
			if err := h.underlayReplyFirewall(nil); err != nil {
				t.Fatal(err)
			}
			var remove func() error
			if foreign == "route" {
				route := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(netip.MustParsePrefix("10.92.0.1/32")), Type: unix.RTN_BLACKHOLE, Protocol: unix.RTPROT_STATIC}
				if err := netlink.RouteReplace(&route); err != nil {
					t.Fatal(err)
				}
				remove = func() error { return netlink.RouteDel(&route) }
			} else {
				if err := h.runFirewall("iptables", "-w", "-t", "mangle", "-A", "tsmp-underlay", "-j", "RETURN"); err != nil {
					t.Fatal(err)
				}
				remove = func() error {
					return h.runFirewall("iptables", "-w", "-t", "mangle", "-D", "tsmp-underlay", "-j", "RETURN")
				}
			}
			if err := h.recovery.lock.Close(); err != nil {
				t.Fatal(err)
			}
			if err := CleanupHost(h.opts); err == nil {
				t.Fatal("foreign object was silently removed")
			}
			rules, err := netlink.RuleList(unix.AF_INET)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(rules, func(rule netlink.Rule) bool { return rule.Priority == hostRulePriority }) {
				t.Fatal("refused cleanup removed its routing guard")
			}
			if err := remove(); err != nil {
				t.Fatal(err)
			}
			if err := CleanupHost(h.opts); err != nil {
				t.Fatal(err)
			}
			assertReplySysctls(t, original)
			assertNoHostRecoveryResources(t, h.recovery)
		})
	}
}

func TestHostNetworkRecoveryPartialSetup(t *testing.T) {
	for stage := range 5 {
		t.Run(fmt.Sprint(stage), func(t *testing.T) {
			h := recoveryTestHost(t, HostOptions{})
			original := replySysctlValues(t)
			if err := h.beginRecovery(); err != nil {
				t.Fatal(err)
			}
			if stage >= 1 {
				if err := h.reserveRecoveryTable(hostRouteTable); err != nil {
					t.Fatal(err)
				}
				rule := netlink.NewRule()
				rule.Family, rule.Priority, rule.Table = unix.AF_INET, hostRulePriority, hostRouteTable
				if err := h.addHostRule(*rule); err != nil {
					t.Fatal(err)
				}
			}
			if stage >= 2 {
				if err := h.enableReplyMarks(); err != nil {
					t.Fatal(err)
				}
			}
			if stage >= 3 {
				if err := h.underlayReplyFirewall(nil); err != nil {
					t.Fatal(err)
				}
			}
			if stage >= 4 {
				// A write failure cannot authorize a later unjournaled kernel mutation.
				path := h.recovery.path
				h.recovery.path = t.TempDir()
				wanted := netlink.NewRule()
				wanted.Family, wanted.Priority, wanted.Table = unix.AF_INET, hostIdentityPriority, 6001
				if err := h.addHostRule(*wanted); err == nil {
					t.Fatal("unsaved rule installed")
				}
				h.recovery.path = path
				rules, err := netlink.RuleList(unix.AF_INET)
				if err != nil {
					t.Fatal(err)
				}
				if slices.ContainsFunc(rules, func(rule netlink.Rule) bool { return rule.Priority == hostIdentityPriority }) {
					t.Fatal("failed intent write changed kernel state")
				}
			}
			if err := h.recovery.lock.Close(); err != nil {
				t.Fatal(err)
			}
			if err := CleanupHost(h.opts); err != nil {
				t.Fatal(err)
			}
			assertReplySysctls(t, original)
			assertNoHostRecoveryResources(t, h.recovery)
		})
	}
}

// Embedding the interface deliberately leaves unused operations unavailable:
// recovery must call only Close, and only when releasing capture intentionally.
type recoveryDNSConfigurator struct {
	dns.OSConfigurator
	closes int
}

func (c *recoveryDNSConfigurator) Close() error { c.closes++; return nil }

func TestHostNetworkRecoveryRetainsDNSUntilRelease(t *testing.T) {
	h := recoveryTestHost(t, HostOptions{})
	if err := h.beginRecovery(); err != nil {
		t.Fatal(err)
	}
	if err := h.installRules(); err != nil {
		t.Fatal(err)
	}
	config := new(recoveryDNSConfigurator)
	h.dns = config
	if err := h.recovery.update(func(j *hostRecoveryJournal) bool { j.DNS = true; return true }); err != nil {
		t.Fatal(err)
	}
	if err := h.recovery.cleanup(h, true); err != nil {
		t.Fatal(err)
	}
	if config.closes != 0 {
		t.Fatal("guarded restart restored pre-VPN DNS")
	}
	h.closeWithRecovery(true)
	if config.closes != 0 {
		t.Fatal("ownership-conflict exit restored pre-VPN DNS")
	}
	if _, err := os.Stat(h.recovery.path); err != nil {
		t.Fatal("ownership-conflict exit discarded journal", err)
	}
	if routes, err := netlink.RouteGet(net.ParseIP("100.64.0.1")); err == nil && len(routes) != 0 {
		t.Fatal("ownership-conflict exit released routing guards", routes)
	}
	next := recoveryTestHost(t, h.opts)
	if err := next.beginRecovery(); err != nil {
		t.Fatal(err)
	}
	next.dns = config
	next.close()
	if next.cleanupErr != nil || config.closes != 1 {
		t.Fatal("explicit release did not restore DNS", next.cleanupErr, config.closes)
	}
}
