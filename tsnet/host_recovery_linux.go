// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/atomicfile"
	"tailscale.com/net/dns"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/syspolicy/policyclient"
)

// A table reservation and this protocol identify routes written by this owner.
// Recovery refuses any route without both, including administrator additions.
const hostRouteProtocol = 253

type hostRecoveryRule struct {
	Bin, Table string
	Args       []string
}
type hostRecoveryChain struct{ Bin, Table, Name, Tag string }
type hostRecoveryJournal struct {
	Version                  int
	State, StateDir, TunName string
	PID                      int
	Tables                   []int
	Rules                    []netlink.Rule
	Firewall                 []hostRecoveryRule
	Chains                   []hostRecoveryChain
	Sysctls                  map[string][]byte
	IPv6                     bool
	DNS                      bool
	StopRequested            bool
}
type hostRecovery struct {
	path    string
	lock    *os.File
	journal hostRecoveryJournal
}

func hostRecoveryPath() (string, error) {
	info, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("/run/tailscale-multi-profile-%d.recovery.json", info.Sys().(*syscall.Stat_t).Ino), nil
}

// The lock, not a PID liveness check, is the authority for recovery. It remains
// held through setup, all child runtime shutdowns, and final cleanup.
func openHostRecovery(o HostOptions) (_ *hostRecovery, exists bool, err error) {
	path, err := hostRecoveryPath()
	if err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, false, fmt.Errorf("host coordinator is already running: %w", err)
	}
	state, err := filepath.Abs(o.StatePath)
	if err != nil {
		return nil, false, err
	}
	dir, err := filepath.Abs(o.StateDir)
	if err != nil {
		return nil, false, err
	}
	r := &hostRecovery{path: path, lock: f, journal: hostRecoveryJournal{Version: 1, State: state, StateDir: dir, TunName: o.TunName, PID: os.Getpid()}}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, false, errors.New("unsafe host recovery journal")
	}
	bs, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	if err = json.Unmarshal(bs, &r.journal); err != nil {
		return nil, false, err
	}
	if r.journal.Version != 1 || r.journal.State != state || r.journal.StateDir != dir {
		return nil, false, errors.New("host recovery journal belongs to another state path or version")
	}
	for _, table := range r.journal.Tables {
		if table != hostRouteTable && (table <= hostIdentityTableBase || table > hostIdentityTableBase+hostIdentitySlots) {
			return nil, false, errors.New("invalid journaled host table")
		}
	}
	for _, rule := range r.journal.Rules {
		if rule.Priority < hostIdentityPriority || rule.Priority > hostRulePriority {
			return nil, false, errors.New("invalid journaled host rule")
		}
	}
	for path := range r.journal.Sysctls {
		if !slices.Contains(hostReplySysctls, path) {
			return nil, false, errors.New("invalid journaled host sysctl")
		}
	}
	return r, true, nil
}

// update writes intent before publishing it in memory or changing the kernel.
// A failed write must not let a later retry mistake unsaved intent for ownership.
func (r *hostRecovery) update(change func(*hostRecoveryJournal) bool) error {
	bs, err := json.Marshal(r.journal)
	if err != nil {
		return err
	}
	var next hostRecoveryJournal
	if err := json.Unmarshal(bs, &next); err != nil {
		return err
	}
	if !change(&next) {
		return nil
	}
	bs, err = json.Marshal(next)
	if err != nil {
		return err
	}
	if err := atomicfile.WriteFile(r.path, bs, 0600); err != nil {
		return err
	}
	r.journal = next
	return nil
}

func hostRuleSame(a, b netlink.Rule) bool {
	if a.Type == 0 {
		a.Type = unix.RTN_UNICAST
	}
	if b.Type == 0 {
		b.Type = unix.RTN_UNICAST
	}
	return reflect.DeepEqual(a, b)
}
func (h *hostNetwork) ownsRecoveredRule(rule netlink.Rule) bool {
	return h.recovery != nil && slices.ContainsFunc(h.recovery.journal.Rules, func(old netlink.Rule) bool { return hostRuleSame(old, rule) })
}
func (h *hostNetwork) ownsRecoveredTable(table int) bool {
	return h.recovery != nil && slices.Contains(h.recovery.journal.Tables, table)
}
func (h *hostNetwork) reserveRecoveryTable(table int) error {
	if h.recovery == nil || h.ownsRecoveredTable(table) {
		return nil
	}
	return h.recovery.update(func(j *hostRecoveryJournal) bool { j.Tables = append(j.Tables, table); return true })
}
func (h *hostNetwork) addHostRule(rule netlink.Rule) error {
	if h.recovery != nil {
		if err := h.recovery.update(func(j *hostRecoveryJournal) bool {
			if slices.ContainsFunc(j.Rules, func(old netlink.Rule) bool { return hostRuleSame(old, rule) }) {
				return false
			}
			j.Rules = append(j.Rules, rule)
			return true
		}); err != nil {
			return err
		}
	}
	current, err := netlink.RuleList(rule.Family)
	if err != nil {
		return err
	}
	for i := range current {
		current[i].Family = rule.Family
	} // RuleList does not populate Family
	if !slices.ContainsFunc(current, func(old netlink.Rule) bool { return hostRuleSame(old, rule) }) {
		if err := netlink.RuleAdd(&rule); err != nil {
			return err
		}
	}
	if !slices.ContainsFunc(h.rules, func(old netlink.Rule) bool { return hostRuleSame(old, rule) }) {
		h.rules = append(h.rules, rule)
	}
	return nil
}

// inspectHostRouting validates the whole reservation before a repair batch.
// Enumerate routes once per family, rather than rescanning a table for every
// destination. Protocol 253 is meaningful only inside our reserved tables.
// extraTables are preflighted before their first reservation or mutation.
func (h *hostNetwork) inspectHostRouting(extraTables ...int) (map[int][]netlink.Rule, error) {
	tables := map[int]bool{hostRouteTable: true}
	if h.recovery != nil {
		for _, table := range h.recovery.journal.Tables {
			tables[table] = true
		}
	}
	for _, identity := range h.identities {
		if identity.installed {
			tables[identity.table] = true
		}
	}
	for _, table := range extraTables {
		tables[table] = true
	}
	current := map[int][]netlink.Rule{}
	for _, family := range h.families() {
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return nil, err
		}
		for _, route := range routes {
			if h.routeInventory != nil && tables[route.Table] && route.Protocol == hostRouteProtocol {
				h.routeInventory[hostRouteKernelKey(route)] = route
			}
			if route.Table == 52 || tables[route.Table] && route.Protocol != hostRouteProtocol {
				return nil, fmt.Errorf("%w: foreign route in table %d: %v", errHostOwnershipConflict, route.Table, route)
			}
		}
		rules, err := netlink.RuleList(family)
		if err != nil {
			return nil, err
		}
		for i := range rules {
			rule := &rules[i]
			rule.Family = family // RuleList leaves this field unset.
			reserved := rule.Priority >= hostIdentityPriority && rule.Priority <= hostRulePriority || tables[rule.Table]
			if rule.Table == 52 || reserved && !slices.ContainsFunc(h.rules, func(owned netlink.Rule) bool { return hostRuleSame(owned, *rule) }) {
				return nil, fmt.Errorf("%w: unexpected policy rule %v", errHostOwnershipConflict, rule)
			}
		}
		current[family] = rules
	}
	return current, nil
}

// replaceHostRoute runs only after the caller has validated the routing
// reservation. Reconciliation serializes inventory and mutations under routeMu.
func (h *hostNetwork) replaceHostRoute(route *netlink.Route) error {
	route.Protocol = hostRouteProtocol
	key := hostRouteKernelKey(*route)
	if actual, ok := h.routeInventory[key]; ok && hostRouteKernelSame(*route, actual) {
		return nil
	}
	if err := netlink.RouteReplace(route); err != nil {
		return err
	}
	if h.routeInventory != nil {
		h.routeInventory[key] = *route
	}
	return nil
}
func (h *hostNetwork) recordRecoveryFirewall(rule hostFirewallRule) error {
	if h.recovery == nil {
		return nil
	}
	next := hostRecoveryRule{rule.bin, rule.table, rule.args}
	if slices.ContainsFunc(h.recovery.journal.Firewall, func(old hostRecoveryRule) bool { return reflect.DeepEqual(old, next) }) {
		return nil
	}
	return h.recovery.update(func(j *hostRecoveryJournal) bool {
		next := hostRecoveryRule{rule.bin, rule.table, slices.Clone(rule.args)}
		if slices.ContainsFunc(j.Firewall, func(old hostRecoveryRule) bool { return reflect.DeepEqual(old, next) }) {
			return false
		}
		j.Firewall = append(j.Firewall, next)
		return true
	})
}
func (h *hostNetwork) recordRecoveryChain(chain hostRecoveryChain) error {
	if h.recovery == nil || slices.Contains(h.recovery.journal.Chains, chain) {
		return nil
	}
	return h.recovery.update(func(j *hostRecoveryJournal) bool {
		if slices.Contains(j.Chains, chain) {
			return false
		}
		j.Chains = append(j.Chains, chain)
		return true
	})
}

func (h *hostNetwork) beginRecovery() (err error) {
	r, exists, err := openHostRecovery(h.opts)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			r.lock.Close()
			h.rules = nil
			h.routes = map[string]netlink.Route{}
			h.identityRoutes = map[string]netlink.Route{}
		}
	}()
	// Check the stable mark meanings before changing any saved kernel state.
	if err := h.checkMarkNamespace(); err != nil {
		return err
	}
	if exists {
		// Preserve blackholes and their policy rules while resetting the dead
		// owner's other resources. Startup never opens a main-table routing gap.
		if err := r.cleanup(h, true); err != nil {
			return err
		}
	}
	if err := r.update(func(j *hostRecoveryJournal) bool {
		j.PID = os.Getpid()
		j.StopRequested = false
		j.TunName = h.opts.TunName
		j.IPv6 = !h.disableIPv6
		return true
	}); err != nil {
		return err
	}
	h.recovery = r
	h.recoveredOwner = exists
	return nil
}

// CleanupHost removes only resources verified against this namespace's journal.
// It cannot run alongside a live coordinator or adopt another state directory.
func CleanupHost(o HostOptions) error {
	if os.Geteuid() != 0 {
		return errors.New("host cleanup requires root")
	}
	if o.StatePath == "" || o.StateDir == "" {
		return errors.New("host cleanup requires state and state directory")
	}
	h := &hostNetwork{opts: o}
	if h.opts.Logf == nil {
		return errors.New("host cleanup requires a logger")
	}
	r, exists, err := openHostRecovery(o)
	if err != nil {
		return err
	}
	defer r.lock.Close()
	if !exists {
		return nil
	}
	if o.PreserveOnFailure && !r.journal.StopRequested {
		return nil
	}
	if err := r.cleanup(h, false); err != nil {
		return err
	}
	return os.Remove(r.path)
}

func hostFirewallComment(args []string) string {
	for i, arg := range args {
		if arg == "--comment" && i+1 < len(args) {
			return strings.Trim(args[i+1], "\"")
		}
	}
	return ""
}
func normalizedFirewallTable(table string) string {
	if table == "" {
		return "filter"
	}
	return table
}

// cleanup validates the entire reservation before touching it. Foreign routes,
// rules or chain contents fail closed; no global routing/firewall flush is used.
func (r *hostRecovery) cleanup(h *hostNetwork, preserveGuards bool) error {
	if len(r.journal.Tables) == 0 && len(r.journal.Rules) == 0 && len(r.journal.Firewall) == 0 && len(r.journal.Chains) == 0 && len(r.journal.Sysctls) == 0 && !r.journal.DNS {
		return nil
	}
	var routes []netlink.Route
	families := []int{unix.AF_INET}
	if r.journal.IPv6 {
		families = append(families, unix.AF_INET6)
	}
	for _, table := range r.journal.Tables {
		for _, family := range families {
			actual, err := netlink.RouteListFiltered(family, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
			if err != nil {
				return err
			}
			for _, route := range actual {
				if route.Protocol != hostRouteProtocol {
					return fmt.Errorf("foreign route in journaled table %d", table)
				}
				if preserveGuards && route.Type != unix.RTN_BLACKHOLE {
					return fmt.Errorf("journaled table %d still has an active interface route", table)
				}
				if route.Dst == nil {
					prefix := netip.MustParsePrefix("0.0.0.0/0")
					if route.Family == unix.AF_INET6 {
						prefix = netip.MustParsePrefix("::/0")
					}
					route.Dst = prefixIPNet(prefix)
				}
				routes = append(routes, route)
			}
		}
	}
	var actualRules []netlink.Rule
	for _, family := range families {
		rules, err := netlink.RuleList(family)
		if err != nil {
			return err
		}
		for _, actual := range rules {
			actual.Family = family // RuleList leaves this field unset
			reserved := actual.Priority >= hostIdentityPriority && actual.Priority <= hostRulePriority || slices.Contains(r.journal.Tables, actual.Table)
			if reserved && !slices.ContainsFunc(r.journal.Rules, func(rule netlink.Rule) bool { return hostRuleSame(rule, actual) }) {
				return errors.New("foreign rule in host recovery reservation")
			}
			if reserved {
				actualRules = append(actualRules, actual)
			}
		}
	}
	snapshots := map[string]map[string][][]string{}
	for _, chain := range r.journal.Chains {
		if chain.Bin != "iptables" && chain.Bin != "ip6tables" || chain.Table != "filter" && chain.Table != "mangle" || !strings.HasPrefix(chain.Name, "tsmp-") || !strings.HasPrefix(chain.Tag, "tailscale-multi-profile") {
			return errors.New("invalid journaled firewall chain")
		}
		key := chain.Bin + "/" + chain.Table
		if snapshots[key] == nil {
			out, err := h.firewallOutput(chain.Bin, "-w", "-t", chain.Table, "-S")
			if err != nil {
				return err
			}
			snapshots[key] = parseOwnedFirewallTable(out)
		}
		for _, args := range snapshots[key][chain.Name] {
			if hostFirewallComment(args) != chain.Tag {
				return errors.New("foreign rule in journaled firewall chain")
			}
		}
	}
	for _, rule := range r.journal.Firewall {
		if rule.Bin != "iptables" && rule.Bin != "ip6tables" || !slices.Contains([]string{"", "filter", "mangle"}, rule.Table) || len(rule.Args) == 0 || !slices.Contains([]string{"INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING"}, rule.Args[0]) || !strings.HasPrefix(hostFirewallComment(rule.Args), "tailscale-multi-profile") {
			return errors.New("invalid journaled firewall hook")
		}
	}
	// Inspect hooks without parsing a -C rule whose jump target may already
	// have disappeared. nft-backed iptables reports that case as a syntax error.
	for _, rule := range r.journal.Firewall {
		key := rule.Bin + "/" + normalizedFirewallTable(rule.Table)
		if snapshots[key] == nil {
			out, err := h.firewallOutput(rule.Bin, "-w", "-t", normalizedFirewallTable(rule.Table), "-S")
			if err != nil {
				return err
			}
			snapshots[key] = parseOwnedFirewallTable(out)
		}
	}
	for key, table := range snapshots {
		for chain, actualRules := range table {
			if strings.HasPrefix(chain, "tsmp-") {
				continue
			}
			for _, actual := range actualRules {
				if !strings.HasPrefix(hostFirewallComment(actual), "tailscale-multi-profile") {
					continue
				}
				if !slices.ContainsFunc(r.journal.Firewall, func(rule hostRecoveryRule) bool {
					return key == rule.Bin+"/"+normalizedFirewallTable(rule.Table) && slices.Equal(canonicalOwnedRule(actual), canonicalOwnedRule(rule.Args))
				}) {
					return errors.New("unjournaled hook in host firewall reservation")
				}
			}
		}
	}
	var failures []error
	for i := len(r.journal.Firewall) - 1; i >= 0; i-- {
		rule := r.journal.Firewall[i]
		owned := hostFirewallRule{bin: rule.Bin, table: rule.Table, args: rule.Args}
		for _, actual := range snapshots[rule.Bin+"/"+normalizedFirewallTable(rule.Table)][rule.Args[0]] {
			if !slices.Equal(canonicalOwnedRule(actual), canonicalOwnedRule(rule.Args)) {
				continue
			}
			if err := h.runFirewall(rule.Bin, firewallArgs(owned, "-D")...); err != nil {
				failures = append(failures, err)
			}
		}
	}

	for _, chain := range r.journal.Chains {
		if _, exists := snapshots[chain.Bin+"/"+chain.Table][chain.Name]; !exists {
			continue
		}
		if err := h.runFirewall(chain.Bin, "-w", "-t", chain.Table, "-F", chain.Name); err != nil {
			failures = append(failures, err)
			continue
		}
		if err := h.runFirewall(chain.Bin, "-w", "-t", chain.Table, "-X", chain.Name); err != nil {
			failures = append(failures, err)
		}
	}
	for path, previous := range r.journal.Sysctls {
		if err := os.WriteFile(path, previous, 0600); err != nil {
			failures = append(failures, err)
		}
	}
	// A restart must retain the fail-closed stub while no replacement is
	// listening. The new configurator recovers the base DNS backup itself.
	if r.journal.DNS && !preserveGuards {
		var err error
		if h.dns != nil {
			err = h.dns.Close()
		} else {
			bus := eventbus.New()
			var config dns.OSConfigurator
			config, err = dns.NewOSConfigurator(h.opts.Logf, nil, bus, policyclient.Get(), nil, r.journal.TunName)
			if err == nil {
				err = config.Close()
			}
			bus.Close()
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	if preserveGuards && len(failures) != 0 {
		return errors.Join(failures...)
	}
	if preserveGuards {
		h.rules = slices.Clone(r.journal.Rules)
		for _, route := range routes {
			if bits, _ := route.Dst.Mask.Size(); bits == 0 && route.Table != hostRouteTable {
				route.Priority = 0
			} // kernel supplies an IPv6 default metric

			if route.Table == hostRouteTable {
				key := route.Dst.String()
				if route.Priority == 200 {
					key += "#reserved"
				} else if route.Priority == 100 {
					key += "#guard"
				}
				h.routes[key] = route
			} else {
				h.identityRoutes[fmt.Sprintf("%d:%s:%d", route.Table, route.Dst, route.Priority)] = route
			}
		}
	} else {
		for _, route := range routes {
			if err := netlink.RouteDel(&route); err != nil && !errors.Is(err, unix.ESRCH) {
				failures = append(failures, err)
			}
		}
		for i := len(actualRules) - 1; i >= 0; i-- {
			if err := netlink.RuleDel(&actualRules[i]); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

// watchOrderlyStop writes intent as soon as the caller cancels, independently
// of engine shutdown. Internal coordinator failures cancel a different context
// and must never authorize a service hook to release crash guards.
func (h *hostNetwork) watchOrderlyStop(ctx context.Context) func() error {
	record := sync.OnceValue(func() error {
		h.routeMu.Lock()
		defer h.routeMu.Unlock()
		return h.recovery.update(func(j *hostRecoveryJournal) bool {
			if j.StopRequested {
				return false
			}
			j.StopRequested = true
			return true
		})
	})
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
			record()
		case <-stop:
		}
	}()
	return func() error {
		close(stop)
		<-done
		if ctx.Err() != nil {
			return record()
		}
		return nil
	}
}
