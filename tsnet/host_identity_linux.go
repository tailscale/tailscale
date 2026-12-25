// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/atomicfile"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/types/key"
)

const hostIdentityMask = 0x7f000000
const hostIdentityPriority = hostRulePriority - 2
const hostIdentityTableBase = 6000
const hostIdentitySlots = 127

var errHostIdentitySlots = errors.New("host identity slots exhausted; existing allocations cannot be reused")

type hostFirewallChain struct{ bin, name, table string }

type hostIdentity struct {
	table, mark int
	name        string
	active      bool
	installed   bool
}

func (h *hostNetwork) putIdentityRoute(r netlink.Route) error {
	key := fmt.Sprintf("%d:%s:%d", r.Table, r.Dst, r.Priority)
	if old, ok := h.identityRoutes[key]; !ok || !routeSame(old, r) || h.refreshKernel {
		if err := h.replaceHostRoute(&r); err != nil {
			return err
		}
		h.identityRoutes[key] = r
	}
	h.identityWanted[key] = true
	return nil
}

func (h *hostNetwork) ensureIdentity(s *Server, name string, available bool) (*hostIdentity, error) {
	id, err := h.identityKey(s)
	if err != nil {
		return nil, err
	}
	if id == "" {
		return nil, nil
	}
	identity := h.identities[id]
	if identity == nil {
		if len(h.identities) >= hostIdentitySlots {
			return nil, errHostIdentitySlots
		}
		number := len(h.identities) + 1
		identity = &hostIdentity{table: hostIdentityTableBase + number, mark: number << 24}
		h.identities[id] = identity
		if err := h.saveIdentityAllocations(); err != nil {
			delete(h.identities, id)
			return nil, err
		}
	}
	identity.name = name
	if !identity.installed {
		if err := h.installIdentityTable(identity); err != nil {
			return nil, err
		}
	}
	if available && (!identity.active || h.refreshFirewall) {
		if err := h.identityFirewall(identity); err != nil {
			return nil, err
		}
		// Strict rp_filter must include the restored identity mark in its lookup.
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/src_valid_mark", []byte("1\n"), 0600); err != nil {
			return nil, err
		}
		identity.active = true
	}
	return identity, nil
}

// hostIdentityKey binds a slot to the control realm and stable node, not only
// the short catalog ID, which may be reused after deletion.
func hostIdentityKey(s *Server) string {
	id, _ := hostIdentityKeys(s)
	return id
}

// The second key is the legacy spelling used before realm normalization.
// Existing allocations retain that spelling so their conntrack marks and the
// recovery manifest keep the same meaning across an upgrade.
func hostIdentityKeys(s *Server) (canonical, legacy string) {
	id := s.lb.CurrentProfile().ID()
	prefs := s.lb.Prefs()
	if id == "" || !prefs.Valid() || !prefs.Persist().Valid() || prefs.Persist().NodeID() == "" {
		return "", ""
	}
	control := prefs.ControlURL()
	if control == "" || ipn.IsLoginServerSynonym(control) {
		control = ipn.DefaultControlURL
	}
	key := func(realm string) string {
		fingerprint := sha256.Sum256([]byte(realm + "\x00" + string(prefs.Persist().NodeID())))
		return fmt.Sprintf("%s:%x", id, fingerprint[:])
	}
	if control == ipn.DefaultControlURL {
		legacy = key("https://login.tailscale.com")
	}
	return key(control), legacy
}

func (h *hostNetwork) identityKey(s *Server) (string, error) {
	canonical, legacy := hostIdentityKeys(s)
	if legacy != "" && h.identities[legacy] != nil {
		if h.identities[canonical] != nil {
			// Old code could allocate both spellings. Choosing either would
			// silently retire the other's live marks; require explicit recovery.
			return "", fmt.Errorf("%w: equivalent control realms have distinct identity allocations", errHostOwnershipConflict)
		}
		return legacy, nil
	}
	return canonical, nil
}

// loadIdentityAllocations retains mark meanings across daemon restarts. Deleted
// profile IDs keep their slots, so live conntrack entries can never be reassigned.
func (h *hostNetwork) loadIdentityAllocations() error {
	path := filepath.Join(h.opts.StateDir, "multi-profile-host-identities.json")
	bs, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var slots map[string]int
	if err := json.Unmarshal(bs, &slots); err != nil {
		return err
	}
	used := map[int]bool{}
	for id, number := range slots {
		if id == "" || number < 1 || number > hostIdentitySlots || used[number] {
			return errors.New("invalid saved host identity allocation")
		}
		used[number] = true
		h.identities[id] = &hostIdentity{table: hostIdentityTableBase + number, mark: number << 24}
	}
	// Allocations are dense and append-only. Do not reuse a deleted slot.
	for i := 1; i <= len(slots); i++ {
		if !used[i] {
			return errors.New("invalid host identity allocation gap")
		}
	}
	return nil
}
func (h *hostNetwork) saveIdentityAllocations() error {
	slots := map[string]int{}
	for id, identity := range h.identities {
		slots[id] = identity.mark >> 24
	}
	bs, err := json.Marshal(slots)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(h.opts.StateDir, 0700); err != nil {
		return err
	}
	if err := atomicfile.WriteFile(filepath.Join(h.opts.StateDir, "multi-profile-host-identities.json"), bs, 0600); err != nil {
		return err
	}
	return h.writeIdentityManifest()
}
func (h *hostNetwork) installIdentityTable(identity *hostIdentity) error {
	if _, err := h.inspectHostRouting(identity.table); err != nil {
		return err
	}
	for _, family := range h.families() {
		existing, err := netlink.RouteListFiltered(family, &netlink.Route{Table: identity.table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		if len(existing) != 0 && !h.ownsRecoveredTable(identity.table) {
			return fmt.Errorf("%w: identity table %d is occupied", errHostOwnershipConflict, identity.table)
		}
	}
	if err := h.reserveRecoveryTable(identity.table); err != nil {
		return err
	}
	for _, prefix := range []string{"0.0.0.0/0", "::/0"} {
		if h.disableIPv6 && strings.Contains(prefix, ":") {
			continue
		}
		if err := h.putIdentityRoute(netlink.Route{Table: identity.table, Dst: prefixIPNet(netip.MustParsePrefix(prefix)), Type: unix.RTN_BLACKHOLE}); err != nil {
			return err
		}
	}
	for _, family := range h.families() {
		r := netlink.NewRule()
		r.Family, r.Priority, r.Table, r.Mark, r.Mask = family, hostIdentityPriority, identity.table, identity.mark, hostIdentityMask
		if err := h.addHostRule(*r); err != nil {
			return err
		}
	}
	identity.installed = true
	return nil
}

// identityFirewall marks both directions of a connection. Conflicting tuples
// retain their first identity and are rejected on a different profile interface.
func (h *hostNetwork) identityFirewall(identity *hostIdentity) error {
	mark := fmt.Sprintf("%#x/%#x", identity.mark, hostIdentityMask)
	zero := fmt.Sprintf("0/%#x", hostIdentityMask)
	mask := fmt.Sprintf("%#x", hostIdentityMask)
	tag := fmt.Sprintf("tailscale-multi-profile-id-%d", identity.table)
	for _, bin := range h.firewallBinaries() {
		chain := fmt.Sprintf("tsmp-%d", identity.table)
		// Build ordered private chains before publishing their hooks. Replacing
		// a chain is one atomic table commit, never an empty live chain.
		if err := h.reconcileOwnedChain(bin, "filter", chain, [][]string{
			{"-m", "connmark", "--mark", mark, "-j", "ACCEPT"},
			{"-j", "DROP"},
		}, tag); err != nil {
			return err
		}
		if err := h.reconcileOwnedChain(bin, "mangle", chain, [][]string{
			{"-m", "connmark", "--mark", zero, "-j", "CONNMARK", "--set-xmark", mark},
			{"-j", "CONNMARK", "--restore-mark", "--nfmask", mask, "--ctmask", mask},
		}, tag); err != nil {
			return err
		}
		specs := []hostFirewallRule{
			{bin: bin, table: "mangle", args: []string{"OUTPUT", "-m", "mark", "--mark", "0/0xff0000", "-j", "CONNMARK", "--restore-mark", "--nfmask", mask, "--ctmask", mask}},
			{bin: bin, table: "mangle", args: []string{"PREROUTING", "-i", identity.name, "-j", chain}},
			{bin: bin, table: "mangle", args: []string{"POSTROUTING", "-o", identity.name, "-m", "connmark", "--mark", zero, "-j", "CONNMARK", "--set-xmark", mark}},
			{bin: bin, args: []string{"INPUT", "-i", identity.name, "-j", chain}},
			{bin: bin, args: []string{"OUTPUT", "-o", identity.name, "-m", "connmark", "!", "--mark", zero, "-m", "connmark", "!", "--mark", mark, "-j", "DROP"}},
		}
		// These OUTPUT rules are global and share one reserved ownership tag.
		specs[0].args = append(specs[0].args, "-m", "comment", "--comment", "tailscale-multi-profile-restore")
		for i, r := range specs {
			if i != 0 {
				r.args = append(r.args, "-m", "comment", "--comment", tag)
			}
			if err := h.installOwnedFirewallRule(r); err != nil {
				return err
			}
		}
		source := "100.64.0.0/10"
		if bin == "ip6tables" {
			source = "fd7a:115c:a1e0::/48"
		}
		spoof := []string{"INPUT", "!", "-i", "lo", "-s", source, "-m", "mark", "--mark", zero}
		if bin == "iptables" {
			spoof = append(spoof, "-m", "iprange", "!", "--src-range", "100.115.92.0-100.115.93.255")
		}
		spoof = append(spoof, "-j", "DROP", "-m", "comment", "--comment", "tailscale-multi-profile-spoof")
		if err := h.installOwnedFirewallRule(hostFirewallRule{bin: bin, args: spoof}); err != nil {
			return err
		}
	}
	return nil
}

func (h *hostNetwork) retireIdentityRules(n *Network) error {
	active := map[string]bool{}
	for _, m := range n.members {
		id, err := h.identityKey(m.server)
		if err != nil {
			return err
		}
		active[id] = true
	}
	for id, identity := range h.identities {
		if active[id] || !identity.active {
			continue
		}
		tag := fmt.Sprintf("tailscale-multi-profile-id-%d", identity.table)
		for i := len(h.firewallRules) - 1; i >= 0; i-- {
			r := h.firewallRules[i]
			if !slices.Contains(r.args, tag) {
				continue
			}
			if err := h.runFirewall(r.bin, firewallArgs(r, "-D")...); err != nil {
				return err
			}
			h.firewallRules = slices.Delete(h.firewallRules, i, i+1)
		}
		// Remove detached interfaces' base guards as well as their identity rules.
		inUse := false
		for _, m := range n.members {
			name, err := m.server.Tun.Name()
			if err == nil && name == identity.name {
				inUse = true
			}
		}
		if !inUse {
			for i := len(h.firewallRules) - 1; i >= 0; i-- {
				r := h.firewallRules[i]
				if !slices.Contains(r.args, identity.name) || !slices.Contains(r.args, "tailscale-multi-profile") {
					continue
				}
				if err := h.runFirewall(r.bin, firewallArgs(r, "-D")...); err != nil {
					return err
				}
				h.firewallRules = slices.Delete(h.firewallRules, i, i+1)
			}
			delete(h.firewalled, identity.name)
			delete(h.addresses, identity.name)
			delete(h.addressLinks, identity.name)
		}
		chainName := fmt.Sprintf("tsmp-%d", identity.table)
		for i := len(h.firewallChains) - 1; i >= 0; i-- {
			chain := h.firewallChains[i]
			if chain.name != chainName {
				continue
			}
			if err := h.runFirewall(chain.bin, "-w", "-t", chain.table, "-X", chain.name); err != nil {
				return err
			}
			h.firewallChains = slices.Delete(h.firewallChains, i, i+1)
		}
		identity.active = false
	}
	return nil
}

func (h *hostNetwork) reconcileIdentityRoutes(n *Network) error {
	for _, identity := range h.identities {
		for _, prefix := range []string{"0.0.0.0/0", "::/0"} {
			if h.disableIPv6 && strings.Contains(prefix, ":") {
				continue
			}
			if err := h.putIdentityRoute(netlink.Route{Table: identity.table, Dst: prefixIPNet(netip.MustParsePrefix(prefix)), Type: unix.RTN_BLACKHOLE}); err != nil {
				return err
			}
		}
	}
	for key, r := range h.identityRoutes {
		if h.identityWanted[key] {
			continue
		}
		if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENODEV) {
			return err
		}
		delete(h.identityRoutes, key)
	}
	return nil
}

// WhoIsBackend selects identity for the system LocalAPI. An address alone is
// insufficient under overlap, even when routing currently has a preference.
func (h *hostNetwork) WhoIsBackend(address string) (*ipnlocal.LocalBackend, error) {
	n := h.network.load()
	if n == nil {
		return nil, errors.New("network unavailable")
	}
	var matches []*ipnlocal.LocalBackend
	if strings.HasPrefix(address, "nodekey:") {
		var nodeKey key.NodePublic
		if err := nodeKey.UnmarshalText([]byte(address)); err != nil {
			return nil, err
		}
		for _, m := range n.members {
			if _, _, ok := m.server.lb.WhoIsNodeKey(nodeKey); ok {
				matches = append(matches, m.server.lb)
			}
		}
	} else {
		ip, err := netip.ParseAddr(address)
		if err != nil {
			ipp, e := netip.ParseAddrPort(address)
			if e != nil {
				return nil, e
			}
			ip = ipp.Addr()
		}
		for _, pending := range n.pending {
			for _, prefix := range pending.claim.Routes {
				if prefix.Contains(ip) {
					return nil, errors.New("identity is awaiting restoration")
				}
			}
		}
		for _, candidate := range n.IPRoute(ip).Candidates {
			matches = append(matches, n.members[candidate.Member].server.lb)
		}
	}
	if len(matches) != 1 || matches[0].State() != ipn.Running {
		return nil, errors.New("identity is ambiguous, offline, or unknown")
	}
	return matches[0], nil
}

// StatusBackend selects an attached profile's backend for the system LocalAPI
// by exact profile ID or unambiguous attached profile name.
func (h *hostNetwork) StatusBackend(selector string) (*ipnlocal.LocalBackend, error) {
	n := h.network.load()
	if n == nil {
		return nil, errors.New("network unavailable")
	}
	for _, m := range n.members {
		if m.server != nil && m.server.lb != nil && string(m.server.lb.CurrentProfile().ID()) == selector {
			return m.server.lb, nil
		}
	}
	for _, pending := range n.pending {
		if string(pending.id) == selector {
			return nil, fmt.Errorf("profile %q is awaiting restoration", selector)
		}
	}
	var match *ipnlocal.LocalBackend
	for _, m := range n.members {
		if m.server == nil || m.server.lb == nil {
			continue
		}
		if m.server.lb.CurrentProfile().Name() == selector {
			if match != nil {
				return nil, fmt.Errorf("profile name %q is ambiguous; use its ID", selector)
			}
			match = m.server.lb
		}
	}
	if match != nil {
		return match, nil
	}
	return nil, fmt.Errorf("profile %q is not attached", selector)
}

// enableReplyMarks makes accepted TCP sockets inherit the ingress identity and
// makes kernel-generated replies (including ICMP) reflect their request mark.
var hostReplySysctls = []string{"/proc/sys/net/ipv4/tcp_fwmark_accept", "/proc/sys/net/ipv4/fwmark_reflect", "/proc/sys/net/ipv6/fwmark_reflect", "/proc/sys/net/ipv4/conf/all/src_valid_mark"}

func (h *hostNetwork) enableReplyMarks() error {
	previous := map[string][]byte{}
	for _, path := range hostReplySysctls {
		if h.disableIPv6 && strings.Contains(path, "ipv6") {
			continue
		}
		value, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		previous[path] = value
	}
	if h.recovery != nil {
		if err := h.recovery.update(func(j *hostRecoveryJournal) bool {
			changed := false
			if j.Sysctls == nil {
				j.Sysctls = map[string][]byte{}
			}
			for path, value := range previous {
				if _, known := j.Sysctls[path]; !known {
					j.Sysctls[path] = value
					changed = true
				}
			}
			return changed
		}); err != nil {
			return err
		}
		previous = h.recovery.journal.Sysctls
	}
	h.sysctls = previous
	for path := range previous {
		if h.disableIPv6 && strings.Contains(path, "ipv6") {
			continue
		}
		if err := os.WriteFile(path, []byte("1\n"), 0600); err != nil {
			return err
		}
	}
	return nil
}

// A namespace-wide manifest prevents a different state directory from reusing
// marks still held by live kernel connections from a previous coordinator.
type hostIdentityManifest struct {
	State string
	Slots map[int]string
}

func (h *hostNetwork) currentIdentityManifest() hostIdentityManifest {
	state, _ := filepath.Abs(h.opts.StatePath)
	manifest := hostIdentityManifest{State: state, Slots: map[int]string{}}
	for id, identity := range h.identities {
		manifest.Slots[identity.mark] = id
	}
	return manifest
}
func (h *hostNetwork) writeIdentityManifest() error {
	if h.identityManifest == "" {
		return nil
	}
	bs, err := json.Marshal(h.currentIdentityManifest())
	if err != nil {
		return err
	}
	return atomicfile.WriteFile(h.identityManifest, bs, 0600)
}
func (h *hostNetwork) checkMarkNamespace() error {
	info, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return err
	}
	h.identityManifest = fmt.Sprintf("/run/tailscale-multi-profile-%d.json", info.Sys().(*syscall.Stat_t).Ino)
	var old hostIdentityManifest
	if bs, err := os.ReadFile(h.identityManifest); err == nil {
		if err := json.Unmarshal(bs, &old); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	desired := h.currentIdentityManifest()
	for _, family := range h.families() {
		flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.InetFamily(family))
		if err != nil {
			return err
		}
		for _, flow := range flows {
			mark := int(flow.Mark) & hostIdentityMask
			if mark == 0 {
				continue
			}
			if old.State != desired.State || desired.Slots[mark] == "" || old.Slots[mark] != desired.Slots[mark] {
				return errors.New("reserved conntrack marks belong to another or unknown host coordinator")
			}
		}
	}
	return h.writeIdentityManifest()
}

// reconcileOwnedChain repairs membership AND order in a reserved private chain.
// --noflush preserves administrator chains; only this owned chain is replaced.
// iptables-restore commits atomically, so repair never opens an ingress window.
func (h *hostNetwork) reconcileOwnedChain(bin, table, chain string, specs [][]string, tag string) error {
	actual, exists, err := h.ownedChainSnapshot(bin, table, chain)
	if err != nil {
		return err
	}
	if exists {
		owned := slices.Contains(h.firewallChains, hostFirewallChain{bin, chain, table})
		if !owned {
			return fmt.Errorf("%w: refusing to adopt existing chain %s", errHostOwnershipConflict, chain)
		}
		for _, rule := range actual {
			if hostFirewallComment(rule) != tag {
				return fmt.Errorf("%w: foreign content in owned chain %s", errHostOwnershipConflict, chain)
			}
		}
	}
	if err := h.recordRecoveryChain(hostRecoveryChain{Bin: bin, Name: chain, Table: table, Tag: tag}); err != nil {
		return err
	}
	if !exists {
		if err := h.runFirewall(bin, "-w", "-t", table, "-N", chain); err != nil {
			return err
		}
	}
	owned := hostFirewallChain{bin, chain, table}
	if !slices.Contains(h.firewallChains, owned) {
		h.firewallChains = append(h.firewallChains, owned)
	}

	var rules []hostFirewallRule
	for _, spec := range specs {
		args := append([]string{chain}, spec...)
		args = append(args, "-m", "comment", "--comment", tag)
		rules = append(rules, hostFirewallRule{bin: bin, table: table, args: args})
	}
	ordered := len(actual) == len(rules)
	for i, r := range rules {
		if !ordered {
			break
		}
		ordered = slices.Equal(canonicalOwnedRule(actual[i]), canonicalOwnedRule(r.args))
	}
	if !ordered {
		var input strings.Builder
		fmt.Fprintf(&input, "*%s\n-F %s\n", table, chain)
		for _, r := range rules {
			fmt.Fprintf(&input, "-A %s\n", strings.Join(r.args, " "))
		}
		input.WriteString("COMMIT\n")
		if h.firewallRestore != nil {
			err = h.firewallRestore(bin+"-restore", input.String())
		} else {
			ctx, cancel := h.firewallContext()
			defer cancel()
			cmd := exec.CommandContext(ctx, bin+"-restore", "--wait", "5", "--noflush")
			cmd.Stdin = strings.NewReader(input.String())
			out, runErr := cmd.CombinedOutput()
			if runErr != nil {
				err = fmt.Errorf("%s-restore: %s: %w", bin, out, runErr)
			}
		}
		if err != nil {
			return err
		}
	}
	if snapshot := h.firewallSnapshot[bin+"/"+table]; snapshot != nil {
		snapshot[chain] = nil
		for _, r := range rules {
			snapshot[chain] = append(snapshot[chain], r.args)
		}
	}
	for _, r := range rules {
		if !slices.ContainsFunc(h.firewallRules, func(old hostFirewallRule) bool {
			return old.bin == r.bin && old.table == r.table && slices.Equal(old.args, r.args)
		}) {
			h.firewallRules = append(h.firewallRules, r)
		}
	}
	return nil
}

// canonicalOwnedRule compares the fixed vocabulary used by coordinator rules.
// iptables moves comments before targets and prints marks in hexadecimal.
// Sorting option/value groups preserves duplicate matches and their negations.
func canonicalOwnedRule(args []string) []string {
	out := []string{args[0]}
	negate := false
	for i := 1; i < len(args); i++ {
		arg := strings.Trim(args[i], "\"")
		if arg == "!" {
			negate = true
			continue
		}
		group := arg
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && args[i+1] != "!" {
			i++
			value := strings.Trim(args[i], "\"")
			if arg == "--mark" || arg == "--set-xmark" || arg == "--nfmask" || arg == "--ctmask" {
				parts := strings.Split(value, "/")
				for j, p := range parts {
					if n, err := strconv.ParseUint(p, 0, 32); err == nil {
						parts[j] = fmt.Sprintf("%#x", n)
					}
				}
				value = strings.Join(parts, "/")
			}
			group += " " + value
		}
		if negate {
			group = "! " + group
			negate = false
		}
		out = append(out, group)
	}
	slices.Sort(out[1:])
	return out
}

func (h *hostNetwork) ownedChainSnapshot(bin, table, chain string) ([][]string, bool, error) {
	if snapshot := h.firewallSnapshot[bin+"/"+table]; snapshot != nil {
		rules, exists := snapshot[chain]
		return rules, exists, nil
	}
	out, err := h.firewallOutput(bin, "-w", "-t", table, "-S", chain)
	if err != nil {
		var exited interface{ ExitCode() int }
		if errors.As(err, &exited) && exited.ExitCode() == 1 {
			return nil, false, nil
		}
		return nil, false, err
	}
	return parseOwnedFirewallTable(out)[chain], true, nil
}

func parseOwnedFirewallTable(out []byte) map[string][][]string {
	table := map[string][][]string{}
	for _, line := range strings.Split(string(out), "\n") {
		args := strings.Fields(line)
		if len(args) < 2 {
			continue
		}
		switch args[0] {
		case "-N", "-P":
			if _, exists := table[args[1]]; !exists {
				table[args[1]] = nil
			}
		case "-A":
			table[args[1]] = append(table[args[1]], args[1:])
		}
	}
	return table
}
