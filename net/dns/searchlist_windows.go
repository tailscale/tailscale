// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"tailscale.com/envknob"
	"tailscale.com/health"
	"tailscale.com/types/logger"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/set"
)

const (
	searchListRegBase       = `SOFTWARE\Tailscale IPN`
	searchListModeValue     = "SearchListMode"
	searchListOwnedValue    = "SearchListOwned"
	searchListGPOOwnedValue = "SearchListGPOOwned"

	searchListLocalKey = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`
	searchListGPOKey   = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`

	searchListValueName       = "SearchList"
	primaryDNSSuffixValueName = "PrimaryDnsSuffix"
	domainValueName           = "Domain"
	useDevolutionValueName    = "UseDomainNameDevolution"
	devolutionLevelValueName  = "DomainNameDevolutionLevel"
)

// disableGPOSearchListMerge allows operators to opt out of merging Tailscale
// search domains into an existing Group Policy DNS SearchList.
var disableGPOSearchListMerge = envknob.RegisterBool("TS_DEBUG_DISABLE_GPO_SEARCHLIST_MERGE")

// gpoSearchListMergeWarnable warns when Windows Group Policy defines a DNS
// SearchList that Tailscale could not merge its search domains into.
var gpoSearchListMergeWarnable = health.Register(&health.Warnable{
	Code:  "dns-windows-gpo-searchlist-merge-failed",
	Title: "Group Policy DNS search list conflict",
	Text: func(args health.Args) string {
		return fmt.Sprintf("Tailscale could not merge its search domains into the Group Policy DNS search list (%v); short MagicDNS names may not resolve.", args[health.ArgError])
	},
	Severity:  health.SeverityMedium,
	DependsOn: []*health.Warnable{health.NetworkStatusWarnable},
})

type searchListMode string

const (
	searchListModeNone     searchListMode = ""
	searchListModeImplicit searchListMode = "implicit"
	searchListModeExplicit searchListMode = "explicit"
)

type searchListWAL struct {
	Mode  searchListMode
	Owned []string
}

type searchListOSInfo struct {
	PrimaryDNSSuffix        string
	ForestRoot              string // from DsGetDcNameW; empty on workgroup / non-AD hosts
	UseDomainNameDevolution bool   // defaults to true when absent in Windows registry
	DevolutionLevel         int    // 0 if unset/automatic; >=2 when explicitly configured
}

type searchListAdapter struct {
	Name        string
	IfIndex     uint32
	Metric      uint32
	Connected   bool
	IsTailscale bool
	DNSServers  []netip.Addr
	Suffixes    []string
}

// searchListBackend abstracts Windows registry, Win32 DNS settings, AD forest,
// and adapter enumeration so searchListManager can be unit-tested thoroughly
// without mutating the live host registry.
type searchListBackend interface {
	GetLocalSearchList() (string, error)
	SetLocalSearchList(searchList string) error

	GetGPOSearchList() (value string, exists bool, err error)
	SetGPOSearchList(searchList string) error

	ReadLocalWAL() (searchListWAL, error)
	WriteLocalWAL(wal searchListWAL) error
	DeleteLocalWAL() error

	ReadGPOWAL() ([]string, error)
	WriteGPOWAL(owned []string) error
	DeleteGPOWAL() error

	OSInfo() (searchListOSInfo, error)
	Adapters() ([]searchListAdapter, error)
}

// searchListManager manages the Windows global DNS suffix SearchList (and,
// when already defined by Group Policy, the GPO DNS SearchList) using a
// crash-safe write-ahead log in HKLM\SOFTWARE\Tailscale IPN.
//
// Invariants:
//   - Owned ∩ Foreign == ∅
//   - CurrentlyInjected ⊆ Owned
//   - HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Domain is never modified or deleted.
//   - HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\SearchList is never created unless
//     Group Policy already created it with a non-empty value.
type searchListManager struct {
	logf    logger.Logf
	health  *health.Tracker // may be nil
	backend searchListBackend

	mu            sync.Mutex
	activeDomains []string
	closed        bool
}

func newSearchListManager(logf logger.Logf, health *health.Tracker, tsGUID string, tsLUID winipcfg.LUID) *searchListManager {
	return newSearchListManagerWithBackend(logf, health, &windowsSearchListBackend{
		logf:   logf,
		tsGUID: tsGUID,
		tsLUID: tsLUID,
	})
}

func newSearchListManagerWithBackend(logf logger.Logf, health *health.Tracker, backend searchListBackend) *searchListManager {
	return &searchListManager{
		logf:    logf,
		health:  health,
		backend: backend,
	}
}

// Recover cleans up any SearchList entries left behind by an unclean previous
// shutdown using the persisted WAL. It is a no-op when no WAL state exists.
func (s *searchListManager) Recover() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, localErr := s.teardownLocalLocked(true)
	_, gpoErr := s.teardownGPOLocked(true)
	return errors.Join(localErr, gpoErr)
}

// Set updates the active Tailscale search domains and reconciles both the local
// global SearchList and (if present and non-empty) the GPO SearchList.
//
// When len(domains) == 0, Tailscale becomes inactive: any previously owned
// entries are stripped and Foreign entries (or "" in implicit mode) are restored.
// If Tailscale was already inactive with no WAL state, Set(nil) is a pure no-op.
//
// Local SearchList errors are returned directly. GPO SearchList merge failures
// are logged and surfaced via gpoSearchListMergeWarnable without failing local
// DNS configuration.
func (s *searchListManager) Set(domains []dnsname.FQDN) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}
	s.activeDomains = normalizeFQDNs(domains)
	_, localErr, _ := s.reconcileLocked()
	return localErr
}

// Sync re-reconciles the global SearchList against current OS adapters,
// PrimaryDnsSuffix/devolution state, and Group Policy SearchList when active.
// It reports whether any SearchList write occurred.
func (s *searchListManager) Sync() (changed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed || len(s.activeDomains) == 0 {
		return false, nil
	}
	changed, localErr, _ := s.reconcileLocked()
	return changed, localErr
}

// Close marks the manager closed and tears down any owned SearchList entries.
func (s *searchListManager) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.closed = true
	s.activeDomains = nil
	_, localErr, gpoErr := s.reconcileLocked()
	return errors.Join(localErr, gpoErr)
}

func (s *searchListManager) setGPOHealthy() {
	if s.health != nil {
		s.health.SetHealthy(gpoSearchListMergeWarnable)
	}
}

func (s *searchListManager) setGPOUnhealthy(err error) {
	if s.health != nil {
		s.health.SetUnhealthy(gpoSearchListMergeWarnable, health.Args{health.ArgError: err.Error()})
	}
}

func (s *searchListManager) reconcileLocked() (changed bool, localErr, gpoErr error) {
	var localChanged, gpoChanged bool
	if len(s.activeDomains) == 0 {
		localChanged, localErr = s.teardownLocalLocked(false)
		gpoChanged, gpoErr = s.teardownGPOLocked(false)
	} else {
		localChanged, localErr = s.reconcileLocalLocked(s.activeDomains)
		gpoChanged, gpoErr = s.reconcileGPOLocked(s.activeDomains)
	}
	return localChanged || gpoChanged, localErr, gpoErr
}

func (s *searchListManager) teardownLocalLocked(recovery bool) (bool, error) {
	wal, err := s.backend.ReadLocalWAL()
	if err != nil {
		return false, fmt.Errorf("reading local SearchList WAL: %w", err)
	}
	if wal.Mode == searchListModeNone && len(wal.Owned) == 0 {
		return false, nil
	}

	curRaw, err := s.backend.GetLocalSearchList()
	if err != nil {
		return false, fmt.Errorf("reading local SearchList: %w", err)
	}
	curList := parseSearchList(curRaw)
	foreign := extractForeign(curList, wal.Owned)

	var changed bool
	if containsAnyOwned(curList, wal.Owned) {
		nextRaw := strings.Join(foreign, ",")
		if err := s.backend.SetLocalSearchList(nextRaw); err != nil {
			// Do not clear WAL on apply error so recovery can retry.
			return false, fmt.Errorf("restoring local SearchList: %w", err)
		}
		changed = true
		if recovery {
			s.logf("searchlist: recovered local SearchList %q -> %q (mode=%s)", curRaw, nextRaw, wal.Mode)
		} else {
			s.logf("searchlist: cleared local SearchList %q -> %q (mode=%s)", curRaw, nextRaw, wal.Mode)
		}
	}

	if err := s.backend.DeleteLocalWAL(); err != nil {
		return changed, fmt.Errorf("deleting local SearchList WAL: %w", err)
	}
	return changed, nil
}

func (s *searchListManager) reconcileLocalLocked(tsDomains []string) (bool, error) {
	wal, err := s.backend.ReadLocalWAL()
	if err != nil {
		return false, fmt.Errorf("reading local SearchList WAL: %w", err)
	}
	curRaw, err := s.backend.GetLocalSearchList()
	if err != nil {
		return false, fmt.Errorf("reading local SearchList: %w", err)
	}

	curList := parseSearchList(curRaw)
	foreign := extractForeign(curList, wal.Owned)
	foreignSet := normalizedDomainSet(foreign)

	mode := wal.Mode
	if mode != searchListModeImplicit && mode != searchListModeExplicit {
		if len(foreign) == 0 {
			mode = searchListModeImplicit
		} else {
			mode = searchListModeExplicit
		}
	}

	var nextList []string
	switch mode {
	case searchListModeImplicit:
		osInfo, err := s.backend.OSInfo()
		if err != nil {
			s.logf("searchlist: reading OS DNS info failed (continuing with empty OS info): %v", err)
		}
		adapters, err := s.backend.Adapters()
		if err != nil {
			s.logf("searchlist: enumerating adapters failed (continuing without adapter suffixes): %v", err)
		}
		osSuffixes := synthesizeOSSuffixes(osInfo, adapters)
		nextList = dedupDomains(tsDomains, foreign, osSuffixes)
	case searchListModeExplicit:
		nextList = dedupDomains(tsDomains, foreign)
	}

	newOwned := make([]string, 0, len(nextList))
	for _, d := range nextList {
		norm := normalizeSearchDomain(d)
		if !foreignSet.Contains(norm) {
			newOwned = append(newOwned, norm)
		}
	}

	// Idempotent no-op and anti-ping-pong guard:
	// If the current SearchList already contains the exact same domain set
	// (without duplicates) and Owned is unchanged, do not rewrite just to
	// fight an external process over ordering.
	sameSet := len(curList) == len(nextList) && sameDomainSet(curList, nextList)
	sameOwned := sameDomainSet(newOwned, wal.Owned)
	if sameSet && sameOwned && (wal.Mode == mode || (wal.Mode == searchListModeNone && len(newOwned) == 0)) {
		if !slices.Equal(curList, nextList) {
			s.logf("searchlist: external reorder detected (%q); skipping write to avoid ping-pong", curRaw)
		}
		return false, nil
	}

	// WAL Step 1: persist union(OldOwned, NewOwned) BEFORE writing SearchList.
	unionOwned := unionNormalizedDomains(wal.Owned, newOwned)
	if wal.Mode != mode || !sameDomainSet(unionOwned, wal.Owned) {
		if err := s.backend.WriteLocalWAL(searchListWAL{Mode: mode, Owned: unionOwned}); err != nil {
			return false, fmt.Errorf("writing local SearchList WAL: %w", err)
		}
	}

	// Apply Step: write SearchList if changed.
	nextRaw := strings.Join(nextList, ",")
	var changed bool
	if !slices.Equal(curList, nextList) {
		if err := s.backend.SetLocalSearchList(nextRaw); err != nil {
			// Never shrink WAL on apply error.
			return false, fmt.Errorf("setting local SearchList: %w", err)
		}
		changed = true
		s.logf("searchlist: local mode=%s SearchList %q -> %q (owned=%v, foreign=%v)", mode, curRaw, nextRaw, newOwned, foreign)
	}

	// WAL Step 2: shrink Owned to NewOwned AFTER successful apply.
	if !sameDomainSet(unionOwned, newOwned) {
		if err := s.backend.WriteLocalWAL(searchListWAL{Mode: mode, Owned: newOwned}); err != nil {
			return changed, fmt.Errorf("shrinking local SearchList WAL: %w", err)
		}
	}
	return changed, nil
}

func (s *searchListManager) teardownGPOLocked(recovery bool) (bool, error) {
	oldOwned, err := s.backend.ReadGPOWAL()
	if err != nil {
		s.logf("searchlist: reading GPO SearchList WAL: %v", err)
		return false, fmt.Errorf("reading GPO SearchList WAL: %w", err)
	}
	if len(oldOwned) == 0 {
		s.setGPOHealthy()
		return false, nil
	}

	gpoRaw, exists, err := s.backend.GetGPOSearchList()
	if err != nil {
		s.logf("searchlist: reading GPO SearchList during teardown: %v", err)
		s.setGPOUnhealthy(err)
		return false, fmt.Errorf("reading GPO SearchList: %w", err)
	}

	var changed bool
	if exists {
		gpoList := parseSearchList(gpoRaw)
		if containsAnyOwned(gpoList, oldOwned) {
			gpoForeign := extractForeign(gpoList, oldOwned)
			nextRaw := strings.Join(gpoForeign, ",")
			if err := s.backend.SetGPOSearchList(nextRaw); err != nil {
				// Do not delete GPO WAL on apply failure.
				s.logf("searchlist: restoring GPO SearchList failed: %v", err)
				s.setGPOUnhealthy(err)
				return false, fmt.Errorf("restoring GPO SearchList: %w", err)
			}
			changed = true
			if recovery {
				s.logf("searchlist: recovered GPO SearchList %q -> %q", gpoRaw, nextRaw)
			} else {
				s.logf("searchlist: cleared GPO SearchList %q -> %q", gpoRaw, nextRaw)
			}
		}
	}

	if err := s.backend.DeleteGPOWAL(); err != nil {
		s.logf("searchlist: deleting GPO SearchList WAL failed: %v", err)
		return changed, fmt.Errorf("deleting GPO SearchList WAL: %w", err)
	}
	s.setGPOHealthy()
	return changed, nil
}

func (s *searchListManager) reconcileGPOLocked(tsDomains []string) (bool, error) {
	oldOwned, err := s.backend.ReadGPOWAL()
	if err != nil {
		s.logf("searchlist: reading GPO SearchList WAL: %v", err)
		s.setGPOUnhealthy(err)
		return false, fmt.Errorf("reading GPO SearchList WAL: %w", err)
	}

	gpoRaw, exists, err := s.backend.GetGPOSearchList()
	if err != nil {
		s.logf("searchlist: reading GPO SearchList: %v", err)
		s.setGPOUnhealthy(err)
		return false, fmt.Errorf("reading GPO SearchList: %w", err)
	}

	gpoList := parseSearchList(gpoRaw)
	if !exists || len(gpoList) == 0 {
		// Never create Policies\...\DNSClient\SearchList unless GPO already
		// created it with a non-empty value.
		if len(oldOwned) > 0 {
			if err := s.backend.DeleteGPOWAL(); err != nil {
				s.logf("searchlist: deleting stale GPO WAL failed: %v", err)
				return false, fmt.Errorf("deleting GPO SearchList WAL: %w", err)
			}
		}
		s.setGPOHealthy()
		return false, nil
	}

	gpoForeign := extractForeign(gpoList, oldOwned)
	if len(gpoForeign) == 0 {
		// GPO no longer has any non-Tailscale entries; strip our owned entries
		// rather than keeping a Tailscale-only GPO SearchList alive.
		return s.teardownGPOLocked(false)
	}

	if disableGPOSearchListMerge() {
		// If we previously injected domains into GPO before the envknob was set,
		// do not silently abandon them; warn either way.
		gateErr := errors.New("GPO SearchList merge disabled by TS_DEBUG_DISABLE_GPO_SEARCHLIST_MERGE")
		s.setGPOUnhealthy(gateErr)
		return false, nil
	}

	gpoForeignSet := normalizedDomainSet(gpoForeign)
	nextList := dedupDomains(tsDomains, gpoForeign)
	newOwned := make([]string, 0, len(tsDomains))
	for _, d := range nextList {
		norm := normalizeSearchDomain(d)
		if !gpoForeignSet.Contains(norm) {
			newOwned = append(newOwned, norm)
		}
	}

	// Idempotent no-op and anti-ping-pong guard.
	if len(gpoList) == len(nextList) && sameDomainSet(gpoList, nextList) && sameDomainSet(newOwned, oldOwned) {
		if !slices.Equal(gpoList, nextList) {
			s.logf("searchlist: external GPO reorder detected (%q); skipping write to avoid ping-pong", gpoRaw)
		}
		s.setGPOHealthy()
		return false, nil
	}

	// WAL Step 1: persist union(OldOwned, NewOwned) BEFORE writing GPO SearchList.
	unionOwned := unionNormalizedDomains(oldOwned, newOwned)
	if !sameDomainSet(unionOwned, oldOwned) {
		if err := s.backend.WriteGPOWAL(unionOwned); err != nil {
			s.logf("searchlist: writing GPO SearchList WAL failed: %v", err)
			s.setGPOUnhealthy(err)
			return false, fmt.Errorf("writing GPO SearchList WAL: %w", err)
		}
	}

	// Apply Step: write merged GPO SearchList.
	nextRaw := strings.Join(nextList, ",")
	var changed bool
	if !slices.Equal(gpoList, nextList) {
		if err := s.backend.SetGPOSearchList(nextRaw); err != nil {
			// Never shrink WAL on apply error.
			s.logf("searchlist: updating GPO SearchList failed: %v", err)
			s.setGPOUnhealthy(err)
			return false, fmt.Errorf("setting GPO SearchList: %w", err)
		}
		changed = true
		s.logf("searchlist: gpo SearchList %q -> %q (owned=%v, foreign=%v)", gpoRaw, nextRaw, newOwned, gpoForeign)
	}

	// WAL Step 2: shrink GPO Owned to NewOwned AFTER successful apply.
	if !sameDomainSet(unionOwned, newOwned) {
		if len(newOwned) == 0 {
			if err := s.backend.DeleteGPOWAL(); err != nil {
				s.logf("searchlist: deleting GPO SearchList WAL failed: %v", err)
				return changed, fmt.Errorf("deleting GPO SearchList WAL: %w", err)
			}
		} else {
			if err := s.backend.WriteGPOWAL(newOwned); err != nil {
				s.logf("searchlist: shrinking GPO SearchList WAL failed: %v", err)
				return changed, fmt.Errorf("shrinking GPO SearchList WAL: %w", err)
			}
		}
	}

	s.setGPOHealthy()
	return changed, nil
}

// synthesizeOSSuffixes reconstructs the implicit Windows DNS suffix search
// order: PrimaryDnsSuffix, forest-bounded devolution, and connection-specific /
// per-adapter DNS suffixes from connected non-Tailscale adapters with real
// unicast DNS servers ordered by (Metric, IfIndex).
func synthesizeOSSuffixes(info searchListOSInfo, adapters []searchListAdapter) []string {
	var out []string
	seen := make(set.Set[string])
	add := func(s string) {
		norm := normalizeSearchDomain(s)
		if norm == "" || seen.Contains(norm) {
			return
		}
		seen.Add(norm)
		out = append(out, norm)
	}

	for _, d := range devolvePrimarySuffix(info) {
		add(d)
	}

	eligible := make([]searchListAdapter, 0, len(adapters))
	for _, a := range adapters {
		if !a.Connected || a.IsTailscale || len(a.Suffixes) == 0 {
			continue
		}
		if !hasRealUnicastDNS(a.DNSServers) {
			continue
		}
		eligible = append(eligible, a)
	}
	slices.SortStableFunc(eligible, func(a, b searchListAdapter) int {
		if c := cmp.Compare(a.Metric, b.Metric); c != 0 {
			return c
		}
		return cmp.Compare(a.IfIndex, b.IfIndex)
	})
	for _, a := range eligible {
		for _, suf := range a.Suffixes {
			add(suf)
		}
	}
	return out
}

// devolvePrimarySuffix computes PrimaryDnsSuffix plus its Windows DNS client
// devolution parents (KB957579):
//   - If UseDomainNameDevolution is false, no parents are appended.
//   - If DomainNameDevolutionLevel is explicitly set (>0), devolve down to
//     max(2, DomainNameDevolutionLevel) labels.
//   - Otherwise, devolve only on AD domain-joined machines (ForestRoot != "")
//     when PrimaryDnsSuffix is a strict subdomain of ForestRoot, stopping at
//     ForestRoot (never devolving to a single-label TLD, and never devolving
//     on workgroup hosts).
func devolvePrimarySuffix(info searchListOSInfo) []string {
	primary := normalizeSearchDomain(info.PrimaryDNSSuffix)
	if primary == "" {
		return nil
	}
	out := []string{primary}
	if !info.UseDomainNameDevolution {
		return out
	}

	labels := strings.Split(primary, ".")
	if len(labels) <= 2 {
		return out
	}

	if info.DevolutionLevel > 0 {
		minLabels := max(2, info.DevolutionLevel)
		for i := 1; len(labels)-i >= minLabels; i++ {
			out = append(out, strings.Join(labels[i:], "."))
		}
		return out
	}

	forest := normalizeSearchDomain(info.ForestRoot)
	if forest == "" {
		return out
	}
	forestLabels := strings.Split(forest, ".")
	if len(forestLabels) < 2 {
		return out
	}
	if !strings.HasSuffix(primary, "."+forest) {
		return out
	}
	minLabels := len(forestLabels)
	for i := 1; len(labels)-i >= minLabels; i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

// hasRealUnicastDNS reports whether servers contains at least one real unicast
// DNS server address, filtering out RFC 3879 / Windows default IPv6 site-local
// DNS servers (fec0:0:0:ffff::1..3 used by Hyper-V/WSL virtual switches),
// unspecified addresses, and multicast addresses.
func hasRealUnicastDNS(servers []netip.Addr) bool {
	for _, ip := range servers {
		if !ip.IsValid() {
			continue
		}
		ip = ip.Unmap().WithZone("")
		if ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if slices.Contains(siteLocalResolvers, ip) {
			continue
		}
		return true
	}
	return false
}

func cleanSearchDomain(s string) string {
	s = strings.TrimSpace(s)
	return strings.Trim(s, ".")
}

func normalizeSearchDomain(s string) string {
	return strings.ToLower(cleanSearchDomain(s))
}

func normalizeFQDNs(domains []dnsname.FQDN) []string {
	if len(domains) == 0 {
		return nil
	}
	var out []string
	seen := make(set.Set[string], len(domains))
	for _, d := range domains {
		norm := normalizeSearchDomain(d.WithoutTrailingDot())
		if norm == "" || seen.Contains(norm) {
			continue
		}
		seen.Add(norm)
		out = append(out, norm)
	}
	return out
}

func parseSearchList(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		c := cleanSearchDomain(p)
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}

func normalizedDomainSet(domains []string) set.Set[string] {
	s := make(set.Set[string], len(domains))
	for _, d := range domains {
		if norm := normalizeSearchDomain(d); norm != "" {
			s.Add(norm)
		}
	}
	return s
}

func containsAnyOwned(curList, owned []string) bool {
	if len(curList) == 0 || len(owned) == 0 {
		return false
	}
	ownedSet := normalizedDomainSet(owned)
	for _, d := range curList {
		if ownedSet.Contains(normalizeSearchDomain(d)) {
			return true
		}
	}
	return false
}

func extractForeign(curList, owned []string) []string {
	ownedSet := normalizedDomainSet(owned)
	seen := make(set.Set[string], len(curList))
	var foreign []string
	for _, d := range curList {
		norm := normalizeSearchDomain(d)
		if norm == "" || ownedSet.Contains(norm) || seen.Contains(norm) {
			continue
		}
		seen.Add(norm)
		foreign = append(foreign, d)
	}
	return foreign
}

func dedupDomains(lists ...[]string) []string {
	seen := make(set.Set[string])
	var out []string
	for _, list := range lists {
		for _, d := range list {
			c := cleanSearchDomain(d)
			if c == "" {
				continue
			}
			norm := strings.ToLower(c)
			if seen.Contains(norm) {
				continue
			}
			seen.Add(norm)
			out = append(out, c)
		}
	}
	return out
}

func unionNormalizedDomains(a, b []string) []string {
	seen := make(set.Set[string], len(a)+len(b))
	var out []string
	for _, list := range [][]string{a, b} {
		for _, d := range list {
			norm := normalizeSearchDomain(d)
			if norm == "" || seen.Contains(norm) {
				continue
			}
			seen.Add(norm)
			out = append(out, norm)
		}
	}
	return out
}

func sameDomainSet(a, b []string) bool {
	sa := normalizedDomainSet(a)
	sb := normalizedDomainSet(b)
	if len(sa) != len(sb) {
		return false
	}
	for k := range sa {
		if !sb.Contains(k) {
			return false
		}
	}
	return true
}

// windowsSearchListBackend is the live Windows implementation of searchListBackend.
type windowsSearchListBackend struct {
	logf   logger.Logf
	tsGUID string
	tsLUID winipcfg.LUID
}

func (b *windowsSearchListBackend) GetLocalSearchList() (string, error) {
	// Read Tcpip\Parameters\SearchList directly rather than via GetDnsSettings()
	// so a Group Policy DNSClient\SearchList cannot shadow the local SearchList
	// and cause GPO domains to leak into local Tcpip\Parameters\SearchList.
	val, _, err := readRegString(registry.LOCAL_MACHINE, searchListLocalKey, searchListValueName)
	return val, err
}

func (b *windowsSearchListBackend) SetLocalSearchList(searchList string) error {
	if hasDnsSettingsAPI() {
		return setGlobalDNSSearchList(searchList)
	}
	// Pre-Windows 10 2004 (e.g. Server 2019) fallback: write ONLY SearchList
	// (never touching Domain) and notify Dnscache.
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, searchListLocalKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("opening %s: %w", searchListLocalKey, err)
	}
	err = key.SetStringValue(searchListValueName, searchList)
	key.Close()
	if err != nil {
		return err
	}
	if hasDnsNotifyResolver() {
		if err := dnsNotifyResolver(); err != nil {
			b.logf("searchlist: DnsNotifyResolver failed (%v); falling back to registerDNS", err)
			registerDNS()
		}
	} else {
		registerDNS()
	}
	return nil
}

func (b *windowsSearchListBackend) GetGPOSearchList() (string, bool, error) {
	return readRegString(registry.LOCAL_MACHINE, searchListGPOKey, searchListValueName)
}

func (b *windowsSearchListBackend) SetGPOSearchList(searchList string) error {
	var wrote bool
	err := b.withRegTx(func(tx windows.Handle) error {
		// Open existing key only and verify SearchList still exists so we never
		// create Policies\...\DNSClient or re-create a SearchList value deleted
		// concurrently by Group Policy.
		key, err := openRegKeyTx(registry.LOCAL_MACHINE, searchListGPOKey, registry.QUERY_VALUE|registry.SET_VALUE, tx)
		if isRegNotExist(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("opening %s: %w", searchListGPOKey, err)
		}
		defer key.Close()

		if _, _, err := key.GetStringValue(searchListValueName); isRegNotExist(err) {
			return nil
		} else if err != nil {
			return fmt.Errorf("reading %s\\%s: %w", searchListGPOKey, searchListValueName, err)
		}
		if err := key.SetStringValue(searchListValueName, searchList); err != nil {
			return err
		}
		wrote = true
		return nil
	})
	if err != nil {
		return err
	}
	if wrote && hasDnsNotifyResolver() {
		if err := dnsNotifyResolver(); err != nil {
			b.logf("searchlist: DnsNotifyResolver after GPO update failed: %v", err)
		}
	}
	return nil
}

func (b *windowsSearchListBackend) ReadLocalWAL() (searchListWAL, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, searchListRegBase, registry.QUERY_VALUE)
	if isRegNotExist(err) {
		return searchListWAL{}, nil
	}
	if err != nil {
		return searchListWAL{}, err
	}
	defer key.Close()

	var wal searchListWAL
	modeStr, _, err := key.GetStringValue(searchListModeValue)
	if err != nil && !isRegNotExist(err) {
		return searchListWAL{}, err
	}
	switch searchListMode(modeStr) {
	case searchListModeImplicit, searchListModeExplicit:
		wal.Mode = searchListMode(modeStr)
	}

	owned, _, err := key.GetStringsValue(searchListOwnedValue)
	if err != nil && !isRegNotExist(err) {
		return searchListWAL{}, err
	}
	wal.Owned = owned
	return wal, nil
}

func (b *windowsSearchListBackend) WriteLocalWAL(wal searchListWAL) error {
	return b.withRegTx(func(tx windows.Handle) error {
		key, err := createRegKeyTx(registry.LOCAL_MACHINE, searchListRegBase, registry.SET_VALUE, tx)
		if err != nil {
			return err
		}
		defer key.Close()

		if len(wal.Owned) == 0 {
			if err := key.DeleteValue(searchListOwnedValue); err != nil && !isRegNotExist(err) {
				return err
			}
		} else {
			if err := key.SetStringsValue(searchListOwnedValue, wal.Owned); err != nil {
				return err
			}
		}
		return key.SetStringValue(searchListModeValue, string(wal.Mode))
	})
}

func (b *windowsSearchListBackend) DeleteLocalWAL() error {
	return b.withRegTx(func(tx windows.Handle) error {
		key, err := openRegKeyTx(registry.LOCAL_MACHINE, searchListRegBase, registry.SET_VALUE, tx)
		if isRegNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		defer key.Close()

		if err := key.DeleteValue(searchListModeValue); err != nil && !isRegNotExist(err) {
			return err
		}
		if err := key.DeleteValue(searchListOwnedValue); err != nil && !isRegNotExist(err) {
			return err
		}
		return nil
	})
}

func (b *windowsSearchListBackend) ReadGPOWAL() ([]string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, searchListRegBase, registry.QUERY_VALUE)
	if isRegNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer key.Close()

	owned, _, err := key.GetStringsValue(searchListGPOOwnedValue)
	if isRegNotExist(err) {
		return nil, nil
	}
	return owned, err
}

func (b *windowsSearchListBackend) WriteGPOWAL(owned []string) error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, searchListRegBase, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if len(owned) == 0 {
		if err := key.DeleteValue(searchListGPOOwnedValue); err != nil && !isRegNotExist(err) {
			return err
		}
		return nil
	}
	return key.SetStringsValue(searchListGPOOwnedValue, owned)
}

func (b *windowsSearchListBackend) DeleteGPOWAL() error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, searchListRegBase, registry.SET_VALUE)
	if isRegNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer key.Close()
	if err := key.DeleteValue(searchListGPOOwnedValue); err != nil && !isRegNotExist(err) {
		return err
	}
	return nil
}

func (b *windowsSearchListBackend) OSInfo() (searchListOSInfo, error) {
	info := searchListOSInfo{
		UseDomainNameDevolution: true, // Windows default when absent
	}

	// PrimaryDnsSuffix: Group Policy overrides Tcpip\Parameters\Domain.
	if gpoPrimary, ok, err := readRegString(registry.LOCAL_MACHINE, searchListGPOKey, primaryDNSSuffixValueName); err == nil && ok && strings.TrimSpace(gpoPrimary) != "" {
		info.PrimaryDNSSuffix = gpoPrimary
	} else if hasDnsSettingsAPI() {
		if snap, err := getGlobalDNSSettings(); err == nil {
			info.PrimaryDNSSuffix = snap.Domain
		} else if localDom, _, err := readRegString(registry.LOCAL_MACHINE, searchListLocalKey, domainValueName); err == nil {
			info.PrimaryDNSSuffix = localDom
		}
	} else if localDom, _, err := readRegString(registry.LOCAL_MACHINE, searchListLocalKey, domainValueName); err == nil {
		info.PrimaryDNSSuffix = localDom
	}

	// UseDomainNameDevolution: GPO overrides local Tcpip\Parameters.
	if v, ok, err := readRegDWORD(registry.LOCAL_MACHINE, searchListGPOKey, useDevolutionValueName); err == nil && ok {
		info.UseDomainNameDevolution = v != 0
	} else if v, ok, err := readRegDWORD(registry.LOCAL_MACHINE, searchListLocalKey, useDevolutionValueName); err == nil && ok {
		info.UseDomainNameDevolution = v != 0
	}

	// DomainNameDevolutionLevel: GPO overrides local Tcpip\Parameters (even
	// when explicitly set to 0 for automatic forest-bounded devolution).
	if v, ok, err := readRegDWORD(registry.LOCAL_MACHINE, searchListGPOKey, devolutionLevelValueName); err == nil && ok {
		if v > 0 && v <= 255 {
			info.DevolutionLevel = int(v)
		}
	} else if v, ok, err := readRegDWORD(registry.LOCAL_MACHINE, searchListLocalKey, devolutionLevelValueName); err == nil && ok {
		if v > 0 && v <= 255 {
			info.DevolutionLevel = int(v)
		}
	}

	// AD forest root DNS name (non-blocking DS_BACKGROUND_ONLY query).
	if forest, err := getADForestName(); err == nil {
		info.ForestRoot = forest
	} else if !errors.Is(err, windows.ERROR_NO_SUCH_DOMAIN) {
		b.logf("searchlist: DsGetDcNameW failed: %v", err)
	}

	return info, nil
}

func (b *windowsSearchListBackend) Adapters() ([]searchListAdapter, error) {
	aas, err := winipcfg.GetAdaptersAddresses(
		windows.AF_UNSPEC,
		winipcfg.GAAFlagSkipAnycast|winipcfg.GAAFlagSkipMulticast|winipcfg.GAAFlagSkipFriendlyName,
	)
	if err != nil {
		return nil, err
	}

	out := make([]searchListAdapter, 0, len(aas))
	for _, aa := range aas {
		if aa.IfType == winipcfg.IfTypeSoftwareLoopback {
			continue
		}
		isTS := (b.tsLUID != 0 && aa.LUID == b.tsLUID) || strings.EqualFold(aa.AdapterName(), b.tsGUID)
		connected := aa.OperStatus == winipcfg.IfOperStatusUp

		var dnsServers []netip.Addr
		for dnsSrv := aa.FirstDNSServerAddress; dnsSrv != nil; dnsSrv = dnsSrv.Next {
			if ip, ok := netip.AddrFromSlice(dnsSrv.Address.IP()); ok {
				dnsServers = append(dnsServers, ip.Unmap().WithZone(""))
			}
		}

		var suffixes []string
		if suf := cleanSearchDomain(aa.DNSSuffix()); suf != "" {
			suffixes = append(suffixes, suf)
		}
		for suf := aa.FirstDNSSuffix; suf != nil; suf = suf.Next {
			if s := cleanSearchDomain(suf.String()); s != "" {
				suffixes = append(suffixes, s)
			}
		}

		ifIndex := aa.IfIndex
		if ifIndex == 0 {
			ifIndex = aa.IPv6IfIndex
		}

		out = append(out, searchListAdapter{
			Name:        aa.AdapterName(),
			IfIndex:     ifIndex,
			Metric:      adapterMinMetric(aa),
			Connected:   connected,
			IsTailscale: isTS,
			DNSServers:  dnsServers,
			Suffixes:    suffixes,
		})
	}
	return out, nil
}

func adapterMinMetric(aa *winipcfg.IPAdapterAddresses) uint32 {
	v4Enabled := aa.Flags&winipcfg.IPAAFlagIpv4Enabled != 0
	v6Enabled := aa.Flags&winipcfg.IPAAFlagIpv6Enabled != 0
	metric := uint32(math.MaxUint32)
	if v4Enabled {
		metric = min(metric, aa.Ipv4Metric)
	}
	if v6Enabled {
		metric = min(metric, aa.Ipv6Metric)
	}
	if metric == math.MaxUint32 {
		if aa.IfIndex != 0 {
			metric = min(metric, aa.Ipv4Metric)
		}
		if aa.IPv6IfIndex != 0 {
			metric = min(metric, aa.Ipv6Metric)
		}
	}
	return metric
}

func (b *windowsSearchListBackend) withRegTx(fn func(tx windows.Handle) error) error {
	if !hasRegTransactedAPI() {
		return fn(0)
	}
	tx, err := createRegTransaction()
	if err != nil {
		return fn(0)
	}
	committed := false
	defer func() {
		if !committed {
			_ = rollbackRegTransaction(tx)
		}
		_ = windows.CloseHandle(tx)
	}()

	if err := fn(tx); err != nil {
		return err
	}
	if err := commitRegTransaction(tx); err != nil {
		return err
	}
	committed = true
	return nil
}

func readRegString(root registry.Key, subKey, valueName string) (string, bool, error) {
	key, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE)
	if isRegNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer key.Close()

	val, _, err := key.GetStringValue(valueName)
	if isRegNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func readRegDWORD(root registry.Key, subKey, valueName string) (uint64, bool, error) {
	key, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE)
	if isRegNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer key.Close()

	val, _, err := key.GetIntegerValue(valueName)
	if isRegNotExist(err) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return val, true, nil
}
