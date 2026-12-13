// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"tailscale.com/envknob"
	"tailscale.com/health"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/winutil"
)

type fakeSearchListBackend struct {
	localSearchList string
	gpoSearchList   string
	gpoExists       bool

	localWAL searchListWAL
	gpoWAL   []string

	osInfo   searchListOSInfo
	adapters []searchListAdapter

	// Counters & operation trace
	ops                 []string
	localSetCalls       int
	localWALWriteCalls  int
	localWALDeleteCalls int
	gpoSetCalls         int
	gpoWALWriteCalls    int
	gpoWALDeleteCalls   int

	// Fault injection hooks (return non-nil error to fail that step)
	onWriteLocalWAL  func(wal searchListWAL) error
	onSetLocal       func(val string) error
	onDeleteLocalWAL func() error
	onWriteGPOWAL    func(owned []string) error
	onSetGPO         func(val string) error
	onDeleteGPOWAL   func() error
}

func (f *fakeSearchListBackend) resetCounts() {
	f.ops = nil
	f.localSetCalls = 0
	f.localWALWriteCalls = 0
	f.localWALDeleteCalls = 0
	f.gpoSetCalls = 0
	f.gpoWALWriteCalls = 0
	f.gpoWALDeleteCalls = 0
}

func (f *fakeSearchListBackend) GetLocalSearchList() (string, error) {
	return f.localSearchList, nil
}

func (f *fakeSearchListBackend) SetLocalSearchList(searchList string) error {
	f.ops = append(f.ops, "SetLocal:"+searchList)
	f.localSetCalls++
	if f.onSetLocal != nil {
		if err := f.onSetLocal(searchList); err != nil {
			return err
		}
	}
	f.localSearchList = searchList
	return nil
}

func (f *fakeSearchListBackend) GetGPOSearchList() (string, bool, error) {
	if !f.gpoExists {
		return "", false, nil
	}
	return f.gpoSearchList, true, nil
}

func (f *fakeSearchListBackend) SetGPOSearchList(searchList string) error {
	f.ops = append(f.ops, "SetGPO:"+searchList)
	f.gpoSetCalls++
	if f.onSetGPO != nil {
		if err := f.onSetGPO(searchList); err != nil {
			return err
		}
	}
	if !f.gpoExists {
		panic("SetGPOSearchList called when GPO SearchList did not exist")
	}
	f.gpoSearchList = searchList
	return nil
}

func (f *fakeSearchListBackend) ReadLocalWAL() (searchListWAL, error) {
	return searchListWAL{
		Mode:  f.localWAL.Mode,
		Owned: slices.Clone(f.localWAL.Owned),
	}, nil
}

func (f *fakeSearchListBackend) WriteLocalWAL(wal searchListWAL) error {
	f.ops = append(f.ops, "WriteLocalWAL")
	f.localWALWriteCalls++
	if f.onWriteLocalWAL != nil {
		if err := f.onWriteLocalWAL(wal); err != nil {
			return err
		}
	}
	f.localWAL = searchListWAL{
		Mode:  wal.Mode,
		Owned: slices.Clone(wal.Owned),
	}
	return nil
}

func (f *fakeSearchListBackend) DeleteLocalWAL() error {
	f.ops = append(f.ops, "DeleteLocalWAL")
	f.localWALDeleteCalls++
	if f.onDeleteLocalWAL != nil {
		if err := f.onDeleteLocalWAL(); err != nil {
			return err
		}
	}
	f.localWAL = searchListWAL{}
	return nil
}

func (f *fakeSearchListBackend) ReadGPOWAL() ([]string, error) {
	return slices.Clone(f.gpoWAL), nil
}

func (f *fakeSearchListBackend) WriteGPOWAL(owned []string) error {
	f.ops = append(f.ops, "WriteGPOWAL")
	f.gpoWALWriteCalls++
	if f.onWriteGPOWAL != nil {
		if err := f.onWriteGPOWAL(owned); err != nil {
			return err
		}
	}
	f.gpoWAL = slices.Clone(owned)
	return nil
}

func (f *fakeSearchListBackend) DeleteGPOWAL() error {
	f.ops = append(f.ops, "DeleteGPOWAL")
	f.gpoWALDeleteCalls++
	if f.onDeleteGPOWAL != nil {
		if err := f.onDeleteGPOWAL(); err != nil {
			return err
		}
	}
	f.gpoWAL = nil
	return nil
}

func (f *fakeSearchListBackend) OSInfo() (searchListOSInfo, error) {
	return f.osInfo, nil
}

func (f *fakeSearchListBackend) Adapters() ([]searchListAdapter, error) {
	return slices.Clone(f.adapters), nil
}

func assertSearchListInvariants(t *testing.T, fb *fakeSearchListBackend) {
	t.Helper()
	cur := parseSearchList(fb.localSearchList)
	foreign := extractForeign(cur, fb.localWAL.Owned)
	ownedSet := normalizedDomainSet(fb.localWAL.Owned)
	for _, f := range foreign {
		if ownedSet.Contains(normalizeSearchDomain(f)) {
			t.Fatalf("invariant violated: Owned ∩ Foreign != ∅ (domain %q in both; owned=%v, foreign=%v)", f, fb.localWAL.Owned, foreign)
		}
	}
}

func TestSearchListModeAImplicitLifecycle(t *testing.T) {
	fb := &fakeSearchListBackend{
		localSearchList: "",
		osInfo: searchListOSInfo{
			PrimaryDNSSuffix:        "hq.corp.example.com",
			ForestRoot:              "corp.example.com",
			UseDomainNameDevolution: true,
		},
		adapters: []searchListAdapter{
			{
				Name:       "Ethernet",
				IfIndex:    5,
				Metric:     25,
				Connected:  true,
				DNSServers: []netip.Addr{netip.MustParseAddr("192.168.1.1")},
				Suffixes:   []string{"lan.local"},
			},
		},
	}

	mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)

	// Empty Set(nil) when inactive must be a complete no-op.
	if err := mgr.Set(nil); err != nil {
		t.Fatalf("Set(nil) inactive: %v", err)
	}
	if fb.localSetCalls != 0 || fb.localWALWriteCalls != 0 || fb.gpoSetCalls != 0 {
		t.Fatalf("Set(nil) inactive wrote unexpectedly: ops=%v", fb.ops)
	}

	// Activate with MagicDNS search domain.
	if err := mgr.Set([]dnsname.FQDN{"tail1234.ts.net."}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	wantS := "tail1234.ts.net,hq.corp.example.com,corp.example.com,lan.local"
	if fb.localSearchList != wantS {
		t.Fatalf("localSearchList = %q, want %q", fb.localSearchList, wantS)
	}
	if fb.localWAL.Mode != searchListModeImplicit {
		t.Fatalf("WAL mode = %q, want %q", fb.localWAL.Mode, searchListModeImplicit)
	}
	wantOwned := []string{"tail1234.ts.net", "hq.corp.example.com", "corp.example.com", "lan.local"}
	if !slices.Equal(fb.localWAL.Owned, wantOwned) {
		t.Fatalf("WAL owned = %v, want %v", fb.localWAL.Owned, wantOwned)
	}
	assertSearchListInvariants(t, fb)

	// Verify idempotent no-op on repeat Set and Sync.
	fb.resetCounts()
	if err := mgr.Set([]dnsname.FQDN{"tail1234.ts.net."}); err != nil {
		t.Fatalf("repeat Set: %v", err)
	}
	if changed, err := mgr.Sync(); err != nil || changed {
		t.Fatalf("repeat Sync = (%v, %v), want (false, nil)", changed, err)
	}
	if fb.localSetCalls != 0 || fb.localWALWriteCalls != 0 || fb.gpoSetCalls != 0 {
		t.Fatalf("idempotent calls wrote unexpectedly: ops=%v", fb.ops)
	}

	// Teardown via Set(nil) restores "" and deletes WAL.
	if err := mgr.Set(nil); err != nil {
		t.Fatalf("Set(nil) teardown: %v", err)
	}
	if fb.localSearchList != "" {
		t.Fatalf("after teardown localSearchList = %q, want empty", fb.localSearchList)
	}
	if fb.localWAL.Mode != searchListModeNone || len(fb.localWAL.Owned) != 0 {
		t.Fatalf("after teardown WAL = %+v, want empty", fb.localWAL)
	}
}

func TestSearchListModeBExplicitLifecycle(t *testing.T) {
	fb := &fakeSearchListBackend{
		localSearchList: "Corp.Example.COM,lab.local",
		osInfo: searchListOSInfo{
			PrimaryDNSSuffix:        "ignored.ad.internal",
			ForestRoot:              "ad.internal",
			UseDomainNameDevolution: true,
		},
		adapters: []searchListAdapter{
			{
				Name:       "Ethernet",
				IfIndex:    2,
				Metric:     10,
				Connected:  true,
				DNSServers: []netip.Addr{netip.MustParseAddr("10.0.0.53")},
				Suffixes:   []string{"ignored-lan.local"},
			},
		},
	}

	mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)

	// Configure with one new domain and one domain already in Foreign (case-insensitive).
	if err := mgr.Set([]dnsname.FQDN{"tail1234.ts.net.", "corp.example.com."}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	// Mode B must NEVER synthesize osSuffixes, must keep Foreign intact, and must NOT own corp.example.com.
	wantS := "tail1234.ts.net,corp.example.com,lab.local"
	if fb.localSearchList != wantS {
		t.Fatalf("localSearchList = %q, want %q", fb.localSearchList, wantS)
	}
	if fb.localWAL.Mode != searchListModeExplicit {
		t.Fatalf("WAL mode = %q, want %q", fb.localWAL.Mode, searchListModeExplicit)
	}
	wantOwned := []string{"tail1234.ts.net"}
	if !slices.Equal(fb.localWAL.Owned, wantOwned) {
		t.Fatalf("WAL owned = %v, want %v", fb.localWAL.Owned, wantOwned)
	}
	assertSearchListInvariants(t, fb)

	// Teardown strips only Owned, preserving Foreign.
	if err := mgr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if fb.localSearchList != "corp.example.com,lab.local" {
		t.Fatalf("after Close localSearchList = %q, want %q", fb.localSearchList, "corp.example.com,lab.local")
	}
	if fb.localWAL.Mode != searchListModeNone || len(fb.localWAL.Owned) != 0 {
		t.Fatalf("after Close WAL = %+v, want empty", fb.localWAL)
	}
}

func TestSearchListModeBAlreadyPresentNoOp(t *testing.T) {
	fb := &fakeSearchListBackend{
		localSearchList: "corp.example.com,tail1234.ts.net",
	}
	mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)

	if err := mgr.Set([]dnsname.FQDN{"tail1234.ts.net."}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if fb.localSetCalls != 0 || fb.localWALWriteCalls != 0 {
		t.Fatalf("expected 0 writes when domain already in Foreign, got ops=%v", fb.ops)
	}
	if fb.localSearchList != "corp.example.com,tail1234.ts.net" {
		t.Fatalf("localSearchList modified unexpectedly: %q", fb.localSearchList)
	}
}

func TestSearchListSecondVPNInModeA(t *testing.T) {
	fb := &fakeSearchListBackend{
		localSearchList: "",
		osInfo: searchListOSInfo{
			PrimaryDNSSuffix:        "west.corp.example.com",
			ForestRoot:              "corp.example.com",
			UseDomainNameDevolution: true,
		},
		adapters: []searchListAdapter{
			{
				Name:       "Ethernet",
				IfIndex:    3,
				Metric:     20,
				Connected:  true,
				DNSServers: []netip.Addr{netip.MustParseAddr("192.168.1.1")},
				Suffixes:   []string{"office.lan"},
			},
		},
	}

	mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
	if err := mgr.Set([]dnsname.FQDN{"tail.ts.net."}); err != nil {
		t.Fatalf("initial Set: %v", err)
	}
	assertSearchListInvariants(t, fb)

	// 1. Second VPN overwrites SearchList with its own domain.
	// Because persisted Mode is "implicit", Sync() MUST keep synthesizing PrimaryDnsSuffix + LAN suffixes
	// while preserving vpn2.internal as Foreign (not Owned).
	fb.localSearchList = "vpn2.internal"
	changed, err := mgr.Sync()
	if err != nil {
		t.Fatalf("Sync after VPN2 overwrite: %v", err)
	}
	if !changed {
		t.Fatal("Sync after VPN2 overwrite: expected changed=true")
	}
	wantS := "tail.ts.net,vpn2.internal,west.corp.example.com,corp.example.com,office.lan"
	if fb.localSearchList != wantS {
		t.Fatalf("localSearchList = %q, want %q", fb.localSearchList, wantS)
	}
	if fb.localWAL.Mode != searchListModeImplicit {
		t.Fatalf("WAL mode = %q, want %q", fb.localWAL.Mode, searchListModeImplicit)
	}
	if slices.Contains(fb.localWAL.Owned, "vpn2.internal") {
		t.Fatalf("WAL owned must not include foreign vpn2.internal: %v", fb.localWAL.Owned)
	}
	assertSearchListInvariants(t, fb)

	// 2. LAN DHCP changes suffix while VPN2 is still connected.
	fb.adapters[0].Suffixes = []string{"cafe.wifi"}
	changed, err = mgr.Sync()
	if err != nil || !changed {
		t.Fatalf("Sync after DHCP change = (%v, %v), want (true, nil)", changed, err)
	}
	wantS = "tail.ts.net,vpn2.internal,west.corp.example.com,corp.example.com,cafe.wifi"
	if fb.localSearchList != wantS {
		t.Fatalf("after DHCP change localSearchList = %q, want %q", fb.localSearchList, wantS)
	}
	assertSearchListInvariants(t, fb)

	// 3. VPN2 disconnects and removes vpn2.internal.
	fb.localSearchList = "tail.ts.net,west.corp.example.com,corp.example.com,cafe.wifi"
	fb.resetCounts()
	changed, err = mgr.Sync()
	if err != nil || changed {
		t.Fatalf("Sync after VPN2 disconnect = (%v, %v), want (false, nil)", changed, err)
	}
	if fb.localSetCalls != 0 {
		t.Fatalf("expected 0 writes after clean VPN2 disconnect, got %d", fb.localSetCalls)
	}

	// 4. VPN2 reconnects (appends itself), then Tailscale shuts down while VPN2 is still active.
	fb.localSearchList = "tail.ts.net,west.corp.example.com,corp.example.com,cafe.wifi,vpn2.internal"
	if err := mgr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if fb.localSearchList != "vpn2.internal" {
		t.Fatalf("after Close while VPN2 active: localSearchList = %q, want %q", fb.localSearchList, "vpn2.internal")
	}
}

func TestSearchListDevolution(t *testing.T) {
	tests := []struct {
		name string
		info searchListOSInfo
		want []string
	}{
		{
			name: "empty",
			info: searchListOSInfo{UseDomainNameDevolution: true},
			want: nil,
		},
		{
			name: "ad_forest_bounded",
			info: searchListOSInfo{
				PrimaryDNSSuffix:        "us.west.corp.example.com",
				ForestRoot:              "corp.example.com",
				UseDomainNameDevolution: true,
			},
			want: []string{"us.west.corp.example.com", "west.corp.example.com", "corp.example.com"},
		},
		{
			name: "ad_primary_equals_forest",
			info: searchListOSInfo{
				PrimaryDNSSuffix:        "corp.example.com",
				ForestRoot:              "corp.example.com",
				UseDomainNameDevolution: true,
			},
			want: []string{"corp.example.com"},
		},
		{
			name: "ad_disjoint_namespace_no_devolution",
			info: searchListOSInfo{
				PrimaryDNSSuffix:        "a.b.other.org",
				ForestRoot:              "corp.example.com",
				UseDomainNameDevolution: true,
			},
			want: []string{"a.b.other.org"},
		},
		{
			name: "ad_devolution_disabled",
			info: searchListOSInfo{
				PrimaryDNSSuffix:        "us.west.corp.example.com",
				ForestRoot:              "corp.example.com",
				UseDomainNameDevolution: false,
			},
			want: []string{"us.west.corp.example.com"},
		},
		{
			name: "workgroup_no_devolution",
			info: searchListOSInfo{
				PrimaryDNSSuffix:        "sub.home.lan",
				ForestRoot:              "",
				UseDomainNameDevolution: true,
			},
			want: []string{"sub.home.lan"},
		},
		{
			name: "explicit_devolution_level_2",
			info: searchListOSInfo{
				PrimaryDNSSuffix:        "a.b.corp.com",
				ForestRoot:              "",
				UseDomainNameDevolution: true,
				DevolutionLevel:         2,
			},
			want: []string{"a.b.corp.com", "b.corp.com", "corp.com"},
		},
		{
			name: "explicit_devolution_level_1_clamped_to_2",
			info: searchListOSInfo{
				PrimaryDNSSuffix:        "a.b.corp.com",
				UseDomainNameDevolution: true,
				DevolutionLevel:         1,
			},
			want: []string{"a.b.corp.com", "b.corp.com", "corp.com"},
		},
		{
			name: "explicit_devolution_level_overrides_forest",
			info: searchListOSInfo{
				PrimaryDNSSuffix:        "a.b.corp.com",
				ForestRoot:              "corp.com",
				UseDomainNameDevolution: true,
				DevolutionLevel:         3,
			},
			want: []string{"a.b.corp.com", "b.corp.com"},
		},
		{
			name: "two_label_primary_never_devolves_to_tld",
			info: searchListOSInfo{
				PrimaryDNSSuffix:        "corp.com",
				ForestRoot:              "com",
				UseDomainNameDevolution: true,
				DevolutionLevel:         1,
			},
			want: []string{"corp.com"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := devolvePrimarySuffix(tc.info)
			if !slices.Equal(got, tc.want) {
				t.Errorf("devolvePrimarySuffix(%+v) = %v, want %v", tc.info, got, tc.want)
			}
		})
	}
}

func TestSearchListAdapterFilteringAndOrdering(t *testing.T) {
	adapters := []searchListAdapter{
		{
			Name:       "Hyper-V Default Switch",
			IfIndex:    1,
			Metric:     5,
			Connected:  true,
			DNSServers: []netip.Addr{netip.MustParseAddr("fec0:0:0:ffff::1"), netip.MustParseAddr("fec0:0:0:ffff::2"), netip.MustParseAddr("fec0:0:0:ffff::3")},
			Suffixes:   []string{"mshome.net"},
		},
		{
			Name:        "Tailscale",
			IfIndex:     2,
			Metric:      0,
			Connected:   true,
			IsTailscale: true,
			DNSServers:  []netip.Addr{netip.MustParseAddr("100.100.100.100")},
			Suffixes:    []string{"ts-adapter.example"},
		},
		{
			Name:       "Disconnected WiFi",
			IfIndex:    3,
			Metric:     5,
			Connected:  false,
			DNSServers: []netip.Addr{netip.MustParseAddr("192.168.1.1")},
			Suffixes:   []string{"old-wifi.local"},
		},
		{
			Name:       "Slow Ethernet",
			IfIndex:    2,
			Metric:     25,
			Connected:  true,
			DNSServers: []netip.Addr{netip.MustParseAddr("10.0.0.53")},
			Suffixes:   []string{"slow.lan"},
		},
		{
			Name:       "Fast Tie Higher IfIndex",
			IfIndex:    12,
			Metric:     10,
			Connected:  true,
			DNSServers: []netip.Addr{netip.MustParseAddr("fec0:0:0:ffff::1"), netip.MustParseAddr("10.1.0.53")},
			Suffixes:   []string{"tie-hi.lan", "extra.lan"},
		},
		{
			Name:       "Fast Tie Lower IfIndex",
			IfIndex:    7,
			Metric:     10,
			Connected:  true,
			DNSServers: []netip.Addr{netip.MustParseAddr("2001:db8::53")},
			Suffixes:   []string{"tie-lo.lan"},
		},
		{
			Name:       "Fastest NIC",
			IfIndex:    20,
			Metric:     5,
			Connected:  true,
			DNSServers: []netip.Addr{netip.MustParseAddr("192.0.2.53")},
			Suffixes:   []string{"fastest.lan"},
		},
		{
			Name:       "Bogus DNS Only",
			IfIndex:    4,
			Metric:     1,
			Connected:  true,
			DNSServers: []netip.Addr{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("224.0.0.251")},
			Suffixes:   []string{"bogus.lan"},
		},
	}

	got := synthesizeOSSuffixes(searchListOSInfo{
		PrimaryDNSSuffix:        "corp.example.com",
		UseDomainNameDevolution: true,
	}, adapters)

	want := []string{"corp.example.com", "fastest.lan", "tie-lo.lan", "tie-hi.lan", "extra.lan", "slow.lan"}
	if !slices.Equal(got, want) {
		t.Fatalf("synthesizeOSSuffixes = %v, want %v", got, want)
	}
}

func TestSearchListWALOrderAndCrashRecovery(t *testing.T) {
	t.Run("wal_union_apply_shrink_order", func(t *testing.T) {
		fb := &fakeSearchListBackend{
			localSearchList: "corp.example.com",
		}
		mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
		if err := mgr.Set([]dnsname.FQDN{"a.ts.net."}); err != nil {
			t.Fatalf("Set a: %v", err)
		}

		// Transition from a.ts.net -> b.ts.net must:
		// 1. WriteLocalWAL with union {a.ts.net, b.ts.net}
		// 2. SetLocalSearchList("b.ts.net,corp.example.com")
		// 3. WriteLocalWAL shrinking to {b.ts.net}
		fb.resetCounts()
		var walWrites [][]string
		fb.onWriteLocalWAL = func(wal searchListWAL) error {
			walWrites = append(walWrites, slices.Clone(wal.Owned))
			return nil
		}
		if err := mgr.Set([]dnsname.FQDN{"b.ts.net."}); err != nil {
			t.Fatalf("Set b: %v", err)
		}
		wantOps := []string{"WriteLocalWAL", "SetLocal:b.ts.net,corp.example.com", "WriteLocalWAL"}
		if !slices.Equal(fb.ops, wantOps) {
			t.Fatalf("ops = %v, want %v", fb.ops, wantOps)
		}
		if len(walWrites) != 2 {
			t.Fatalf("expected 2 WAL writes, got %d: %v", len(walWrites), walWrites)
		}
		if !sameDomainSet(walWrites[0], []string{"a.ts.net", "b.ts.net"}) {
			t.Fatalf("WAL write 1 (union) = %v, want {a.ts.net, b.ts.net}", walWrites[0])
		}
		if !sameDomainSet(walWrites[1], []string{"b.ts.net"}) {
			t.Fatalf("WAL write 2 (shrink) = %v, want {b.ts.net}", walWrites[1])
		}
	})

	t.Run("crash_before_wal_step1", func(t *testing.T) {
		fb := &fakeSearchListBackend{localSearchList: "corp.example.com"}
		fb.onWriteLocalWAL = func(searchListWAL) error { return errors.New("simulated crash before WAL") }
		mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
		if err := mgr.Set([]dnsname.FQDN{"a.ts.net."}); err == nil {
			t.Fatal("expected error from failing WAL write")
		}
		if fb.localSetCalls != 0 {
			t.Fatalf("SetLocalSearchList must not run if WAL step 1 fails")
		}
		fb.onWriteLocalWAL = nil
		fb.resetCounts()
		if err := newSearchListManagerWithBackend(t.Logf, nil, fb).Recover(); err != nil {
			t.Fatalf("Recover: %v", err)
		}
		if fb.localSearchList != "corp.example.com" || fb.localSetCalls != 0 {
			t.Fatalf("Recover modified SearchList unexpectedly: %q (calls=%d)", fb.localSearchList, fb.localSetCalls)
		}
	})

	t.Run("crash_after_wal_step1_before_apply", func(t *testing.T) {
		fb := &fakeSearchListBackend{localSearchList: "corp.example.com"}
		mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
		if err := mgr.Set([]dnsname.FQDN{"a.ts.net."}); err != nil {
			t.Fatalf("Set a: %v", err)
		}

		// Fail on SetLocalSearchList during transition a -> b.
		fb.onSetLocal = func(string) error { return errors.New("simulated apply failure") }
		if err := mgr.Set([]dnsname.FQDN{"b.ts.net."}); err == nil {
			t.Fatal("expected error from failing apply")
		}
		// WAL MUST NOT have shrunk: union {a.ts.net, b.ts.net} must remain persisted!
		if !sameDomainSet(fb.localWAL.Owned, []string{"a.ts.net", "b.ts.net"}) {
			t.Fatalf("WAL shrunk on apply failure! owned=%v, want {a.ts.net, b.ts.net}", fb.localWAL.Owned)
		}

		// Restart & Recover must cleanly restore corp.example.com and delete WAL.
		fb.onSetLocal = nil
		if err := newSearchListManagerWithBackend(t.Logf, nil, fb).Recover(); err != nil {
			t.Fatalf("Recover: %v", err)
		}
		if fb.localSearchList != "corp.example.com" {
			t.Fatalf("after Recover localSearchList = %q, want %q", fb.localSearchList, "corp.example.com")
		}
		if fb.localWAL.Mode != searchListModeNone || len(fb.localWAL.Owned) != 0 {
			t.Fatalf("after Recover WAL = %+v, want empty", fb.localWAL)
		}
	})

	t.Run("crash_after_apply_before_wal_shrink", func(t *testing.T) {
		fb := &fakeSearchListBackend{localSearchList: "corp.example.com"}
		mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
		if err := mgr.Set([]dnsname.FQDN{"a.ts.net."}); err != nil {
			t.Fatalf("Set a: %v", err)
		}

		writeCount := 0
		fb.onWriteLocalWAL = func(searchListWAL) error {
			writeCount++
			if writeCount == 2 {
				return errors.New("simulated crash before WAL shrink")
			}
			return nil
		}
		if err := mgr.Set([]dnsname.FQDN{"b.ts.net."}); err == nil {
			t.Fatal("expected error on WAL shrink")
		}
		if fb.localSearchList != "b.ts.net,corp.example.com" {
			t.Fatalf("localSearchList = %q, want b.ts.net,corp.example.com", fb.localSearchList)
		}
		// Restart & Recover uses union WAL {a.ts.net, b.ts.net} to strip b.ts.net and restore corp.example.com.
		fb.onWriteLocalWAL = nil
		if err := newSearchListManagerWithBackend(t.Logf, nil, fb).Recover(); err != nil {
			t.Fatalf("Recover: %v", err)
		}
		if fb.localSearchList != "corp.example.com" {
			t.Fatalf("after Recover localSearchList = %q, want %q", fb.localSearchList, "corp.example.com")
		}
		if fb.localWAL.Mode != searchListModeNone || len(fb.localWAL.Owned) != 0 {
			t.Fatalf("after Recover WAL = %+v, want empty", fb.localWAL)
		}
	})

	t.Run("crash_mid_session_mode_a", func(t *testing.T) {
		fb := &fakeSearchListBackend{
			localSearchList: "",
			osInfo: searchListOSInfo{
				PrimaryDNSSuffix:        "corp.local",
				UseDomainNameDevolution: true,
			},
		}
		mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
		if err := mgr.Set([]dnsname.FQDN{"a.ts.net."}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		// Simulate ungraceful kill (no Close()) -> new daemon calls Recover().
		if err := newSearchListManagerWithBackend(t.Logf, nil, fb).Recover(); err != nil {
			t.Fatalf("Recover: %v", err)
		}
		if fb.localSearchList != "" {
			t.Fatalf("after Recover localSearchList = %q, want empty", fb.localSearchList)
		}
		if fb.localWAL.Mode != searchListModeNone || len(fb.localWAL.Owned) != 0 {
			t.Fatalf("after Recover WAL = %+v, want empty", fb.localWAL)
		}
	})

	t.Run("crash_during_teardown_before_wal_delete", func(t *testing.T) {
		fb := &fakeSearchListBackend{localSearchList: "corp.example.com"}
		mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
		if err := mgr.Set([]dnsname.FQDN{"a.ts.net."}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		fb.onDeleteLocalWAL = func() error { return errors.New("simulated crash before WAL delete") }
		if err := mgr.Close(); err == nil {
			t.Fatal("expected error from DeleteLocalWAL")
		}
		if fb.localSearchList != "corp.example.com" {
			t.Fatalf("localSearchList = %q, want corp.example.com", fb.localSearchList)
		}

		// Recovery sees no owned entries remain in SearchList: 0 SetLocalSearchList writes, deletes WAL.
		fb.onDeleteLocalWAL = nil
		fb.resetCounts()
		if err := newSearchListManagerWithBackend(t.Logf, nil, fb).Recover(); err != nil {
			t.Fatalf("Recover: %v", err)
		}
		if fb.localSetCalls != 0 {
			t.Fatalf("expected 0 SetLocalSearchList calls during WAL-only recovery, got %d", fb.localSetCalls)
		}
		if fb.localWAL.Mode != searchListModeNone || len(fb.localWAL.Owned) != 0 {
			t.Fatalf("WAL not cleared: %+v", fb.localWAL)
		}
	})
}

func TestSearchListGPO(t *testing.T) {
	t.Run("absent_or_empty_never_created", func(t *testing.T) {
		fb := &fakeSearchListBackend{gpoExists: false}
		mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
		if err := mgr.Set([]dnsname.FQDN{"tail.ts.net."}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		if fb.gpoSetCalls != 0 || fb.gpoWALWriteCalls != 0 {
			t.Fatalf("GPO must not be touched when absent: ops=%v", fb.ops)
		}

		// Exists with empty value -> still never touched!
		fb.gpoExists = true
		fb.gpoSearchList = ""
		fb.resetCounts()
		if _, err := mgr.Sync(); err != nil {
			t.Fatalf("Sync: %v", err)
		}
		if fb.gpoSetCalls != 0 || fb.gpoWALWriteCalls != 0 {
			t.Fatalf("GPO must not be touched when empty: ops=%v", fb.ops)
		}
	})

	t.Run("merge_gpupdate_and_teardown", func(t *testing.T) {
		bus := eventbustest.NewBus(t)
		ht := health.NewTracker(bus)
		ht.SetAnyInterfaceUp(true)

		fb := &fakeSearchListBackend{
			gpoExists:     true,
			gpoSearchList: "gpo.corp.example",
		}
		mgr := newSearchListManagerWithBackend(t.Logf, ht, fb)

		if err := mgr.Set([]dnsname.FQDN{"tail.ts.net."}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		if fb.gpoSearchList != "tail.ts.net,gpo.corp.example" {
			t.Fatalf("gpoSearchList = %q, want %q", fb.gpoSearchList, "tail.ts.net,gpo.corp.example")
		}
		if !slices.Equal(fb.gpoWAL, []string{"tail.ts.net"}) {
			t.Fatalf("gpoWAL = %v, want [tail.ts.net]", fb.gpoWAL)
		}
		if ht.IsUnhealthy(gpoSearchListMergeWarnable) {
			t.Fatal("gpoSearchListMergeWarnable unexpectedly unhealthy")
		}

		// Simulate gpupdate overwriting GPO SearchList with updated policy.
		fb.gpoSearchList = "gpo.corp.example,gpo2.corp.example"
		changed, err := mgr.Sync()
		if err != nil || !changed {
			t.Fatalf("Sync after gpupdate = (%v, %v), want (true, nil)", changed, err)
		}
		if fb.gpoSearchList != "tail.ts.net,gpo.corp.example,gpo2.corp.example" {
			t.Fatalf("after gpupdate gpoSearchList = %q", fb.gpoSearchList)
		}

		// Teardown cleanly restores GPO SearchList and deletes GPO WAL.
		if err := mgr.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if fb.gpoSearchList != "gpo.corp.example,gpo2.corp.example" {
			t.Fatalf("after Close gpoSearchList = %q, want %q", fb.gpoSearchList, "gpo.corp.example,gpo2.corp.example")
		}
		if len(fb.gpoWAL) != 0 {
			t.Fatalf("after Close gpoWAL = %v, want empty", fb.gpoWAL)
		}
	})

	t.Run("gpupdate_deletes_gpo_value", func(t *testing.T) {
		fb := &fakeSearchListBackend{
			gpoExists:     true,
			gpoSearchList: "gpo.corp.example",
		}
		mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
		if err := mgr.Set([]dnsname.FQDN{"tail.ts.net."}); err != nil {
			t.Fatalf("Set: %v", err)
		}

		// Admin removes GPO SearchList policy.
		fb.gpoExists = false
		fb.gpoSearchList = ""
		fb.resetCounts()
		if _, err := mgr.Sync(); err != nil {
			t.Fatalf("Sync: %v", err)
		}
		if fb.gpoSetCalls != 0 {
			t.Fatalf("must not re-create GPO SearchList after policy removal")
		}
		if len(fb.gpoWAL) != 0 {
			t.Fatalf("stale gpoWAL not deleted: %v", fb.gpoWAL)
		}
	})

	t.Run("gpo_apply_error_preserves_wal_and_warns", func(t *testing.T) {
		bus := eventbustest.NewBus(t)
		ht := health.NewTracker(bus)
		ht.SetAnyInterfaceUp(true)

		fb := &fakeSearchListBackend{
			gpoExists:     true,
			gpoSearchList: "gpo.corp.example",
		}
		fb.onSetGPO = func(string) error { return errors.New("access denied") }
		mgr := newSearchListManagerWithBackend(t.Logf, ht, fb)

		// Local SearchList succeeds; GPO error sets warnable and preserves GPO WAL.
		if err := mgr.Set([]dnsname.FQDN{"tail.ts.net."}); err != nil {
			t.Fatalf("Set should succeed locally when only GPO merge fails: %v", err)
		}
		if fb.localSearchList != "tail.ts.net" {
			t.Fatalf("localSearchList = %q, want tail.ts.net", fb.localSearchList)
		}
		if !ht.IsUnhealthy(gpoSearchListMergeWarnable) {
			t.Fatal("expected gpoSearchListMergeWarnable to be unhealthy on GPO write failure")
		}
		if !slices.Equal(fb.gpoWAL, []string{"tail.ts.net"}) {
			t.Fatalf("GPO WAL must not shrink on apply error: got %v", fb.gpoWAL)
		}

		// Once ACL is fixed, Sync succeeds and clears warnable.
		fb.onSetGPO = nil
		changed, err := mgr.Sync()
		if err != nil || !changed {
			t.Fatalf("Sync after ACL fix = (%v, %v), want (true, nil)", changed, err)
		}
		if ht.IsUnhealthy(gpoSearchListMergeWarnable) {
			t.Fatal("expected gpoSearchListMergeWarnable to clear after successful Sync")
		}
	})

	t.Run("gpo_gated_by_envknob_warns", func(t *testing.T) {
		envknob.SetenvForTest(t, "TS_DEBUG_DISABLE_GPO_SEARCHLIST_MERGE", "true")
		bus := eventbustest.NewBus(t)
		ht := health.NewTracker(bus)
		ht.SetAnyInterfaceUp(true)

		fb := &fakeSearchListBackend{
			gpoExists:     true,
			gpoSearchList: "gpo.corp.example",
		}
		mgr := newSearchListManagerWithBackend(t.Logf, ht, fb)
		if err := mgr.Set([]dnsname.FQDN{"tail.ts.net."}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		if fb.gpoSetCalls != 0 {
			t.Fatalf("expected 0 GPO writes when gated, got %d", fb.gpoSetCalls)
		}
		if !ht.IsUnhealthy(gpoSearchListMergeWarnable) {
			t.Fatal("expected gpoSearchListMergeWarnable to be unhealthy when gated")
		}
	})

	t.Run("gpo_wal_crash_recovery", func(t *testing.T) {
		fb := &fakeSearchListBackend{
			gpoExists:     true,
			gpoSearchList: "gpo.corp.example",
		}
		mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
		if err := mgr.Set([]dnsname.FQDN{"a.ts.net."}); err != nil {
			t.Fatalf("Set a: %v", err)
		}

		// Simulate crash after GPO apply, before GPO WAL shrink during transition a -> b.
		gpoWALWrites := 0
		fb.onWriteGPOWAL = func([]string) error {
			gpoWALWrites++
			if gpoWALWrites == 2 {
				return errors.New("simulated crash before GPO WAL shrink")
			}
			return nil
		}
		if err := mgr.Set([]dnsname.FQDN{"b.ts.net."}); err != nil {
			t.Fatalf("Set b (local should still succeed): %v", err)
		}
		if fb.gpoSearchList != "b.ts.net,gpo.corp.example" {
			t.Fatalf("gpoSearchList = %q, want b.ts.net,gpo.corp.example", fb.gpoSearchList)
		}
		if !sameDomainSet(fb.gpoWAL, []string{"a.ts.net", "b.ts.net"}) {
			t.Fatalf("gpoWAL = %v, want union {a.ts.net, b.ts.net}", fb.gpoWAL)
		}

		// New daemon Recover() cleanly strips b.ts.net and restores gpo.corp.example.
		fb.onWriteGPOWAL = nil
		if err := newSearchListManagerWithBackend(t.Logf, nil, fb).Recover(); err != nil {
			t.Fatalf("Recover: %v", err)
		}
		if fb.gpoSearchList != "gpo.corp.example" {
			t.Fatalf("after Recover gpoSearchList = %q, want gpo.corp.example", fb.gpoSearchList)
		}
		if len(fb.gpoWAL) != 0 {
			t.Fatalf("after Recover gpoWAL = %v, want empty", fb.gpoWAL)
		}
	})
}

func TestSearchListWindowsLiveRoundTrip(t *testing.T) {
	if !winutil.IsCurrentProcessElevated() {
		t.Skip("requires elevated privileges to modify Windows global DNS SearchList")
	}

	b := &windowsSearchListBackend{logf: t.Logf}
	origSearchList, err := b.GetLocalSearchList()
	if err != nil {
		t.Fatalf("GetLocalSearchList: %v", err)
	}
	origInfo, err := b.OSInfo()
	if err != nil {
		t.Fatalf("OSInfo: %v", err)
	}
	origWAL, err := b.ReadLocalWAL()
	if err != nil {
		t.Fatalf("ReadLocalWAL: %v", err)
	}
	if origWAL.Mode != searchListModeNone || len(origWAL.Owned) > 0 {
		t.Skipf("existing SearchList WAL present (%+v); skipping live test", origWAL)
	}
	t.Cleanup(func() {
		_ = b.SetLocalSearchList(origSearchList)
		_ = b.DeleteLocalWAL()
	})

	mgr := newSearchListManagerWithBackend(t.Logf, nil, b)
	const testDom = "ts-live-searchlist-test.ts.net"
	if err := mgr.Set([]dnsname.FQDN{testDom + "."}); err != nil {
		t.Fatalf("Set: %v", err)
	}

	gotList, err := b.GetLocalSearchList()
	if err != nil {
		t.Fatalf("GetLocalSearchList after Set: %v", err)
	}
	if !slices.Contains(parseSearchList(gotList), testDom) {
		t.Fatalf("SearchList after Set = %q, missing %q", gotList, testDom)
	}

	// Verify Tcpip\Parameters\Domain was never modified or deleted.
	afterInfo, err := b.OSInfo()
	if err != nil {
		t.Fatalf("OSInfo after Set: %v", err)
	}
	if afterInfo.PrimaryDNSSuffix != origInfo.PrimaryDNSSuffix {
		t.Fatalf("PrimaryDNSSuffix changed: got %q, want %q", afterInfo.PrimaryDNSSuffix, origInfo.PrimaryDNSSuffix)
	}

	// Verify clean teardown restores original SearchList and clears WAL.
	if err := mgr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	restoredList, err := b.GetLocalSearchList()
	if err != nil {
		t.Fatalf("GetLocalSearchList after Close: %v", err)
	}
	if restoredList != origSearchList {
		t.Fatalf("SearchList after Close = %q, want %q", restoredList, origSearchList)
	}
	walAfter, err := b.ReadLocalWAL()
	if err != nil {
		t.Fatalf("ReadLocalWAL after Close: %v", err)
	}
	if walAfter.Mode != searchListModeNone || len(walAfter.Owned) != 0 {
		t.Fatalf("WAL after Close = %+v, want empty", walAfter)
	}
}

func TestSearchListAntiPingPong(t *testing.T) {
	fb := &fakeSearchListBackend{
		localSearchList: "vpn2.internal",
		gpoExists:       true,
		gpoSearchList:   "gpo.example",
	}
	mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
	if err := mgr.Set([]dnsname.FQDN{"tail.ts.net."}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if fb.localSearchList != "tail.ts.net,vpn2.internal" {
		t.Fatalf("localSearchList = %q", fb.localSearchList)
	}
	if fb.gpoSearchList != "tail.ts.net,gpo.example" {
		t.Fatalf("gpoSearchList = %q", fb.gpoSearchList)
	}

	// External process reorders both Local and GPO SearchLists.
	fb.localSearchList = "vpn2.internal,tail.ts.net"
	fb.gpoSearchList = "gpo.example,tail.ts.net"
	fb.resetCounts()

	changed, err := mgr.Sync()
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if changed {
		t.Fatal("Sync reported changed=true on external reorder; want anti-ping-pong no-op")
	}
	if fb.localSetCalls != 0 || fb.gpoSetCalls != 0 || fb.localWALWriteCalls != 0 || fb.gpoWALWriteCalls != 0 {
		t.Fatalf("expected 0 writes on external reorder, got ops=%v", fb.ops)
	}
}

func TestSearchListSetAfterCloseIsNoOp(t *testing.T) {
	fb := &fakeSearchListBackend{
		gpoExists:     true,
		gpoSearchList: "gpo.example",
	}
	mgr := newSearchListManagerWithBackend(t.Logf, nil, fb)
	if err := mgr.Set([]dnsname.FQDN{"tail.ts.net."}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := mgr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fb.resetCounts()

	if err := mgr.Set([]dnsname.FQDN{"tail.ts.net."}); err != nil {
		t.Fatalf("Set after Close: %v", err)
	}
	if fb.localSetCalls != 0 || fb.gpoSetCalls != 0 || fb.localWALWriteCalls != 0 || fb.gpoWALWriteCalls != 0 {
		t.Fatalf("Set after Close must be a no-op, got ops=%v", fb.ops)
	}
	if fb.localSearchList != "" || fb.gpoSearchList != "gpo.example" {
		t.Fatalf("SearchList mutated after Close: local=%q gpo=%q", fb.localSearchList, fb.gpoSearchList)
	}
}
