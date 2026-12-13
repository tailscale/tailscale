// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

import (
	"errors"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"tailscale.com/util/winutil"
)

func TestWinAPIStructLayouts(t *testing.T) {
	ptrSize := unsafe.Sizeof(uintptr(0))

	// Verify DNS_SETTINGS v1 field offsets match MSVC layout on both 32-bit and 64-bit Windows.
	var gs dnsSettings
	if off := unsafe.Offsetof(gs.Version); off != 0 {
		t.Errorf("dnsSettings.Version offset = %d, want 0", off)
	}
	if off := unsafe.Offsetof(gs.Flags); off != 8 {
		t.Errorf("dnsSettings.Flags offset = %d, want 8", off)
	}
	if off := unsafe.Offsetof(gs.Hostname); off != 16 {
		t.Errorf("dnsSettings.Hostname offset = %d, want 16", off)
	}
	if off := unsafe.Offsetof(gs.Domain); off != 16+ptrSize {
		t.Errorf("dnsSettings.Domain offset = %d, want %d", off, 16+ptrSize)
	}
	if off := unsafe.Offsetof(gs.SearchList); off != 16+2*ptrSize {
		t.Errorf("dnsSettings.SearchList offset = %d, want %d", off, 16+2*ptrSize)
	}
	wantGSSize := 16 + 3*ptrSize + (8 - ptrSize)
	if sz := unsafe.Sizeof(gs); sz != wantGSSize {
		t.Errorf("sizeof(dnsSettings) = %d, want %d", sz, wantGSSize)
	}

	// Verify DNS_INTERFACE_SETTINGS v1 field offsets match MSVC layout.
	var ifs dnsInterfaceSettings
	if off := unsafe.Offsetof(ifs.Version); off != 0 {
		t.Errorf("dnsInterfaceSettings.Version offset = %d, want 0", off)
	}
	if off := unsafe.Offsetof(ifs.Flags); off != 8 {
		t.Errorf("dnsInterfaceSettings.Flags offset = %d, want 8", off)
	}
	if off := unsafe.Offsetof(ifs.Domain); off != 16 {
		t.Errorf("dnsInterfaceSettings.Domain offset = %d, want 16", off)
	}
	if off := unsafe.Offsetof(ifs.NameServer); off != 16+ptrSize {
		t.Errorf("dnsInterfaceSettings.NameServer offset = %d, want %d", off, 16+ptrSize)
	}
	if off := unsafe.Offsetof(ifs.SearchList); off != 16+2*ptrSize {
		t.Errorf("dnsInterfaceSettings.SearchList offset = %d, want %d", off, 16+2*ptrSize)
	}
	if off := unsafe.Offsetof(ifs.RegistrationEnabled); off != 16+3*ptrSize {
		t.Errorf("dnsInterfaceSettings.RegistrationEnabled offset = %d, want %d", off, 16+3*ptrSize)
	}
	if off := unsafe.Offsetof(ifs.EnableLLMNR); off != 16+3*ptrSize+8 {
		t.Errorf("dnsInterfaceSettings.EnableLLMNR offset = %d, want %d", off, 16+3*ptrSize+8)
	}
	if off := unsafe.Offsetof(ifs.ProfileNameServer); off != 16+3*ptrSize+16 {
		t.Errorf("dnsInterfaceSettings.ProfileNameServer offset = %d, want %d", off, 16+3*ptrSize+16)
	}
	wantIFSSize := 32 + 4*ptrSize
	if sz := unsafe.Sizeof(ifs); sz != wantIFSSize {
		t.Errorf("sizeof(dnsInterfaceSettings) = %d, want %d", sz, wantIFSSize)
	}

	// Verify oleVariant layout matches Win32 VARIANT (24 bytes on 64-bit, 16 bytes on 32-bit).
	var v oleVariant
	wantVariantSize := 8 + 2*ptrSize
	if sz := unsafe.Sizeof(v); sz != wantVariantSize {
		t.Errorf("sizeof(oleVariant) = %d, want %d", sz, wantVariantSize)
	}
	if off := unsafe.Offsetof(v.val); off != 8 {
		t.Errorf("oleVariant.val offset = %d, want 8", off)
	}
}

func TestWinAPIFlushAndNotify(t *testing.T) {
	if !hasDnsFlushResolverCache() {
		t.Skip("DnsFlushResolverCache not available")
	}
	if err := dnsFlushResolverCache(); err != nil {
		t.Fatalf("dnsFlushResolverCache: %v", err)
	}
	if !hasDnsNotifyResolver() {
		t.Skip("DnsNotifyResolver not available")
	}
	if err := dnsNotifyResolver(); err != nil {
		t.Fatalf("dnsNotifyResolver: %v", err)
	}
}

func TestWinAPIGetGlobalDNSSettings(t *testing.T) {
	if !hasDnsSettingsAPI() {
		t.Skip("GetDnsSettings API not available (pre-Windows 10 2004)")
	}
	got, err := getGlobalDNSSettings()
	if err != nil {
		t.Fatalf("getGlobalDNSSettings: %v", err)
	}
	if got.Hostname == "" {
		t.Errorf("getGlobalDNSSettings returned empty Hostname")
	}
}

func TestWinAPIGetADForestName(t *testing.T) {
	t0 := time.Now()
	forest, err := getADForestName()
	d := time.Since(t0)
	if err != nil && !errors.Is(err, windows.ERROR_NO_SUCH_DOMAIN) {
		t.Fatalf("getADForestName: unexpected error %v (took %v)", err, d)
	}
	if d > 2*time.Second {
		t.Errorf("getADForestName took %v; DS_BACKGROUND_ONLY should not block", d)
	}
	t.Logf("getADForestName() = %q, err = %v (in %v)", forest, err, d)
}

func TestNRPTTransactedWriteAndDelete(t *testing.T) {
	if !winutil.IsCurrentProcessElevated() {
		t.Skip("requires elevated privileges to modify NRPT registry keys")
	}
	if !hasRegTransactedAPI() {
		t.Skip("KTM transacted registry APIs not available")
	}

	db := newNRPTRuleDatabase(t.Logf)
	defer func() {
		if err := db.DelAllRuleKeys(); err != nil {
			t.Errorf("cleanup DelAllRuleKeys: %v", err)
		}
		db.Close()
	}()

	ensureNoRules(t)

	domains := genRandomSubdomains(t, nrptMaxDomainsPerRule+5)
	servers := []string{"100.100.100.100"}

	// Multi-chunk write (2 rules), then shrink to 1 rule, then delete all.
	for _, n := range []int{len(domains), 1, nrptMaxDomainsPerRule, 3} {
		if err := db.WriteSplitDNSConfig(servers, domains[:n]); err != nil {
			t.Fatalf("WriteSplitDNSConfig(%d domains): %v", n, err)
		}
		validateRegistry(t, nrptBaseLocal, domains[:n])
	}

	if err := db.DelAllRuleKeys(); err != nil {
		t.Fatalf("DelAllRuleKeys: %v", err)
	}
	ensureNoRules(t)
}
