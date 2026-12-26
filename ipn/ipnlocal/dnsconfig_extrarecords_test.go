// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"net/netip"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/netmap"
	"tailscale.com/util/dnsname"
)

func fqdn(s string) dnsname.FQDN {
	f, err := dnsname.ToFQDN(s)
	if err != nil {
		panic(err)
	}
	return f
}

// TestDNSConfigForNetmapLocalExtraRecords verifies that local, user-configured
// records (ipn.Prefs.ExtraDNSRecords; issue #1543) are merged into MagicDNS
// alongside control-plane records (tailcfg.DNSConfig.ExtraRecords).
func TestDNSConfigForNetmapLocalExtraRecords(t *testing.T) {
	nm := &netmap.NetworkMap{
		DNS: tailcfg.DNSConfig{
			Proxied: true,
			ExtraRecords: []tailcfg.DNSRecord{
				{Name: "control.example.ts.net.", Value: "100.64.0.1"},
			},
		},
	}
	prefs := ipn.Prefs{
		CorpDNS: true,
		ExtraDNSRecords: []tailcfg.DNSRecord{
			{Name: "printer.home.arpa", Type: "A", Value: "192.168.1.50"},
			{Name: "nas.home.arpa", Type: "AAAA", Value: "fd00::1"},
			{Name: "v4-and-v6.home.arpa", Value: "10.0.0.5"},
			{Name: "v4-and-v6.home.arpa", Value: "10.0.0.6"},
			// Invalid entries must be silently ignored:
			{Name: "bad-ip.home.arpa", Value: "not-an-ip"},
			{Name: "", Value: "192.168.1.99"},
			{Name: "bad name with spaces", Value: "192.168.1.99"},
			{Name: "unsupported.home.arpa", Type: "CNAME", Value: "example.com"},
		},
	}

	dcfg := dnsConfigForNetmap(nm, nil, prefs.View(), false, (&tstest.MemLogger{}).Logf, "linux", nil)

	hosts := dcfg.Hosts

	// Control-plane record still present.
	if got := hosts[fqdn("control.example.ts.net")]; len(got) != 1 || got[0] != netip.MustParseAddr("100.64.0.1") {
		t.Errorf("control ExtraRecord missing: hosts[%q] = %v", "control.example.ts.net", got)
	}

	if got := hosts[fqdn("printer.home.arpa")]; len(got) != 1 || got[0] != netip.MustParseAddr("192.168.1.50") {
		t.Errorf("local A record missing: hosts[%q] = %v", "printer.home.arpa", got)
	}
	if got := hosts[fqdn("nas.home.arpa")]; len(got) != 1 || got[0] != netip.MustParseAddr("fd00::1") {
		t.Errorf("local AAAA record missing: hosts[%q] = %v", "nas.home.arpa", got)
	}
	// Multiple addresses for one name accumulate.
	got := hosts[fqdn("v4-and-v6.home.arpa")]
	if len(got) != 2 {
		t.Fatalf("multi-address name: got %v, want 2 addrs", got)
	}

	// Invalid / unsupported records ignored.
	for _, bad := range []string{"bad-ip.home.arpa", "unsupported.home.arpa"} {
		if _, ok := hosts[fqdn(bad)]; ok {
			t.Errorf("invalid record %q should not be present in Hosts", bad)
		}
	}

	// An authoritative (resolver-less) route is added for each extra-record
	// name so quad-100 answers it (coverExtraRecords).
	for _, name := range []string{"printer.home.arpa", "nas.home.arpa", "v4-and-v6.home.arpa"} {
		route, ok := dcfg.Routes[fqdn(name)]
		if !ok {
			t.Errorf("no authoritative route added for extra record %q; routes=%v", name, dcfg.Routes)
			continue
		}
		if len(route) != 0 {
			t.Errorf("route for %q should be resolver-less, got %v", name, route)
		}
	}
}

// TestDNSConfigForNetmapLocalExtraRecordsNeedCorpDNS documents that local
// records are only turned into resolvable routes when MagicDNS (CorpDNS) is on.
func TestDNSConfigForNetmapLocalExtraRecordsNeedCorpDNS(t *testing.T) {
	nm := &netmap.NetworkMap{DNS: tailcfg.DNSConfig{Proxied: true}}
	prefs := ipn.Prefs{
		CorpDNS:         false,
		ExtraDNSRecords: []tailcfg.DNSRecord{{Name: "x.home.arpa", Value: "192.168.1.1"}},
	}
	dcfg := dnsConfigForNetmap(nm, nil, prefs.View(), false, (&tstest.MemLogger{}).Logf, "linux", nil)
	// Hosts entry is added, but no authoritative route without CorpDNS.
	if _, ok := dcfg.Hosts[fqdn("x.home.arpa")]; !ok {
		t.Errorf("local record should still populate Hosts; got %v", dcfg.Hosts)
	}
	if _, ok := dcfg.Routes[fqdn("x.home.arpa")]; ok {
		t.Errorf("no authoritative route expected when CorpDNS is off; routes=%v", dcfg.Routes)
	}
}

// TestEditPrefs_ExtraDNSRecords verifies that local custom DNS records can be
// set through EditPrefs (as `tailscale dns records add/remove` does) and are
// persisted in prefs.
func TestEditPrefs_ExtraDNSRecords(t *testing.T) {
	b := newTestLocalBackend(t)

	recs := []tailcfg.DNSRecord{
		{Name: "printer.home.arpa.", Type: "A", Value: "192.168.1.50"},
		{Name: "nas.home.arpa.", Type: "AAAA", Value: "fd00::1"},
	}
	_, err := b.EditPrefs(&ipn.MaskedPrefs{
		Prefs:              ipn.Prefs{ExtraDNSRecords: recs},
		ExtraDNSRecordsSet: true,
	})
	if err != nil {
		t.Fatalf("EditPrefs: %v", err)
	}

	got := b.Prefs().ExtraDNSRecords()
	if got.Len() != 2 {
		t.Fatalf("got %d records, want 2: %v", got.Len(), got.AppendTo(nil))
	}
	if got.At(0) != recs[0] || got.At(1) != recs[1] {
		t.Fatalf("records mismatch: got %v want %v", got.AppendTo(nil), recs)
	}

	// Clearing with an empty (but set) slice removes them.
	_, err = b.EditPrefs(&ipn.MaskedPrefs{
		Prefs:              ipn.Prefs{ExtraDNSRecords: nil},
		ExtraDNSRecordsSet: true,
	})
	if err != nil {
		t.Fatalf("EditPrefs clear: %v", err)
	}
	if b.Prefs().ExtraDNSRecords().Len() != 0 {
		t.Fatalf("records not cleared: %v", b.Prefs().ExtraDNSRecords().AppendTo(nil))
	}
}
