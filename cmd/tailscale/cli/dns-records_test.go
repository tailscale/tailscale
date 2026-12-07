// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"testing"

	"tailscale.com/tailcfg"
)

func TestNormalizeRecordName(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"example.com", "example.com."},
		{"example.com.", "example.com."},
		{"Example.COM", "example.com."},
		{" host.home.arpa ", "host.home.arpa."},
		{"a.b.c.d", "a.b.c.d."},
	}
	for _, c := range cases {
		got, err := normalizeRecordName(c.in)
		if err != nil {
			t.Errorf("normalizeRecordName(%q) error: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("normalizeRecordName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	for _, bad := range []string{"", "   ", "bad name", ".", "a..b"} {
		if got, err := normalizeRecordName(bad); err == nil {
			t.Errorf("normalizeRecordName(%q) = %q, want error", bad, got)
		}
	}
}

func TestCanonicalName(t *testing.T) {
	for in, want := range map[string]string{
		"Example.com.":  "example.com",
		"example.com":   "example.com",
		" example.com ": "example.com",
		"EXAMPLE.COM.":  "example.com",
	} {
		if got := canonicalName(in); got != want {
			t.Errorf("canonicalName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRecordType(t *testing.T) {
	cases := []struct {
		r    tailcfg.DNSRecord
		want string
	}{
		{tailcfg.DNSRecord{Value: "1.2.3.4"}, "A"},
		{tailcfg.DNSRecord{Value: "::1"}, "AAAA"},
		{tailcfg.DNSRecord{Type: "A", Value: "1.2.3.4"}, "A"},
		{tailcfg.DNSRecord{Type: "AAAA", Value: "::1"}, "AAAA"},
		{tailcfg.DNSRecord{Value: "not-an-ip"}, "A"},
	}
	for _, c := range cases {
		if got := recordType(c.r); got != c.want {
			t.Errorf("recordType(%+v) = %q, want %q", c.r, got, c.want)
		}
	}
}

func TestSortDNSRecords(t *testing.T) {
	recs := []tailcfg.DNSRecord{
		{Name: "b.home.arpa", Value: "10.0.0.2"},
		{Name: "a.home.arpa", Value: "10.0.0.9"},
		{Name: "a.home.arpa", Value: "10.0.0.1"},
		{Name: "A.home.arpa", Value: "::1"},
	}
	sortDNSRecords(recs)
	// case-insensitive by name, then value
	wantOrder := []string{
		"a.home.arpa|10.0.0.1",
		"a.home.arpa|10.0.0.9",
		"A.home.arpa|::1",
		"b.home.arpa|10.0.0.2",
	}
	for i, w := range wantOrder {
		got := recs[i].Name + "|" + recs[i].Value
		if got != w {
			t.Fatalf("sorted[%d] = %q, want %q (all=%+v)", i, got, w, recs)
		}
	}
}
