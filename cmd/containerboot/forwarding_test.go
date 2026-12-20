// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"tailscale.com/util/linuxfw"
)

type dnatCall struct {
	origDst netip.Addr
	dsts    []netip.Addr
}

type recordingNetfilterRunner struct {
	*linuxfw.FakeNetfilterRunner
	hasIPv6NAT bool
	dnatCalls  []dnatCall
	dnatErr    map[netip.Addr]error
}

func (r *recordingNetfilterRunner) HasIPV6NAT() bool {
	return r.hasIPv6NAT
}

func (r *recordingNetfilterRunner) DNATWithLoadBalancer(origDst netip.Addr, dsts []netip.Addr) error {
	r.dnatCalls = append(r.dnatCalls, dnatCall{
		origDst: origDst,
		dsts:    slices.Clone(dsts),
	})
	if err, ok := r.dnatErr[origDst]; ok {
		return err
	}
	return nil
}

func TestInstallIngressForwardingRuleForDNSTarget(t *testing.T) {
	tsv4 := netip.MustParseAddr("100.64.0.1")
	tsv6 := netip.MustParseAddr("fd7a:115c:a1e0::1")
	dualTSIPs := []netip.Prefix{
		netip.PrefixFrom(tsv4, 32),
		netip.PrefixFrom(tsv6, 128),
	}
	v4OnlyTSIPs := []netip.Prefix{netip.PrefixFrom(tsv4, 32)}
	v6OnlyTSIPs := []netip.Prefix{netip.PrefixFrom(tsv6, 128)}

	backendV4Short := net.IP{10, 0, 0, 1}
	backendV4Mapped := net.ParseIP("10.0.0.2") // 16-byte IPv4-mapped form
	backendV6A := net.ParseIP("2001:db8::1")
	backendV6B := net.ParseIP("2001:db8::2")

	addrV4Short := netip.MustParseAddr("10.0.0.1")
	addrV4Mapped := netip.MustParseAddr("10.0.0.2")
	addrV6A := netip.MustParseAddr("2001:db8::1")
	addrV6B := netip.MustParseAddr("2001:db8::2")

	wantV6Err := errors.New("boom")

	tests := []struct {
		name        string
		backends    []net.IP
		tsIPs       []netip.Prefix
		hasIPv6NAT  bool
		dnatErr     map[netip.Addr]error
		wantDNAT    []dnatCall
		wantClamped []netip.Addr
		wantErr     bool
	}{
		{
			name:        "ipv4_only_backends_do_not_install_ipv6",
			backends:    []net.IP{backendV4Short, backendV4Mapped},
			tsIPs:       dualTSIPs,
			hasIPv6NAT:  true,
			wantDNAT:    []dnatCall{{origDst: tsv4, dsts: []netip.Addr{addrV4Short, addrV4Mapped}}},
			wantClamped: []netip.Addr{tsv4},
		},
		{
			name:        "ipv6_only_backends_install_ipv6",
			backends:    []net.IP{backendV6A, backendV6B},
			tsIPs:       dualTSIPs,
			hasIPv6NAT:  true,
			wantDNAT:    []dnatCall{{origDst: tsv6, dsts: []netip.Addr{addrV6A, addrV6B}}},
			wantClamped: []netip.Addr{tsv6},
		},
		{
			name:       "dual_stack_backends_separated_cleanly",
			backends:   []net.IP{backendV4Short, backendV4Mapped, backendV6A, backendV6B},
			tsIPs:      dualTSIPs,
			hasIPv6NAT: true,
			wantDNAT: []dnatCall{
				{origDst: tsv4, dsts: []netip.Addr{addrV4Short, addrV4Mapped}},
				{origDst: tsv6, dsts: []netip.Addr{addrV6A, addrV6B}},
			},
			wantClamped: []netip.Addr{tsv4, tsv6},
		},
		{
			name:       "ipv6_backends_skipped_without_ipv6_nat",
			backends:   []net.IP{backendV6A},
			tsIPs:      dualTSIPs,
			hasIPv6NAT: false,
		},
		{
			name:       "ipv6_backends_skipped_without_tsv6",
			backends:   []net.IP{backendV6A},
			tsIPs:      v4OnlyTSIPs,
			hasIPv6NAT: true,
		},
		{
			name:       "ipv4_backends_skipped_without_tsv4",
			backends:   []net.IP{backendV4Short},
			tsIPs:      v6OnlyTSIPs,
			hasIPv6NAT: true,
		},
		{
			name:       "invalid_backends_skipped",
			backends:   []net.IP{nil, {}, {1, 2, 3}, backendV4Short},
			tsIPs:      dualTSIPs,
			hasIPv6NAT: true,
			wantDNAT:   []dnatCall{{origDst: tsv4, dsts: []netip.Addr{addrV4Short}}},
			wantClamped: []netip.Addr{tsv4},
		},
		{
			name:       "ipv6_dnat_error_returned",
			backends:   []net.IP{backendV6A},
			tsIPs:      dualTSIPs,
			hasIPv6NAT: true,
			dnatErr:    map[netip.Addr]error{tsv6: wantV6Err},
			wantDNAT:   []dnatCall{{origDst: tsv6, dsts: []netip.Addr{addrV6A}}},
			wantErr:    true,
		},
	}

	dnatCallCmp := cmp.AllowUnexported(dnatCall{})
	addrComparer := cmp.Comparer(func(a, b netip.Addr) bool { return a == b })

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			nfr := &recordingNetfilterRunner{
				FakeNetfilterRunner: linuxfw.NewFakeNetfilterRunner(),
				hasIPv6NAT:          tc.hasIPv6NAT,
				dnatErr:             tc.dnatErr,
			}
			err := installIngressForwardingRuleForDNSTarget(t.Context(), tc.backends, tc.tsIPs, nfr)
			if tc.wantErr {
				if !errors.Is(err, wantV6Err) {
					t.Fatalf("err = %v, want wrapping %v", err, wantV6Err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if diff := cmp.Diff(tc.wantDNAT, nfr.dnatCalls, dnatCallCmp, addrComparer); diff != "" {
				t.Errorf("DNATWithLoadBalancer calls mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantClamped, nfr.GetClampedAddrs(), addrComparer); diff != "" {
				t.Errorf("ClampMSSToPMTU calls mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
