// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnstate_test

import (
	"net/netip"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

func TestPeerStatusIsRouter(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status ipnstate.PeerStatus
		want   bool
	}{
		{
			name:   "empty",
			status: ipnstate.PeerStatus{},
			want:   false,
		},
		{
			name: "invalid",
			status: ipnstate.PeerStatus{
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("100.64.0.1"),
				},
				AllowedIPs: new(views.SliceOf([]netip.Prefix{})),
			},
			want: false,
		},
		{
			name: "plain-ipv4",
			status: ipnstate.PeerStatus{
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("100.64.0.1"),
				},
				AllowedIPs: new(views.SliceOf([]netip.Prefix{
					netip.MustParsePrefix("100.64.0.1/32"),
				})),
			},
			want: false,
		},
		{
			name: "plain-ipv6",
			status: ipnstate.PeerStatus{
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("fd7a:115c:a1e0::1"),
				},
				AllowedIPs: new(views.SliceOf([]netip.Prefix{
					netip.MustParsePrefix("fd7a:115c:a1e0::1/128"),
				})),
			},
			want: false,
		},
		{
			name: "plain-ipv4-ipv6",
			status: ipnstate.PeerStatus{
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("100.64.0.1"),
					netip.MustParseAddr("fd7a:115c:a1e0::1"),
				},
				AllowedIPs: new(views.SliceOf([]netip.Prefix{
					netip.MustParsePrefix("100.64.0.1/32"),
					netip.MustParsePrefix("fd7a:115c:a1e0::1/128"),
				})),
			},
			want: false,
		},
		{
			name: "exit-node-ipv4",
			status: ipnstate.PeerStatus{
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("100.64.0.1"),
				},
				AllowedIPs: new(views.SliceOf([]netip.Prefix{
					netip.MustParsePrefix("100.64.0.1/32"),
					netip.MustParsePrefix("0.0.0.0/0"),
				})),
			},
			want: true,
		},
		{
			name: "exit-node-ipv6",
			status: ipnstate.PeerStatus{
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("fd7a:115c:a1e0::1"),
				},
				AllowedIPs: new(views.SliceOf([]netip.Prefix{
					netip.MustParsePrefix("fd7a:115c:a1e0::1/128"),
					netip.MustParsePrefix("::/0"),
				})),
			},
			want: true,
		},
		{
			name: "exit-node-ipv4-ipv6",
			status: ipnstate.PeerStatus{
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("100.64.0.1"),
					netip.MustParseAddr("fd7a:115c:a1e0::1"),
				},
				AllowedIPs: new(views.SliceOf([]netip.Prefix{
					netip.MustParsePrefix("100.64.0.1/32"),
					netip.MustParsePrefix("fd7a:115c:a1e0::1/128"),
					netip.MustParsePrefix("0.0.0.0/0"),
					netip.MustParsePrefix("::/0"),
				})),
			},
			want: true,
		},
		{
			name: "subnet-router-ipv4",
			status: ipnstate.PeerStatus{
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("100.64.0.1"),
				},
				AllowedIPs: new(views.SliceOf([]netip.Prefix{
					netip.MustParsePrefix("100.64.0.1/32"),
					netip.MustParsePrefix("192.0.2.0/24"),
				})),
			},
			want: true,
		},
		{
			name: "subnet-router-ipv6",
			status: ipnstate.PeerStatus{
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("fd7a:115c:a1e0::1"),
				},
				AllowedIPs: new(views.SliceOf([]netip.Prefix{
					netip.MustParsePrefix("fd7a:115c:a1e0::1/128"),
					netip.MustParsePrefix("2001:db8::/32"),
				})),
			},
			want: true,
		},
		{
			name: "subnet-router-ipv4-ipv6",
			status: ipnstate.PeerStatus{
				TailscaleIPs: []netip.Addr{
					netip.MustParseAddr("100.64.0.1"),
					netip.MustParseAddr("fd7a:115c:a1e0::1"),
				},
				AllowedIPs: new(views.SliceOf([]netip.Prefix{
					netip.MustParsePrefix("100.64.0.1/32"),
					netip.MustParsePrefix("fd7a:115c:a1e0::1/128"),
					netip.MustParsePrefix("192.0.2.0/24"),
					netip.MustParsePrefix("2001:db8::/32"),
				})),
			},
			want: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.status.IsRouter(); got != tc.want {
				t.Errorf("got %t, want %t", got, tc.want)
			}

			// Check that [tailcfg.Node.IsRouter] agrees.
			if got := nodeFromPeerStatus(&tc.status).IsRouter(); got != tc.want {
				t.Errorf("tailcfg.Node: got %t, want %t", got, tc.want)
			}
		})
	}
}

// nodeFromPeerStatus returns the [tailcfg.Node] that ps would be
// derived from, for the fields that IsRouter looks at.
func nodeFromPeerStatus(ps *ipnstate.PeerStatus) *tailcfg.Node {
	n := &tailcfg.Node{}
	for _, ip := range ps.TailscaleIPs {
		n.Addresses = append(n.Addresses, netip.PrefixFrom(ip, ip.BitLen()))
	}
	if ps.AllowedIPs != nil {
		n.AllowedIPs = ps.AllowedIPs.AsSlice()
	}
	return n
}

func TestIsConn25Connector(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status *ipnstate.PeerStatus
		want   bool
	}{
		{
			name:   "plain",
			status: &ipnstate.PeerStatus{},
			want:   false,
		},
		{
			name: "connector",
			status: &ipnstate.PeerStatus{
				CapMap: tailcfg.NodeCapMap{
					nodecap.Conn25Connector: nil,
				},
			},
			want: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.status.IsConn25Connector(); got != tc.want {
				t.Errorf("got %t, want %t", got, tc.want)
			}
		})
	}
}

func TestStatusBuilderMutatePeerStatus(t *testing.T) {
	var sb ipnstate.StatusBuilder
	k := key.NewNode().Public()
	expiry := time.Unix(1000, 0)
	loc := &tailcfg.Location{Country: "US"}

	sb.MutatePeerStatus(k, func(ps *ipnstate.PeerStatus) {
		ps.InEngine = true
		ps.RxBytes = 123
	})
	sb.MutatePeerStatus(k, func(ps *ipnstate.PeerStatus) {
		ps.InMagicSock = true
		ps.Relay = "nyc"
	})
	sb.MutatePeerStatus(k, func(ps *ipnstate.PeerStatus) {
		ps.InNetworkMap = true
		ps.HostName = "peer1"
		ps.KeyExpiry = &expiry
		ps.Location = loc
	})

	// A nil map entry set via MutateStatus is initialized instead of panicking.
	kNil := key.NewNode().Public()
	sb.MutateStatus(func(st *ipnstate.Status) {
		st.Peer[kNil] = nil
	})
	sb.MutatePeerStatus(kNil, func(ps *ipnstate.PeerStatus) {
		ps.HostName = "recovered"
	})

	st := sb.Status()
	got := st.Peer[k]
	if got == nil {
		t.Fatal("missing peer status")
	}
	if got.PublicKey != k {
		t.Errorf("PublicKey = %v, want %v", got.PublicKey, k)
	}
	if !got.InEngine || !got.InMagicSock || !got.InNetworkMap {
		t.Errorf("flags = (%v, %v, %v), want all true", got.InEngine, got.InMagicSock, got.InNetworkMap)
	}
	if got.RxBytes != 123 || got.Relay != "nyc" || got.HostName != "peer1" {
		t.Errorf("fields = (%d, %q, %q), want (123, nyc, peer1)", got.RxBytes, got.Relay, got.HostName)
	}
	if got.KeyExpiry != &expiry || got.Location != loc {
		t.Errorf("KeyExpiry/Location not preserved")
	}
	if gotNil := st.Peer[kNil]; gotNil == nil || gotNil.PublicKey != kNil || gotNil.HostName != "recovered" {
		t.Errorf("recovered nil entry = %+v, want HostName=recovered", gotNil)
	}

	// Mutating after Status locks the builder must be a no-op.
	called := false
	sb.MutatePeerStatus(k, func(ps *ipnstate.PeerStatus) {
		called = true
		ps.HostName = "after-lock"
	})
	if called || st.Peer[k].HostName != "peer1" {
		t.Fatalf("MutatePeerStatus ran after Status(): called=%v HostName=%q", called, st.Peer[k].HostName)
	}
}

func TestStatusBuilderMutatePeerStatusNoAlloc(t *testing.T) {
	var sb ipnstate.StatusBuilder
	k := key.NewNode().Public()
	sb.MutatePeerStatus(k, func(ps *ipnstate.PeerStatus) {
		ps.InEngine = true
	})

	hostName := "peer"
	rxBytes := int64(42)
	if got := testing.AllocsPerRun(100, func() {
		sb.MutatePeerStatus(k, func(ps *ipnstate.PeerStatus) {
			ps.HostName = hostName
			ps.RxBytes = rxBytes
			ps.InNetworkMap = true
		})
	}); got != 0 {
		t.Fatalf("existing peer mutation allocated %v times, want 0", got)
	}
}
