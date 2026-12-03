// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package netcheck

import (
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
)

func TestRunProbeIPv4NoRoute(t *testing.T) {
	dm := &tailcfg.DERPMap{
		Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {
				RegionID: 1,
				Nodes: []*tailcfg.DERPNode{{
					Name:     "1a",
					RegionID: 1,
					IPv4:     "192.0.2.1",
					IPv6:     "none",
					STUNPort: 3478,
				}},
			},
		},
	}

	for _, test := range []struct {
		name        string
		sendErr     error
		wantNoRoute bool
	}{
		{"network-unreachable", syscall.ENETUNREACH, true},
		{"other-send-error", syscall.EADDRNOTAVAIL, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := newTestClient(t)
			c.SendPacket = func([]byte, netip.AddrPort) (int, error) {
				return 0, &net.OpError{Op: "write", Net: "udp4", Err: &os.SyscallError{
					Syscall: "sendto", Err: test.sendErr,
				}}
			}
			rs := &reportState{
				c:        c,
				report:   newReport(),
				inFlight: map[stun.TxID]func(netip.AddrPort){},
			}

			rs.runProbe(t.Context(), dm, probe{node: "1a", proto: probeIPv4}, func() {})

			if rs.report.IPv4CanSend {
				t.Error("IPv4CanSend = true, want false")
			}
			if got := rs.report.IPv4NoRoute; got != test.wantNoRoute {
				t.Errorf("IPv4NoRoute = %v, want %v", got, test.wantNoRoute)
			}
		})
	}
}
