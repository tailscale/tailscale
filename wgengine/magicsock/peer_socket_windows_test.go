// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard && windows

package magicsock

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/batching"
	"tailscale.com/types/nettype"
)

// TestWindowsConnectedPeerSocketDemux verifies Winsock's 2-tuple UDP demux
// contract when a seed socket and per-peer connected sockets share the same
// (localIP, localPort) via SO_REUSEADDR:
//   - Connected peer sockets transmit concurrently (with USO) using the seed
//     socket's local port.
//   - Inbound datagrams from both connected peers and unsolicited remotes are
//     delivered cleanly to the seed socket without hijacking or drops.
func TestWindowsConnectedPeerSocketDemux(t *testing.T) {
	for _, tc := range []struct {
		name     string
		network  string
		seedAddr string
		peerAddr string
		dstIP    string
	}{
		{"udp4-wildcard", "udp4", "0.0.0.0:0", "127.0.0.1:0", "127.0.0.1"},
		{"udp4-loopback", "udp4", "127.0.0.1:0", "127.0.0.1:0", "127.0.0.1"},
		{"udp6-wildcard", "udp6", "[::]:0", "[::1]:0", "::1"},
		{"udp6-loopback", "udp6", "[::1]:0", "[::1]:0", "::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lc := net.ListenConfig{Control: wrapSeedSocketControl(nil)}
			seedRaw, err := lc.ListenPacket(context.Background(), tc.network, tc.seedAddr)
			if err != nil {
				t.Skipf("listen %s %s: %v", tc.network, tc.seedAddr, err)
			}
			defer seedRaw.Close()
			seedUDP := seedRaw.(*net.UDPConn)
			seedPort := uint16(seedUDP.LocalAddr().(*net.UDPAddr).Port)

			var ruc RebindingUDPConn
			ruc.mu.Lock()
			ruc.setConnLocked([]nettype.PacketConn{seedUDP}, 1, tc.network, nil)
			ruc.mu.Unlock()
			defer ruc.Close()

			peerA, err := net.ListenPacket(tc.network, tc.peerAddr)
			if err != nil {
				t.Fatal(err)
			}
			defer peerA.Close()
			peerB, err := net.ListenPacket(tc.network, tc.peerAddr)
			if err != nil {
				t.Fatal(err)
			}
			defer peerB.Close()

			peerAAP := peerA.LocalAddr().(*net.UDPAddr).AddrPort()
			peerBAP := peerB.LocalAddr().(*net.UDPAddr).AddrPort()

			c := &Conn{}
			sockA, err := openConnectedPeerSocket(context.Background(), c, &ruc, tc.network, seedPort, peerAAP)
			if err != nil {
				t.Fatalf("openConnectedPeerSocket: %v", err)
			}
			defer sockA.Close()

			if sockA.LocalAddr().Port() != seedPort {
				t.Fatalf("connected socket local port = %d, want %d", sockA.LocalAddr().Port(), seedPort)
			}

			// TX batch (USO) from sockA -> peerA must arrive with source port == seedPort.
			buffs := [][]byte{[]byte("tx-0001"), []byte("tx-0002"), []byte("tx-0003")}
			if err := sockA.WriteBatch(buffs, 0); err != nil {
				t.Fatalf("sockA.WriteBatch: %v", err)
			}
			peerA.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 64)
			for i := range buffs {
				n, from, err := peerA.ReadFrom(buf)
				if err != nil {
					t.Fatalf("peerA.ReadFrom[%d]: %v", i, err)
				}
				if got := string(buf[:n]); got != string(buffs[i]) {
					t.Fatalf("peerA pkt[%d] = %q, want %q", i, got, string(buffs[i]))
				}
				if from.(*net.UDPAddr).Port != int(seedPort) {
					t.Fatalf("peerA pkt[%d] src port = %d, want %d", i, from.(*net.UDPAddr).Port, seedPort)
				}
			}

			// Inbound packets from both peerA (connected) and peerB (unsolicited)
			// must arrive on the seed socket without hijacking or drops.
			dst := &net.UDPAddr{IP: net.ParseIP(tc.dstIP), Port: int(seedPort)}
			if _, err := peerA.WriteTo([]byte("from-A"), dst); err != nil {
				t.Fatalf("peerA.WriteTo: %v", err)
			}
			if _, err := peerB.WriteTo([]byte("from-B"), dst); err != nil {
				t.Fatalf("peerB.WriteTo: %v", err)
			}

			seedConn := ruc.connAt(0).(batching.Conn)
			seedConn.SetReadDeadline(time.Now().Add(time.Second))
			slab := make([]byte, batching.ReadSlabMultiple)
			pkts := make([]batching.ReceivedPacket, batching.MinimumReadBatchSize)
			got := map[string]netip.AddrPort{}
			for len(got) < 2 {
				n, err := seedConn.ReadBatch(slab, pkts)
				if err != nil {
					t.Fatalf("seed ReadBatch (got=%v): %v", got, err)
				}
				for i := range n {
					msg := string(slab[pkts[i].Offset : pkts[i].Offset+pkts[i].Size])
					got[msg] = pkts[i].Source
				}
			}
			wantA := netip.AddrPortFrom(peerAAP.Addr().Unmap(), peerAAP.Port())
			wantB := netip.AddrPortFrom(peerBAP.Addr().Unmap(), peerBAP.Port())
			if got["from-A"] != wantA {
				t.Fatalf("from-A source = %v, want %v", got["from-A"], wantA)
			}
			if got["from-B"] != wantB {
				t.Fatalf("from-B source = %v, want %v", got["from-B"], wantB)
			}
		})
	}
}
