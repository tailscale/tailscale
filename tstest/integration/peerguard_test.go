// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package integration

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
)

// TestPeerGuardPackets starts actual tailscaled processes against local control
// and DERP servers. TSMP/ICMP and the TCP payload must traverse the opted-in
// backend; discovery-only ping or a successful tagged build is not this gate.
func TestPeerGuardPackets(t *testing.T) {
	for _, tc := range []struct {
		name               string
		legacyRemote, derp bool
	}{
		{"peer-peer-udp", false, false},
		{"peer-device-udp", true, false},
		{"peer-peer-derp", false, true},
		{"peer-device-derp", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := NewTestEnv(t)
			env.neverDirectUDP = tc.derp
			start := func(peer bool) (*TestNode, *Daemon) {
				t.Helper()
				t.Setenv("TS_DEBUG_PEERGUARD", fmt.Sprint(peer))
				n := NewTestNode(t, env, TUNMode(false))
				var selected atomic.Bool
				n.addLogLineHook(func(line []byte) {
					if strings.Contains(string(line), "peerguard: WireGuard backend selected") {
						selected.Store(true)
					}
				})
				d := n.StartDaemon()
				n.AwaitListening()
				n.MustUp()
				n.AwaitRunning()
				if selected.Load() != peer {
					t.Fatalf("PeerGuard selected = %v, want %v", selected.Load(), peer)
				}
				return n, d
			}
			n1, d1 := start(true)
			defer d1.MustCleanShutdown(t)
			n2, d2 := start(!tc.legacyRemote)
			defer d2.MustCleanShutdown(t)
			// Establish crypto first, including the authenticated TSMP disco-key
			// exchange. Then verify the discovered path for subsequent traffic.
			bootstrap := &local.Client{Socket: n1.sockFile, UseSocketOnly: true}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			result, err := bootstrap.Ping(ctx, n2.AwaitIP4(), tailcfg.PingTSMP)
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			if result.Err != "" {
				t.Fatal(result.Err)
			}
			if err := tstest.WaitFor(10*time.Second, func() error {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				result, err := bootstrap.Ping(ctx, n2.AwaitIP4(), tailcfg.PingDisco)
				if err != nil {
					return err
				}
				if result.Err != "" {
					return fmt.Errorf("discovery: %s", result.Err)
				}
				if tc.derp && result.DERPRegionID != 0 {
					t.Logf("selected DERP region %v", result.DERPRegionID)
					return nil
				}
				if !tc.derp && result.Endpoint != "" {
					t.Logf("selected direct UDP %s", result.Endpoint)
					return nil
				}
				return fmt.Errorf("waiting for expected transport: %+v", result)
			}); err != nil {
				for i, n := range []*TestNode{n1, n2} {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					lc := &local.Client{Socket: n.sockFile, UseSocketOnly: true}
					if dump, e := lc.Goroutines(ctx); e == nil {
						t.Logf("node %d goroutines:\n%s", i+1, dump)
					}
					cancel()
				}
				t.Fatal(err)
			}
			for _, pair := range [][2]*TestNode{{n1, n2}, {n2, n1}} {
				lc := &local.Client{Socket: pair[0].sockFile, UseSocketOnly: true}
				for _, ip := range pair[1].MustStatus().TailscaleIPs {
					for _, typ := range []tailcfg.PingType{tailcfg.PingTSMP, tailcfg.PingICMP} {
						ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						result, err := lc.Ping(ctx, ip, typ)
						cancel()
						if err != nil {
							t.Fatalf("%s ping %v: %v", typ, ip, err)
						}
						if result.Err != "" {
							t.Fatalf("%s ping %v: %s", typ, ip, result.Err)
						}
						t.Logf("%s ping %v: %.3fms", typ, ip, result.LatencySeconds*1000)
					}
				}
			}
			// Userspace networking forwards incoming TCP to a host listener.
			// Transfer enough data to exercise many vectors and return traffic,
			// rather than just the handshake or a scalar diagnostic packet.
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			serverDone := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					serverDone <- err
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				_, err = io.Copy(c, c)
				serverDone <- err
			}()
			ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			lc := &local.Client{Socket: n1.sockFile, UseSocketOnly: true}
			c, err := lc.DialTCP(ctx, n2.AwaitIP4().String(), uint16(ln.Addr().(*net.TCPAddr).Port))
			if err != nil {
				t.Fatal(err)
			}
			c.SetDeadline(time.Now().Add(10 * time.Second))
			payload := bytes.Repeat([]byte("PeerGuard daemon packet flow\n"), 4096)
			writeDone := make(chan error, 1)
			go func() { _, err := io.Copy(c, bytes.NewReader(payload)); writeDone <- err }()
			got := make([]byte, len(payload))
			_, readErr := io.ReadFull(c, got)
			c.Close()
			if err := <-writeDone; err != nil {
				t.Fatal(err)
			}
			if readErr != nil {
				t.Fatal(readErr)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("TCP payload mismatch")
			}
			if err := <-serverDone; err != nil {
				t.Fatal(err)
			}
			t.Logf("TCP echo: %d bytes matched", len(payload))
			if err := tstest.WaitFor(2*time.Second, func() error {
				st := n1.MustStatus()
				for _, p := range st.Peer {
					if p.TxBytes > 0 && p.RxBytes > 0 && !p.LastHandshake.IsZero() {
						return nil
					}
				}
				return fmt.Errorf("no owner-published traffic/handshake status")
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
