// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"tailscale.com/types/key"
)

// Barriers must make progress while both directions are continuously active,
// including when receipts/cold activation compete for control-owner service.
func TestPeerDatapathBusyBarriers(t *testing.T) {
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})
	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, 0)})
	receiveDatapathPacket(t, b, 1280, 0)
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	for _, pair := range [][2]*datapathTestStack{{a, b}, {b, a}} {
		workers.Go(func() {
			for seq := uint64(1); ; seq++ {
				batch := [][]byte{datapathTestPacket(1280, pair[0].ip, pair[1].ip, seq)}
				select {
				case pair[0].tun.out <- batch:
				case <-ctx.Done():
					return
				}
			}
		})
		workers.Go(func() {
			for {
				select {
				case <-pair[1].tun.in:
				case <-ctx.Done():
					return
				}
			}
		})
	}
	defer func() { cancel(); workers.Wait() }()
	finished := make(chan error, 1)
	go func() {
		k := a.key.Public()
		for round := range 20 {
			allowed := []netip.Prefix{netip.PrefixFrom(a.ip, 32)}
			if round%2 == 0 {
				allowed = []netip.Prefix{netip.MustParsePrefix("100.99.0.1/32")}
			}
			conf := PeerDatapathPeerConfig{Key: k, AllowedIPs: allowed}
			if err := b.peer.SyncPeer(k, conf, true); err != nil {
				finished <- err
				return
			}
			if round%5 == 0 {
				if err := b.peer.SetPrivateKey(key.NodePrivate{}); err != nil {
					finished <- err
					return
				}
				if err := b.peer.SetPrivateKey(b.key); err != nil {
					finished <- err
					return
				}
				if err := a.peer.MarkForHandshake(b.key.Public()); err != nil {
					finished <- err
					return
				}
			}
		}
		finished <- nil
	}()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		// Unblock every owned resource before reporting a deadlock, so cleanup
		// does not leave an unobserved control operation running after the test.
		a.peer.Close()
		b.peer.Close()
		<-finished
		t.Fatal("configuration barrier starved or deadlocked under duplex traffic")
	}
}
