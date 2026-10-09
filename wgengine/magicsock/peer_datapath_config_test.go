// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/tstest"
	"tailscale.com/types/key"
)

func TestPeerDatapathInterop(t *testing.T) {
	for _, remote := range []string{"device", "peer"} {
		t.Run(remote, func(t *testing.T) {
			a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
			a.peerMode = true
			b.peerMode = remote == "peer"
			configureDatapathTestStack(t, a, []*datapathTestStack{b})
			configureDatapathTestStack(t, b, []*datapathTestStack{a})
			if status := a.peer.Status(); len(status) != 0 {
				t.Fatalf("idle cores = %d, want 0", len(status))
			}
			for i := range 3 {
				seq := uint64(i + 1)
				injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, seq), datapathTestPacket(1280, a.ip6, b.ip6, seq+100)})
				receiveDatapathPacket(t, b, 1280, seq)
				receiveDatapathPacket(t, b, 1280, seq+100)
				injectDatapathBatch(t, b, [][]byte{datapathTestPacket(1280, b.ip, a.ip, seq+200)})
				receiveDatapathPacket(t, a, 1280, seq+200)
			}
			status := a.peer.Status()
			if len(status) != 1 || status[0].TxBytes == 0 || status[0].RxBytes == 0 || status[0].LastHandshake.IsZero() {
				t.Fatalf("missing active status: %+v", status)
			}
			a.peer.Close()
			a.peer.Close()
			select {
			case <-a.peer.Wait():
			default:
				t.Fatal("Close did not close Wait")
			}
		})
	}
}

func TestPeerDatapathConfigAndReset(t *testing.T) {
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})
	setConfig := func(exists bool, ips []netip.Prefix) {
		t.Helper()
		conf := PeerDatapathPeerConfig{Key: a.key.Public(), AllowedIPs: ips}
		if err := b.peer.SetPeerConfigFunc(func(k key.NodePublic) (PeerDatapathPeerConfig, bool) {
			return conf, exists && k == conf.Key
		}); err != nil {
			t.Fatal(err)
		}
		if err := b.peer.SyncPeer(conf.Key, conf, exists); err != nil {
			t.Fatal(err)
		}
	}
	send := func(seq uint64) {
		injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, seq)})
	}
	send(1)
	receiveDatapathPacket(t, b, 1280, 1)
	setConfig(true, []netip.Prefix{netip.MustParsePrefix("100.99.99.99/32")})
	drops := b.peer.Stats().SourceDrops
	send(2)
	if err := tstest.WaitFor(time.Second, func() error {
		if b.peer.Stats().SourceDrops > drops {
			return nil
		}
		return errors.New("waiting for source-policy rejection")
	}); err != nil {
		t.Fatal(err)
	}
	setConfig(true, []netip.Prefix{netip.PrefixFrom(a.ip, 32)})
	send(3)
	receiveDatapathPacket(t, b, 1280, 3)
	setConfig(false, nil)
	if len(b.peer.Status()) != 0 {
		t.Fatal("removed peer remains active")
	}
	send(4)
	select {
	case <-b.tun.in:
		t.Fatal("removed peer delivered plaintext")
	case <-time.After(50 * time.Millisecond):
	}
	setConfig(true, []netip.Prefix{netip.PrefixFrom(a.ip, 32)})
	if len(b.peer.Status()) != 0 {
		t.Fatal("readding config activated idle crypto")
	}
	if err := a.peer.MarkForHandshake(b.key.Public()); err != nil {
		t.Fatal(err)
	}
	send(5)
	receiveDatapathPacket(t, b, 1280, 5)
	// Reset and reinstall identity without closing/recreating wrapped TUN.
	if err := b.peer.SetPrivateKey(key.NodePrivate{}); err != nil {
		t.Fatal(err)
	}
	if len(b.peer.Status()) != 0 {
		t.Fatal("reset retained crypto")
	}
	if err := b.peer.SetPrivateKey(b.key); err != nil {
		t.Fatal(err)
	}
	if err := a.peer.MarkForHandshake(b.key.Public()); err != nil {
		t.Fatal(err)
	}
	send(6)
	receiveDatapathPacket(t, b, 1280, 6)
}
