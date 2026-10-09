// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"net/netip"
	"testing"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestPeerDatapathIdentityRotation(t *testing.T) {
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})
	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, 1)})
	receiveDatapathPacket(t, b, 1280, 1)
	oldKey := b.key.Public()
	b.key = key.NewNode()
	if err := b.conn.SetPrivateKey(b.key); err != nil {
		t.Fatal(err)
	}
	if err := b.peer.SetPrivateKey(b.key); err != nil {
		t.Fatal(err)
	}
	if len(b.peer.Status()) != 0 {
		t.Fatal("identity rotation retained old crypto")
	}
	node := func(s *datapathTestStack) tailcfg.NodeView {
		return (&tailcfg.Node{ID: tailcfg.NodeID(s.ip.As4()[3]), Key: s.key.Public(), IsWireGuardOnly: true,
			Addresses:  []netip.Prefix{netip.PrefixFrom(s.ip, 32), netip.PrefixFrom(s.ip6, 128)},
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(s.ip, 32), netip.PrefixFrom(s.ip6, 128)},
			Endpoints:  []netip.AddrPort{s.conn.pconn4.LocalAddr().AddrPort()}}).View()
	}
	a.conn.SetNetworkMap(node(a), []tailcfg.NodeView{node(b)})
	b.conn.SetNetworkMap(node(b), []tailcfg.NodeView{node(a)})
	conf := PeerDatapathPeerConfig{Key: b.key.Public(), AllowedIPs: []netip.Prefix{netip.PrefixFrom(b.ip, 32), netip.PrefixFrom(b.ip6, 128)}}
	if err := a.peer.SetPeerConfigFunc(func(k key.NodePublic) (PeerDatapathPeerConfig, bool) {
		return conf, k == conf.Key
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.peer.SetDestinationFunc(func(dst netip.Addr) (key.NodePublic, bool) {
		return conf.Key, dst == b.ip || dst == b.ip6
	}); err != nil {
		t.Fatal(err)
	}
	if err := a.peer.SyncPeer(oldKey, PeerDatapathPeerConfig{}, false); err != nil {
		t.Fatal(err)
	}
	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, 2)})
	receiveDatapathPacket(t, b, 1280, 2)
	injectDatapathBatch(t, b, [][]byte{datapathTestPacket(1280, b.ip, a.ip, 3)})
	receiveDatapathPacket(t, a, 1280, 3)
	status := a.peer.Status()
	if len(status) != 1 || status[0].Key != conf.Key || status[0].LastHandshake.IsZero() {
		t.Fatalf("replacement identity did not establish: %+v", status)
	}
}
