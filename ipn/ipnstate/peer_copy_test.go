// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnstate_test

import (
	"reflect"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

func TestAddPeerCopyMatchesAddPeer(t *testing.T) {
	k := key.NewNode().Public()
	expiry := time.Unix(1000, 0)
	updates := []ipnstate.PeerStatus{
		{HostName: "engine", Relay: "relay", InMagicSock: true, RxBytes: 123, Active: true, KeyExpiry: &expiry},
		{HostName: "backend", DNSName: "peer.example.", InNetworkMap: true, Online: true, PeerAPIURL: []string{"http://100.64.0.1:1234"}},
		{}, // Zero values must not erase fields that AddPeer preserves.
		{TxBytes: 456, KeyExpiry: &expiry, SSH_HostKeys: []string{}, PeerAPIURL: []string{}},
	}
	for n := 1; n <= len(updates); n++ {
		var ordinary, copied ipnstate.StatusBuilder
		for _, update := range updates[:n] {
			original := update
			ordinary.AddPeer(k, &original)
			copied.AddPeerCopy(k, update)
		}
		if !reflect.DeepEqual(ordinary.Status(), copied.Status()) {
			t.Fatalf("different result after %d updates", n)
		}
	}
}

func TestAddPeerCopyOwnsStruct(t *testing.T) {
	var sb ipnstate.StatusBuilder
	k := key.NewNode().Public()
	src := ipnstate.PeerStatus{HostName: "original"}
	sb.AddPeerCopy(k, src)
	src.HostName = "changed"
	st := sb.Status()
	if st.Peer[k].HostName != "original" || st.Peer[k].PublicKey != k {
		t.Fatal("incorrect inserted peer")
	}
	sb.AddPeerCopy(k, ipnstate.PeerStatus{HostName: "after lock"})
	if st.Peer[k].HostName != "original" {
		t.Fatal("mutated locked status")
	}
}

func TestAddPeerCopyExistingNoAllocation(t *testing.T) {
	var sb ipnstate.StatusBuilder
	k := key.NewNode().Public()
	sb.AddPeer(k, &ipnstate.PeerStatus{InMagicSock: true})
	if got := testing.AllocsPerRun(100, func() {
		sb.AddPeerCopy(k, ipnstate.PeerStatus{HostName: "peer", InNetworkMap: true})
	}); got != 0 {
		t.Fatalf("existing peer merge allocated %v times", got)
	}
}
