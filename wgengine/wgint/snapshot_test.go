// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package wgint

import (
	"testing"
	"time"
)

func TestPeerSnapshot(t *testing.T) {
	s := PeerSnapshot{LastHandshake: time.Unix(123, 0), TxBytes: 42, RxBytes: 43, HandshakeAttempts: 2}
	p := PeerFromSnapshot(s)
	s.TxBytes = 99
	if !p.IsValid() || p.TxBytes() != 42 || p.RxBytes() != 43 || p.HandshakeAttempts() != 2 || !p.LastHandshake().Equal(s.LastHandshake) {
		t.Fatal("snapshot did not preserve owned status")
	}
	if (Peer{}).IsValid() {
		t.Fatal("zero Peer is valid")
	}
}
