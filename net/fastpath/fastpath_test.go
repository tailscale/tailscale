// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package fastpath

import (
	"net"
	"testing"

	"github.com/tailscale/wireguard-go/device"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
)

func TestDisabled(t *testing.T) {
	c := Or(nil)
	if c != Disabled {
		t.Fatal("Or(nil) is not Disabled")
	}
	// Callers compare these with nil, so they must not be typed nils.
	if c.NewPeer(device.NoisePublicKey{}, nil) != nil || c.OpenPath(key.NodePublic{}, nil) != nil {
		t.Error("NewPeer or OpenPath is not nil")
	}
	if c.Gen() != 0 || c.IdleFor() != Never {
		t.Error("Disabled claims activity")
	}
	pc := nettype.PacketConn(new(net.UDPConn))
	if c.AdoptUDP("udp4", pc) != pc {
		t.Error("AdoptUDP changed the conn")
	}
}
