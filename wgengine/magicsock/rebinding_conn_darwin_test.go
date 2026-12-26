// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin

package magicsock

import (
	"net"
	"testing"
)

func TestIsPlatformSocketDefunct(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	defunct, known := isPlatformSocketDefunct(c)
	if !known {
		t.Fatalf("isPlatformSocketDefunct(live UDPConn) known = false, want true")
	}
	if defunct {
		t.Fatalf("isPlatformSocketDefunct(live UDPConn) defunct = true, want false")
	}
}
