// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build android

package resolver

import (
	"net/netip"

	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"
)

func init() {
	androidProtectedPacketListener = func(logf logger.Logf, netMon *netmon.Monitor, ip netip.Addr) nettype.PacketListenerWithNetIP {
		if netMon == nil || !ip.IsValid() {
			return nil
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || tsaddr.IsTailscaleIP(ip) {
			return nil
		}
		return nettype.MakePacketListenerWithNetIP(netns.Listener(logf, netMon))
	}
}
