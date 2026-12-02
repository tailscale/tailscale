// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package batching

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"golang.org/x/sys/windows"
	"tailscale.com/control/controlknobs"
	"tailscale.com/envknob"
	"tailscale.com/types/nettype"
)

// windowsSendConn leaves reads and ordinary writes on the original UDP socket.
// It deliberately does not implement Conn: Windows receive coalescing is off.
type windowsSendConn struct {
	*net.UDPConn
	knobs       *controlknobs.Knobs
	unsupported atomic.Bool
}

// TryUpgradeToConn enables per-message UDP send segmentation on capable sockets.
func TryUpgradeToConn(pconn nettype.PacketConn, network, _ string, knobs *controlknobs.Knobs) nettype.PacketConn {
	c, ok := pconn.(*net.UDPConn)
	if !ok || (network != "udp4" && network != "udp6") || envknob.Bool("TS_DEBUG_DISABLE_UDP_GSO") {
		return pconn
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return pconn
	}
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		_, optErr = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_UDP, udpSendMsgSize)
	}); err != nil || optErr != nil {
		return pconn
	}
	return &windowsSendConn{UDPConn: c, knobs: knobs}
}

// WriteUDPBatch returns the number of complete datagrams submitted before err.
func (c *windowsSendConn) WriteUDPBatch(buffs [][]byte, addr netip.AddrPort, offset int) (int, error) {
	segment := !c.unsupported.Load() && (c.knobs == nil || !c.knobs.DisableUDPGSO.Load())
	for i := 0; i < len(buffs); {
		if segment && len(buffs)-i > 1 {
			n, err := tryWriteSegmented(c.UDPConn, buffs[i:], addr, offset)
			switch {
			case err == nil && n > 0:
				i += n
				continue
			case errors.Is(err, windows.WSAENOPROTOOPT), errors.Is(err, windows.WSAEOPNOTSUPP):
				c.unsupported.Store(true)
				segment = false
			case errors.Is(err, windows.WSAEMSGSIZE), errors.Is(err, windows.WSAEINVAL):
				// Limits can depend on the destination and the shape of this batch.
				segment = false
			case err != nil:
				return i, err
			}
		}
		if _, err := c.WriteToUDPAddrPort(buffs[i][offset:], addr); err != nil {
			return i, err
		}
		i++
	}
	return len(buffs), nil
}
