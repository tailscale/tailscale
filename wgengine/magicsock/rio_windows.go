// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows && !ts_omit_rioconn

package magicsock

import (
	"net"
	"net/netip"

	"github.com/tailscale/wireguard-go/device"
	"tailscale.com/control/controlknobs"
	"tailscale.com/envknob"
	"tailscale.com/net/packet"
	"tailscale.com/net/rioconn"
	"tailscale.com/net/sockopts"
	"tailscale.com/types/nettype"
)

var debugUseRIO = envknob.RegisterBool("TS_DEBUG_MAGICSOCK_RIO")

// useRIO reports whether magicsock's UDP sockets should use
// the Windows Registered I/O (RIO) API extensions; see [rioconn].
// It is the case if the envknob is set and RIO is available.
func useRIO() bool {
	return debugUseRIO() && rioconn.Initialize() == nil
}

// rioOffloadsDisabled reports whether USO and URO, respectively,
// are disabled for the sockets opened by [listenRIO].
//
// Unlike on Linux, they are disabled unless TS_DEBUG_DISABLE_UDP_GSO and
// TS_DEBUG_DISABLE_UDP_GRO, respectively, are set to false.
// If knobs is non-nil, they may also be disabled via control-plane node attributes.
func rioOffloadsDisabled(knobs *controlknobs.Knobs) (uso, uro bool) {
	uso = envknob.BoolDefaultTrue("TS_DEBUG_DISABLE_UDP_GSO") ||
		(knobs != nil && knobs.DisableUDPGSO.Load())
	uro = envknob.BoolDefaultTrue("TS_DEBUG_DISABLE_UDP_GRO") ||
		(knobs != nil && knobs.DisableUDPGRO.Load())
	return uso, uro
}

// rioUsesOffloadKnobs reports whether the control knobs that disable
// UDP offloads make a difference to the sockets opened by [listenRIO].
// They do not if RIO is unused or the envknobs already disable both offloads.
func rioUsesOffloadKnobs() bool {
	if !useRIO() {
		return false
	}
	disableUSO, disableURO := rioOffloadsDisabled(nil)
	return !disableUSO || !disableURO
}

// listenRIO opens a RIO UDP socket on the given network and local address.
// It applies control, if non-nil, to the socket before binding it,
// and reports the sends that fail after the write call has returned
// to onSendError, if non-nil; see [rioconn.TxErrorHandler].
//
// See [rioOffloadsDisabled] for whether USO and URO are enabled.
func listenRIO(network string, laddr *net.UDPAddr, control sockopts.ControlFunc, knobs *controlknobs.Knobs, onSendError func(dst netip.AddrPort, err error)) (nettype.PacketConn, error) {
	disableUSO, disableURO := rioOffloadsDisabled(knobs)
	conn, err := rioconn.ListenUDP(network, laddr,
		rioconn.Control(control),
		// Packets sent via a peer relay also carry a Geneve header.
		rioconn.RxMaxPayloadLen(device.MaxSegmentSize+packet.GeneveFixedHeaderLength),
		rioconn.TxMaxPayloadLen(device.MaxSegmentSize+packet.GeneveFixedHeaderLength),
		rioconn.USO(!disableUSO),
		rioconn.URO(!disableURO),
		rioconn.TxErrorHandler(onSendError),
	)
	if err != nil {
		return nil, err // not a nil *rioconn.UDPConn in a non-nil interface
	}
	return conn, nil
}
