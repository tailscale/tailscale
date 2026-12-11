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
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/packet"
	"tailscale.com/net/rioconn"
	"tailscale.com/net/sockopts"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"
	"tailscale.com/util/clientmetric"
)

// debugUseRIO overrides whether RIO is used, if set.
var debugUseRIO = envknob.RegisterOptBool("TS_DEBUG_MAGICSOCK_RIO")

// debugRIORxMemoryMiB is the memory limit, in MiB, for the receive requests
// of each RIO socket. With URO a request takes 64 KiB, so the default
// of [rioconn.RxMemoryLimit] holds few of them, and packets that arrive
// while all are in use are dropped. Zero means that default.
var debugRIORxMemoryMiB = envknob.RegisterInt("TS_DEBUG_MAGICSOCK_RIO_RX_MEMORY_MIB")

var metricUDPGRODisabled = clientmetric.NewCounter("magicsock_udp_gro_disabled")

// useRIO reports whether magicsock's UDP sockets should use
// the Windows Registered I/O (RIO) API extensions; see [rioconn].
// It is the case in builds with the tsvnic feature, unless the envknob
// says otherwise, and if RIO is available.
func useRIO() bool {
	use, ok := debugUseRIO().Get()
	if !ok {
		use = buildfeatures.HasTSVNIC
	}
	return use && rioconn.Initialize() == nil
}

// rioOffloadsDisabled reports whether USO and URO, respectively,
// are disabled for the sockets opened by [listenRIO].
//
// In builds with the tsvnic feature they are enabled unless
// TS_DEBUG_DISABLE_UDP_GSO and TS_DEBUG_DISABLE_UDP_GRO, respectively,
// are set to true. In other builds, unlike on Linux, they are disabled
// unless these are set to false.
// If knobs is non-nil, they may also be disabled via control-plane node attributes.
func rioOffloadsDisabled(knobs *controlknobs.Knobs) (uso, uro bool) {
	disabledByEnv := envknob.BoolDefaultTrue
	if buildfeatures.HasTSVNIC {
		disabledByEnv = envknob.Bool
	}
	uso = disabledByEnv("TS_DEBUG_DISABLE_UDP_GSO") ||
		(knobs != nil && knobs.DisableUDPGSO.Load())
	uro = disabledByEnv("TS_DEBUG_DISABLE_UDP_GRO") ||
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
// If they are but the system does not support them, it logs that to logf,
// counts it, and opens the socket without. Every socket tries again,
// as whether the system supports them may change.
func listenRIO(logf logger.Logf, network string, laddr *net.UDPAddr, control sockopts.ControlFunc, knobs *controlknobs.Knobs, onSendError func(dst netip.AddrPort, err error)) (nettype.PacketConn, error) {
	disableUSO, disableURO := rioOffloadsDisabled(knobs)
	conn, err := rioconn.ListenUDP(network, laddr,
		rioconn.Control(control),
		rioconn.RxMemoryLimit(uintptr(max(debugRIORxMemoryMiB(), 0))<<20),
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
	if !disableUSO && !conn.Config().USO().Enabled() {
		logf("magicsock: %s: disabled USO, the system does not support it", network)
		metricUDPGSODisabled.Add(1)
	}
	if !disableURO && !conn.Config().URO().Enabled() {
		logf("magicsock: %s: disabled URO, the system does not support it", network)
		metricUDPGRODisabled.Add(1)
	}
	return conn, nil
}
