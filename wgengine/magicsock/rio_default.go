// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows || ts_omit_rioconn

package magicsock

import (
	"errors"
	"net"
	"net/netip"

	"tailscale.com/control/controlknobs"
	"tailscale.com/net/sockopts"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"
)

func useRIO() bool { return false }

func rioUsesOffloadKnobs() bool { return false }

func listenRIO(logger.Logf, string, *net.UDPAddr, sockopts.ControlFunc, *controlknobs.Knobs, func(netip.AddrPort, error)) (nettype.PacketConn, error) {
	return nil, errors.ErrUnsupported
}
