// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard && !linux && !darwin

package magicsock

import (
	"context"
	"errors"
	"net/netip"
)

const connectedPeerSocketsSupported = false

func openConnectedPeerSocket(
	ctx context.Context,
	c *Conn,
	ruc *RebindingUDPConn,
	network string,
	localPort uint16,
	remote netip.AddrPort,
) (connectedPeerSocket, error) {
	return nil, errors.ErrUnsupported
}
