// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !peerguard

package wgengine

import (
	"errors"

	"tailscale.com/net/tstun"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/magicsock"
)

func newPeerBackend(*tstun.Wrapper, *magicsock.Conn, logger.Logf) (wireGuardBackend, error) {
	return nil, errors.New("TS_DEBUG_PEERGUARD requires a binary built with -tags=peerguard")
}
