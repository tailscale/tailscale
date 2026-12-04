// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package captivedetection

import (
	"syscall"

	"tailscale.com/net/netns"
	"tailscale.com/types/logger"
)

func setSocketInterfaceIndex(c syscall.RawConn, ifIndex int, _ logger.Logf) error {
	return netns.BindSocket4(c, uint32(ifIndex))
}
