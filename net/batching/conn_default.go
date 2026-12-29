// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux && !darwin && !windows

package batching

import (
	"tailscale.com/control/controlknobs"
	"tailscale.com/types/nettype"
)

// TryUpgradeToConn is no-op on platforms other than linux, darwin, and windows.
func TryUpgradeToConn(pconn nettype.PacketConn, _ string, _ string, _ *controlknobs.Knobs) nettype.PacketConn {
	return pconn
}
