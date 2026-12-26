// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !darwin

package magicsock

import "tailscale.com/types/nettype"

func isPlatformSocketDefunct(pconn nettype.PacketConn) (defunct, known bool) {
	return false, false
}
