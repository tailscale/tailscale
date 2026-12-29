// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !(peerguard && windows)

package magicsock

import "tailscale.com/net/sockopts"

func wrapSeedSocketControl(base sockopts.ControlFunc) sockopts.ControlFunc {
	return base
}
