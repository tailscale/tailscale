// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnstate

import (
	"net/netip"

	"tailscale.com/types/key"
)

// ProfileSSHPeer is the destination and advertised host keys selected by the
// experimental multi-profile SSH planner.
type ProfileSSHPeer struct {
	Profile string
	Node    key.NodePublic
	IP      netip.Addr
	Keys    []string
}
