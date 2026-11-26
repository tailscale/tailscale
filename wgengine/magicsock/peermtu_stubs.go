// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (!linux && !darwin) || android || ios

package magicsock

import "tailscale.com/disco"

func (c *Conn) DontFragSetting() (bool, error) {
	return false, nil
}

func (c *Conn) ShouldPMTUD() bool {
	return false
}

func (c *Conn) PeerMTUEnabled() bool {
	return false
}

func (c *Conn) UpdatePMTUD() {
}

// isEMSGSIZE is false here: DF is never set, so sends aren't refused for size.
func isEMSGSIZE(err error) bool { return false }

func pmtuShouldLogDiscoTxErr(m disco.Message, err error) bool {
	return true
}
