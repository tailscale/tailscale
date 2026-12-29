// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard && windows

package magicsock

import (
	"syscall"

	"tailscale.com/net/sockopts"
)

// wrapSeedSocketControl ensures Windows seed UDP sockets set SO_REUSEADDR
// before bind() (without SO_EXCLUSIVEADDRUSE). Winsock rejects post-bind
// sharing when a per-peer connected socket binds the same local port unless
// the seed socket was bound with SO_REUSEADDR=1.
func wrapSeedSocketControl(base sockopts.ControlFunc) sockopts.ControlFunc {
	return func(network, address string, rc syscall.RawConn) error {
		var serr error
		if err := rc.Control(func(fd uintptr) {
			serr = setWindowsPeerSocketReuse(fd)
		}); err != nil {
			return err
		}
		if serr != nil {
			return serr
		}
		if base != nil {
			return base(network, address, rc)
		}
		return nil
	}
}
