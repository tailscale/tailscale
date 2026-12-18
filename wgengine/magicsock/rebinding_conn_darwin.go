// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin

package magicsock

import (
	"errors"

	"golang.org/x/sys/unix"
	"tailscale.com/net/sockopts"
	"tailscale.com/types/nettype"
)

// soIsDefunct is XNU's SO_ISDEFUNCT (bsd/sys/socket_private.h), a read-only
// SOL_SOCKET option that returns so->so_flags & SOF_DEFUNCT.
const soIsDefunct = 0x1101

func isPlatformSocketDefunct(pconn nettype.PacketConn) (defunct, known bool) {
	rc, err := sockopts.RawConn(pconn)
	if err != nil {
		return false, false
	}
	var optVal int
	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		optVal, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, soIsDefunct)
	}); err != nil {
		return false, false
	}
	if sockErr != nil {
		if errors.Is(sockErr, unix.EBADF) || errors.Is(sockErr, unix.ENOTSOCK) {
			return true, true
		}
		return false, false
	}
	return optVal != 0, true
}
