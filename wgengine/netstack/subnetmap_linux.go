// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package netstack

import (
	"net"

	"golang.org/x/sys/unix"
)

func init() {
	bindSubnetSocket = func(fd int, iface *net.Interface) error {
		if err := unix.BindToDevice(fd, iface.Name); err != nil {
			return err
		}
		return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DONTROUTE, 1)
	}
}
