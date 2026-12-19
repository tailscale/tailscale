// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/windows"
)

// setReuse lets us bind the mDNS port while the host's own mDNS client (the
// Windows DNS Client service) already has it.
func setReuse(_, _ string, c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return sockErr
}

// listenGroup is not possible here: see errNoGroupBind.
func listenGroup(*net.Interface, bool, int) (*net.UDPConn, error) {
	return nil, errNoGroupBind
}

// listenSender is not needed here: the one socket does both. See errNoGroupBind.
func listenSender(*net.Interface, bool, int) (*net.UDPConn, error) {
	return nil, errNoGroupBind
}

// sendUnicastFrom is not needed here: see errNoGroupBind.
func sendUnicastFrom(*net.Interface, bool, int, netip.AddrPort, []byte) error {
	return errNoGroupBind
}
