// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly || windows)

package mdnsrelay

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
)

// setReuse is not implemented on this platform, so the feature cannot open its
// sockets here. The package still builds so that tools that compile every
// package for every platform keep working.
func setReuse(_, _ string, _ syscall.RawConn) error {
	return errors.New("mdnsrelay: unsupported platform")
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
