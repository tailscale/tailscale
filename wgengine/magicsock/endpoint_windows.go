// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

var (
	errHOSTUNREACH      error = syscall.EHOSTUNREACH
	errWSAHOSTUNREACH   error = windows.WSAEHOSTUNREACH
	errEINVAL           error = syscall.EINVAL
	errWSAEINVAL        error = windows.WSAEINVAL
	errWSAEADDRNOTAVAIL error = windows.WSAEADDRNOTAVAIL
	errWSAENETUNREACH   error = windows.WSAENETUNREACH
)

// isBadEndpointErr checks if err is one which is known to report that an
// endpoint can no longer be sent to. It is not exhaustive, and for unknown
// errors always reports false.
func isBadEndpointErr(err error) bool {
	return errors.Is(err, errHOSTUNREACH) || errors.Is(err, errWSAHOSTUNREACH)
}

// isInvalidLocalSrcErr reports whether err from a UDP send with an explicit
// local source address directly indicates that the pinned local address is not
// valid on this host.
func isInvalidLocalSrcErr(err error) bool {
	return errors.Is(err, errEINVAL) ||
		errors.Is(err, errWSAEINVAL) ||
		errors.Is(err, errWSAEADDRNOTAVAIL)
}

// isBadLocalSrcErr reports whether err from a UDP send with an explicit
// local source address (IP_PKTINFO / IPV6_PKTINFO) may indicate that the
// pinned source address is no longer valid or routable on this host.
func isBadLocalSrcErr(err error) bool {
	return isInvalidLocalSrcErr(err) || errors.Is(err, errWSAENETUNREACH)
}
