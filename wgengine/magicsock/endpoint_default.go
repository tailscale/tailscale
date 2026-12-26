// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js && !wasm && !plan9 && !windows

package magicsock

import (
	"errors"
	"syscall"
)

// errHOSTUNREACH and friends wrap syscall errnos in an interface type to pass
// to errors.Is while avoiding an allocation per call.
var (
	errHOSTUNREACH   error = syscall.EHOSTUNREACH
	errEINVAL        error = syscall.EINVAL
	errEADDRNOTAVAIL error = syscall.EADDRNOTAVAIL
	errENETUNREACH   error = syscall.ENETUNREACH
)

// isBadEndpointErr checks if err is one which is known to report that an
// endpoint can no longer be sent to. It is not exhaustive, and for unknown
// errors always reports false.
func isBadEndpointErr(err error) bool {
	return errors.Is(err, errHOSTUNREACH)
}

// isInvalidLocalSrcErr reports whether err from a UDP send with an explicit
// local source address (IP_PKTINFO / IPV6_PKTINFO / IP_SENDSRCADDR) directly
// indicates that the pinned local address is not valid on this host.
func isInvalidLocalSrcErr(err error) bool {
	return errors.Is(err, errEINVAL) || errors.Is(err, errEADDRNOTAVAIL)
}

// isBadLocalSrcErr reports whether err from a UDP send with an explicit
// local source address (IP_PKTINFO / IPV6_PKTINFO) may indicate that the
// pinned source address is no longer valid or routable on this host.
func isBadLocalSrcErr(err error) bool {
	return isInvalidLocalSrcErr(err) || errors.Is(err, errENETUNREACH)
}
