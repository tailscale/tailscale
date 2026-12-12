// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js && !wasm && !plan9

package magicsock

import (
	"errors"
	"syscall"

	"tailscale.com/net/neterror"
)

// errHOSTUNREACH wraps unix.EHOSTUNREACH in an interface type to pass to
// errors.Is while avoiding an allocation per call.
var errHOSTUNREACH error = syscall.EHOSTUNREACH

// isBadEndpointErr reports whether err indicates that an endpoint can no
// longer be sent to. It is not exhaustive, and for unknown errors always
// reports false.
func isBadEndpointErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, errHOSTUNREACH) || neterror.IsClosedPipeError(err)
}
