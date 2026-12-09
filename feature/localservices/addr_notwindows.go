// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package localservices

import (
	"errors"
	"syscall"
)

// isAddrNotAvailable reports whether err says that an address
// could not be listened on because the host no longer has it.
func isAddrNotAvailable(err error) bool {
	return errors.Is(err, syscall.EADDRNOTAVAIL)
}
