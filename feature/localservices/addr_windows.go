// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localservices

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isAddrNotAvailable reports whether err says that an address
// could not be listened on because the host no longer has it.
func isAddrNotAvailable(err error) bool {
	return errors.Is(err, windows.WSAEADDRNOTAVAIL)
}
