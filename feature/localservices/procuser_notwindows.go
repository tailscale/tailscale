// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package localservices

import "tailscale.com/ipn"

// currentProcessUserID returns no ID:
// the LocalAPI clients of these platforms have no [ipn.WindowsUserID]
// to compare it with.
func currentProcessUserID() (ipn.WindowsUserID, error) {
	return "", nil
}
