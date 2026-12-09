// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localservices

import (
	"golang.org/x/sys/windows"
	"tailscale.com/ipn"
)

// currentProcessUserID returns the ID of the user that this process runs as.
func currentProcessUserID() (ipn.WindowsUserID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return ipn.WindowsUserID(user.User.Sid.String()), nil
}
