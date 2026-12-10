// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && ts_omit_dbus

package webbrowser

func openPortal(s string) (fallbackReason string, err error) {
	return "no session bus", nil
}
