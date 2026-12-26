// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package webbrowser

func open(s string) error {
	reason, err := openPortal(s)
	if reason == "" {
		return err
	}
	return xdgOpenFallback("webbrowser: desktop portal: "+reason+"; ", s)
}
