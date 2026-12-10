// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build freebsd || openbsd || netbsd

package webbrowser

func open(s string) error {
	return xdgOpenFallback("webbrowser: ", s)
}
