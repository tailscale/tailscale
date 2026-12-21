// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows && !wasm && !plan9 && !tamago && !haiku

package paths

import "golang.org/x/sys/unix"

// accessRW reports whether path is readable and writable by the current user.
func accessRW(path string) error {
	return unix.Access(path, unix.O_RDWR)
}
