// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build haiku

package paths

import "syscall"

// accessRW reports whether path is readable and writable by the current user.
//
// golang.org/x/sys/unix lacks Access on Haiku, so this uses syscall instead.
func accessRW(path string) error {
	const rOK, wOK = 4, 2
	return syscall.Access(path, rOK|wOK)
}
