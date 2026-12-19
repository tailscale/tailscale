// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ios

package tailssh

import "golang.org/x/sys/unix"

// noteExitFflags requests NOTE_EXIT events carrying the wait status.
// See [exitWatcher].
const noteExitFflags = unix.NOTE_EXIT | unix.NOTE_EXITSTATUS
