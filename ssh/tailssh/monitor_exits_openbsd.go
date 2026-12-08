// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailssh

import "golang.org/x/sys/unix"

// noteExitFflags requests NOTE_EXIT events, which always carry the wait
// status on OpenBSD. See [exitWatcher].
const noteExitFflags = unix.NOTE_EXIT
