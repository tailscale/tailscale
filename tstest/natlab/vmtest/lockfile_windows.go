// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package vmtest

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// lockFile takes an exclusive lock on the file at path, creating it if
// needed, and returns the function that releases it. It's a copy of
// tstest/integration's.
func lockFile(path string) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	h := windows.Handle(f.Fd())
	const allBytes = ^uint32(0)
	if err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, allBytes, allBytes, new(windows.Overlapped)); err != nil {
		f.Close()
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return func() {
		// Unlock explicitly rather than relying on Close, as LockFileEx's
		// documentation says the system may not release the lock
		// promptly otherwise.
		windows.UnlockFileEx(h, 0, allBytes, allBytes, new(windows.Overlapped))
		f.Close()
	}, nil
}
