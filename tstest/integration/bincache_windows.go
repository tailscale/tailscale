// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package integration

import "errors"

// lockFile is not implemented on Windows, where binaries are built into
// the first test's temp dir instead of a shared cache directory.
func lockFile(path string) (unlock func(), err error) {
	return nil, errors.New("not implemented on Windows")
}
