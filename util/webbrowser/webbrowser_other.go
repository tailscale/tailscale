// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !(linux && !android) && !(darwin && !ios) && !windows && !freebsd && !openbsd && !netbsd

package webbrowser

import (
	"fmt"
	"runtime"
)

func open(s string) error {
	return fmt.Errorf("webbrowser: not supported on %s", runtime.GOOS)
}
