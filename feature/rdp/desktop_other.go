// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows && !(linux && !android) && !(darwin && !ios && cgo)

package rdp

import (
	"fmt"
	"runtime"

	"github.com/tailscale/yardparty/rdp"
)

func registerChildProc() {}

type platformState struct{}

func (*platformState) start(*extension) {}

func (*platformState) detach() func() { return nil }

func (*platformState) newDesktop(*extension) (rdp.Desktop, error) {
	return nil, fmt.Errorf("RDP desktop capture is not supported on %s (or requires cgo on macOS)", runtime.GOOS)
}
