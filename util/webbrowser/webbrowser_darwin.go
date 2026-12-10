// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios

package webbrowser

import (
	"fmt"
	"os/exec"
)

func open(s string) error {
	if err := exec.Command("/usr/bin/open", s).Run(); err != nil {
		return fmt.Errorf("webbrowser: open: %w", err)
	}
	return nil
}
