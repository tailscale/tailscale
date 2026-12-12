// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux && !android) || freebsd || openbsd || netbsd

package webbrowser

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
)

func xdgOpenFallback(prefix, s string) error {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return errors.New(prefix + "no display for xdg-open")
	}
	err := startBrowser("xdg-open", s)
	if err == nil {
		return nil
	}
	// x-www-browser is the Debian and Ubuntu alternative for the default
	// graphical browser.
	if runtime.GOOS == "linux" && errors.Is(err, exec.ErrNotFound) {
		xerr := startBrowser("x-www-browser", s)
		if xerr == nil {
			return nil
		}
		return fmt.Errorf("%sxdg-open: %v; x-www-browser: %w", prefix, err, xerr)
	}
	return fmt.Errorf("%sxdg-open: %w", prefix, err)
}

// startBrowser starts the program name for s without waiting for it to exit.
var startBrowser = func(name, s string) error {
	cmd := exec.Command(name, s)
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
