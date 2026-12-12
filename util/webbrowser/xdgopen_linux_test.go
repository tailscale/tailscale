// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package webbrowser

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestXDGOpenFallback(t *testing.T) {
	permErr := errors.New("permission denied")
	xdgErr := &exec.Error{Name: "xdg-open", Err: exec.ErrNotFound}
	xwbErr := &exec.Error{Name: "x-www-browser", Err: exec.ErrNotFound}
	tests := []struct {
		name       string
		display    string
		errs       map[string]error
		wantCalls  []browserCall
		wantErr    string // exact error text
		wantErrIs  error
		wantErrNot error // error the result must not wrap
	}{
		{
			name:      "xdg-open-ok",
			display:   ":0",
			wantCalls: []browserCall{{"xdg-open", "https://login.tailscale.com/a/abc123"}},
		},
		{
			name:    "xdg-open-missing",
			display: ":0",
			errs: map[string]error{
				"xdg-open": &exec.Error{Name: "xdg-open", Err: exec.ErrNotFound},
			},
			wantCalls: []browserCall{
				{"xdg-open", "https://login.tailscale.com/a/abc123"},
				{"x-www-browser", "https://login.tailscale.com/a/abc123"},
			},
		},
		{
			name:      "xdg-open-other-error",
			display:   ":0",
			errs:      map[string]error{"xdg-open": permErr},
			wantCalls: []browserCall{{"xdg-open", "https://login.tailscale.com/a/abc123"}},
			wantErr:   "webbrowser: xdg-open: permission denied",
			wantErrIs: permErr,
		},
		{
			name:    "both-missing",
			display: ":0",
			errs: map[string]error{
				"xdg-open":      xdgErr,
				"x-www-browser": xwbErr,
			},
			wantCalls: []browserCall{
				{"xdg-open", "https://login.tailscale.com/a/abc123"},
				{"x-www-browser", "https://login.tailscale.com/a/abc123"},
			},
			wantErr:    `webbrowser: xdg-open: exec: "xdg-open": executable file not found in $PATH; x-www-browser: exec: "x-www-browser": executable file not found in $PATH`,
			wantErrIs:  xwbErr,
			wantErrNot: xdgErr,
		},
		{
			name:    "no-display",
			wantErr: "webbrowser: no display for xdg-open",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("DISPLAY", tt.display)
			t.Setenv("WAYLAND_DISPLAY", "")
			calls := stubStartBrowser(t, tt.errs)

			err := xdgOpenFallback("webbrowser: ", testAuthURL)
			if tt.wantErr == "" && tt.wantErrIs == nil && err != nil {
				t.Errorf("xdgOpenFallback: %v", err)
			}
			if tt.wantErr != "" && (err == nil || err.Error() != tt.wantErr) {
				t.Errorf("xdgOpenFallback error = %v, want %q", err, tt.wantErr)
			}
			if tt.wantErrIs != nil && !errors.Is(err, tt.wantErrIs) {
				t.Errorf("xdgOpenFallback error = %v, want one wrapping %v", err, tt.wantErrIs)
			}
			if tt.wantErrNot != nil && errors.Is(err, tt.wantErrNot) {
				t.Errorf("xdgOpenFallback error = %v, want one not wrapping %v", err, tt.wantErrNot)
			}
			if err != nil && strings.Contains(err.Error(), testAuthURL) {
				t.Errorf("xdgOpenFallback error %q contains the URL", err)
			}
			if got := calls(); !slices.Equal(got, tt.wantCalls) {
				t.Errorf("browser calls = %q, want %q", got, tt.wantCalls)
			}
		})
	}
}

func TestXWWWBrowser(t *testing.T) {
	dir := t.TempDir()
	// out is a FIFO, so reading it waits for the script to write its
	// arguments, one per line.
	out := filepath.Join(dir, "args")
	if err := syscall.Mkfifo(out, 0o600); err != nil {
		t.Fatal(err)
	}
	const script = "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$BROWSER_ARGS_FILE\"\n"
	if err := os.WriteFile(filepath.Join(dir, "x-www-browser"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BROWSER_ARGS_FILE", out)
	t.Setenv("PATH", dir)
	t.Setenv("DISPLAY", ":0")
	t.Setenv("WAYLAND_DISPLAY", "")
	// No SSH session and no session bus, so Open goes straight to the
	// fallback programs.
	t.Setenv("SSH_CLIENT", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	t.Setenv("XDG_RUNTIME_DIR", "")

	if err := Open(testAuthURL); err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://login.tailscale.com/a/abc123\n"; string(got) != want {
		t.Errorf("x-www-browser got %q, want %q", got, want)
	}
}
