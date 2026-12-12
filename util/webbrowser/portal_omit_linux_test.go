// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android && ts_omit_dbus

package webbrowser

import (
	"slices"
	"testing"
)

func TestOpenNoDBus(t *testing.T) {
	tests := []struct {
		name    string
		wayland string
		wantErr string // exact error text
		wantXDG []browserCall
	}{
		{
			name:    "display",
			wayland: "wayland-0",
			wantXDG: []browserCall{{"xdg-open", "https://login.tailscale.com/a/abc123"}},
		},
		{
			name:    "no-display",
			wantErr: "webbrowser: desktop portal: no session bus; no display for xdg-open",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SSH_CLIENT", "")
			t.Setenv("SSH_TTY", "")
			t.Setenv("DISPLAY", "")
			t.Setenv("WAYLAND_DISPLAY", tt.wayland)
			xdgCalls := stubStartBrowser(t, nil)
			err := Open(testAuthURL)
			if tt.wantErr == "" && err != nil {
				t.Errorf("Open: %v", err)
			}
			if tt.wantErr != "" && (err == nil || err.Error() != tt.wantErr) {
				t.Errorf("Open error = %v, want %q", err, tt.wantErr)
			}
			if got := xdgCalls(); !slices.Equal(got, tt.wantXDG) {
				t.Errorf("xdg-open calls = %q, want %q", got, tt.wantXDG)
			}
		})
	}
}
