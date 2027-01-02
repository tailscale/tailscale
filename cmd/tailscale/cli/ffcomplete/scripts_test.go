// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build go1.19 && !ts_omit_completion && !ts_omit_completion_scripts

package ffcomplete

import (
	"bytes"
	"strings"
	"testing"

	"tailscale.com/tempfork/spf13/cobra"
)

func TestZshScriptNames(t *testing.T) {
	tests := []struct {
		goos string
		want string
	}{
		{"linux", "#compdef tailscale\ncompdef _tailscale tailscale\n"},
		{"darwin", "#compdef tailscale Tailscale\ncompdef _tailscale tailscale Tailscale\n"},
	}
	for _, tt := range tests {
		t.Run(tt.goos, func(t *testing.T) {
			var buf bytes.Buffer
			err := cobra.ScriptZsh(&buf, "tailscale", "completion __complete --", "tailscale", zshOtherNames("tailscale", tt.goos)...)
			if err != nil {
				t.Fatal(err)
			}
			got := buf.String()
			if !strings.HasPrefix(got, tt.want) {
				t.Errorf("script starts with %q; want %q", got[:min(len(got), 80)], tt.want)
			}
			if strings.Contains(got, "%!") {
				t.Error("script has a formatting error")
			}
		})
	}
}
