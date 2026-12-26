// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package webbrowser

import (
	"errors"
	"testing"
)

func TestValidate(t *testing.T) {
	tests := []struct {
		in   string
		want string // "" means rejected
	}{
		{"https://login.tailscale.com/a/abc123", "https://login.tailscale.com/a/abc123"},
		{"http://127.0.0.1:41112/", "http://127.0.0.1:41112/"},
		{"HTTPS://Login.Tailscale.com/a/1", "https://Login.Tailscale.com/a/1"},
		{"https://x.com/a b", "https://x.com/a%20b"},
		{"file:///etc/passwd", ""},
		{"javascript:alert(1)", ""},
		{"ftp://x.com/", ""},
		{"https:///x", ""},
		{"https:opaque", ""},
		{"https://user@x.com/", ""},
		{`https://x.com/?q="a"`, ""},
		{"https://x.com/?q=a b", ""},
		{`https://x.com/?q=a\b`, ""},
		{"-https://x", ""},
		{"", ""},
		{"https://x.com/?q=\x7f", ""},
	}
	for _, tt := range tests {
		got, err := validate(tt.in)
		if tt.want != "" {
			if err != nil || got != tt.want {
				t.Errorf("validate(%q) = %q, %v; want %q, nil", tt.in, got, err, tt.want)
			}
			continue
		}
		if !errors.Is(err, errInvalidURL) || err.Error() != "webbrowser: invalid URL" {
			t.Errorf("validate(%q) = %q, %v; want error %q", tt.in, got, err, "webbrowser: invalid URL")
		}
	}
}
