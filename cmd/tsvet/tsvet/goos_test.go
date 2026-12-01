// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsvet

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestAddFileTags(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want string // sorted, comma-separated
	}{
		{"foo.go", "package foo", ""},
		{"linux.go", "package foo", ""},
		{"foo_linux.go", "package foo", "linux"},
		{"foo_linux_test.go", "package foo", "linux"},
		{"foo_linux_arm64.go", "package foo", "arm64,linux"},
		{"foo_amd64.go", "package foo", "amd64"},
		{"foo_bar.go", "package foo", ""},
		{"foo.go", "// Copyright\n\n//go:build !windows && (darwin || mytag)\n\npackage foo", "darwin,mytag,windows"},
		{"foo.go", "package foo\n\n//go:build linux\n", ""}, // not in header
	}
	for _, tt := range tests {
		tags := map[string]bool{}
		addFileTags(tags, tt.name, []byte(tt.src))
		if got := strings.Join(slices.Sorted(maps.Keys(tags)), ","); got != tt.want {
			t.Errorf("addFileTags(%q, %q) = %q; want %q", tt.name, tt.src, got, tt.want)
		}
	}
}

func TestIsHome(t *testing.T) {
	tests := []struct {
		mentioned string // comma-separated
		goos      string
		want      bool
	}{
		{"", "linux", true}, // portable
		{"", "windows", false},
		{"freebsd", "linux", true}, // portable among mainGOOSes
		{"windows", "linux", false},
		{"windows", "windows", true},
		{"linux,windows", "linux", true},
		{"linux,windows", "windows", true},
		{"linux,windows", "darwin", false},
		{"freebsd", "freebsd", true},
	}
	for _, tt := range tests {
		m := map[string]bool{}
		for v := range strings.SplitSeq(tt.mentioned, ",") {
			m[v] = true
		}
		if got := isHome(tt.goos, func(tag string) bool { return m[tag] }); got != tt.want {
			t.Errorf("isHome(%q, mentions %q) = %v; want %v", tt.goos, tt.mentioned, got, tt.want)
		}
	}
}
