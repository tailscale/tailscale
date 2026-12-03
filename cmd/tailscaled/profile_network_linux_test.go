// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package main

import "testing"

func TestProfileHostCleanupServiceResult(t *testing.T) {
	for _, tc := range []struct {
		result, code string
		preserve     bool
	}{
		{"", "", false}, {"", "exited", false},
		{"success", "exited", false}, {"success", "killed", false},
		{"signal", "killed", true}, {"core-dump", "dumped", true},
		{"exit-code", "exited", true}, {"timeout", "exited", true},
		{"watchdog", "killed", true}, {"resources", "", true},
		{"", "killed", true}, {"", "dumped", true},
	} {
		if got := preserveProfileHostRecovery(tc.result, tc.code); got != tc.preserve {
			t.Errorf("result=%q code=%q: preserve=%v, want %v", tc.result, tc.code, got, tc.preserve)
		}
	}
}
