// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsEnslaved(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"eth0", "docker0", "veth1/brport", "eth2/bonding_slave", "bond0"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A plain file of that name isn't the marker directory.
	if err := os.WriteFile(filepath.Join(dir, "eth0", "brport"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	old := sysClassNet
	sysClassNet = dir
	defer func() { sysClassNet = old }()

	for name, want := range map[string]bool{
		"eth0": false, "docker0": false, "bond0": false, "missing": false,
		"veth1": true, "eth2": true,
	} {
		if got := isEnslaved(name); got != want {
			t.Errorf("isEnslaved(%q) = %v, want %v", name, got, want)
		}
	}
}
