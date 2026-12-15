// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_flashappliance

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsPartitionPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"/dev/sda", false},
		{"/dev/sda1", true},
		{"/dev/sdb", false},
		{"/dev/sdb4", true},
		{"/dev/sdz9", true},
		{"/dev/vdb", false},
		{"/dev/vdb1", true},
		{"/dev/nvme0n1", false},
		{"/dev/nvme0n1p1", true},
		{"/dev/nvme0n1p4", true},
		{"/dev/mmcblk0", false},
		{"/dev/mmcblk0p1", true},
		{"/dev/loop0", false},
		{"/dev/loop0p1", true},
	}
	for _, tt := range tests {
		if got := isPartitionPath(tt.path); got != tt.want {
			t.Errorf("isPartitionPath(%q) = %v; want %v", tt.path, got, tt.want)
		}
	}
}

func TestBlockDeviceSize(t *testing.T) {
	t.Run("non-block-file", func(t *testing.T) {
		f, err := os.Create(filepath.Join(t.TempDir(), "regular"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := blockDeviceSize(f); err == nil {
			t.Fatal("blockDeviceSize on regular file succeeded; want error")
		}
	})

	t.Run("loop-device", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("requires root")
		}
		const wantSize = 1 << 20
		imgPath := filepath.Join(t.TempDir(), "disk.img")
		imgFile, err := os.Create(imgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := imgFile.Truncate(wantSize); err != nil {
			imgFile.Close()
			t.Fatal(err)
		}
		if err := imgFile.Close(); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("losetup", "--find", "--show", imgPath).CombinedOutput()
		if err != nil {
			t.Skipf("losetup unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		dev := strings.TrimSpace(string(out))
		t.Cleanup(func() {
			if out, err := exec.Command("losetup", "-d", dev).CombinedOutput(); err != nil {
				t.Errorf("losetup -d %s: %v (%s)", dev, err, strings.TrimSpace(string(out)))
			}
		})
		f, err := os.Open(dev)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		got, err := blockDeviceSize(f)
		if err != nil {
			t.Fatalf("blockDeviceSize(%s): %v", dev, err)
		}
		if got != wantSize {
			t.Fatalf("blockDeviceSize(%s) = %d; want %d", dev, got, wantSize)
		}
	})
}
