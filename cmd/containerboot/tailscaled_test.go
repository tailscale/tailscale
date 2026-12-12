// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/conffile"
)

func TestWriteTailscaledConfigWithoutAdvertiseServices(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "mounted.hujson")
	dstPath := filepath.Join(dir, "private", "config.hujson")

	first := &ipn.ConfigVAlpha{
		Version:           "alpha0",
		Locked:            "false",
		AuthKey:           new("test-auth-key"),
		Hostname:          new("first-host"),
		AcceptDNS:         "false",
		AdvertiseServices: []string{"svc:first"},
	}
	writeConfig := func(cfg *ipn.ConfigVAlpha) {
		t.Helper()
		b, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(srcPath, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	loadConfig := func(path string) ipn.ConfigVAlpha {
		t.Helper()
		conf, err := conffile.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return conf.Parsed
	}

	writeConfig(first)
	if err := writeTailscaledConfigWithoutAdvertiseServices(srcPath, dstPath); err != nil {
		t.Fatal(err)
	}
	want := *first
	want.AdvertiseServices = nil
	if got := loadConfig(dstPath); !reflect.DeepEqual(got, want) {
		t.Errorf("sanitized config = %#v, want %#v", got, want)
	}
	if got := loadConfig(srcPath); !reflect.DeepEqual(got, *first) {
		t.Errorf("mounted config changed: got %#v, want %#v", got, *first)
	}

	info, err := os.Stat(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Errorf("sanitized config mode = %04o, want 0600", got)
	}

	// Simulate a mounted Secret rotation. The next runtime config retains the
	// updated settings while still withholding all service advertisements.
	updated := *first
	updated.Hostname = new("updated-host")
	updated.AdvertiseServices = []string{"svc:updated"}
	writeConfig(&updated)
	if err := writeTailscaledConfigWithoutAdvertiseServices(srcPath, dstPath); err != nil {
		t.Fatal(err)
	}
	want = updated
	want.AdvertiseServices = nil
	if got := loadConfig(dstPath); !reflect.DeepEqual(got, want) {
		t.Errorf("sanitized config after rotation = %#v, want %#v", got, want)
	}
}
