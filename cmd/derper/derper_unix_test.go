// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWriteNewConfigPerms checks that the directory writeNewConfig creates for
// the config is not readable or writable by other local users, since the
// config holds the server's private node key.
func TestWriteNewConfigPerms(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "derper")
	defer func(orig string) { *configPath = orig }(*configPath)
	*configPath = filepath.Join(dir, "derper.key")

	writeNewConfig()

	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := fi.Mode().Perm(), os.FileMode(0700); got != want {
		t.Errorf("config dir mode = %v; want %v", got, want)
	}
	fi, err = os.Stat(*configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := fi.Mode().Perm(), os.FileMode(0600); got != want {
		t.Errorf("config file mode = %v; want %v", got, want)
	}
}
