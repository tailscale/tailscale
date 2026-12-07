// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netmapcachesqlite && !ts_omit_cachenetmap && !windows

package netmapcachesqlite

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFilePermissions(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "netmap-cache.sqlite3")

	store, err := newStore(t.Context(), dir, t.Logf)
	if err != nil {
		t.Fatalf("newStore failed: %v", err)
	}
	t.Cleanup(func() { store.Close(t.Context()) })

	fi, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db file: %v", err)
	}
	if got := fi.Mode() & 0777; got != 0600 {
		t.Errorf("db file mode = %04o, want 0600", got)
	}
}
