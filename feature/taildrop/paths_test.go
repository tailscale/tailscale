// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package taildrop

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveSharedDir(t *testing.T) {
	tmp := t.TempDir()
	real := filepath.Join(tmp, "CACHEDEV1_DATA", "Taildrop")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(real)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "Taildrop")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}
	file := filepath.Join(tmp, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, dir := range []string{real, link} {
		got, err := resolveSharedDir(dir)
		if err != nil {
			t.Fatalf("resolveSharedDir(%q): %v", dir, err)
		}
		if got != want {
			t.Errorf("resolveSharedDir(%q) = %q, want %q", dir, got, want)
		}
	}
	for _, dir := range []string{file, filepath.Join(tmp, "missing")} {
		if got, err := resolveSharedDir(dir); err == nil {
			t.Errorf("resolveSharedDir(%q) = %q, want error", dir, got)
		}
	}

	// The resolved directory must be usable as a receive root.
	got, err := resolveSharedDir(link)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&fsFileOps{rootDir: link}).root(); err == nil {
		t.Fatalf("root() on symlink %q unexpectedly succeeded", link)
	}
	r, err := (&fsFileOps{rootDir: got}).root()
	if err != nil {
		t.Fatalf("root() on resolved dir: %v", err)
	}
	r.Close()
}
