// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//go:build !android

package taildrop

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFSFileOpsSymlinkConfinement(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name    string
		absLink bool
	}{
		{name: "absolute"},
		{name: "relative"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			outside := filepath.Join(t.TempDir(), "outside")
			require.NoError(t, os.WriteFile(outside, []byte("original"), 0o600))
			target := outside
			if !tt.absLink {
				var err error
				target, err = filepath.Rel(root, outside)
				require.NoError(t, err)
			}
			link := filepath.Join(root, "file.partial")
			mustSymlink(t, target, link)

			fops, err := newFileOps(root)
			require.NoError(t, err)

			_, _, err = fops.OpenWriter("file.partial", 0, 0o600)
			require.Error(t, err)
			require.FileExists(t, link)
			require.NoError(t, fops.Remove("file.partial"))
			require.NoFileExists(t, link)
			got, err := os.ReadFile(outside)
			require.NoError(t, err)
			require.Equal(t, "original", string(got))
		})
	}
}

func TestOpenWriterRootDangling(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "Taildrop")
	target := filepath.Join(base, "missing")
	mustSymlink(t, target, root)

	// A dangling root link is an error and its target is never created.
	_, err := newFileOps(root)
	require.Error(t, err)
	require.NoDirExists(t, target)

	require.NoError(t, os.Remove(root))
	require.NoError(t, os.Mkdir(root, 0o700))
	fops, err := newFileOps(root)
	require.NoError(t, err)
	require.NoError(t, os.Remove(root))
	mustSymlink(t, target, root)
	_, _, err = fops.OpenWriter("payload.txt", 0, 0o600)
	require.Error(t, err)
	require.NoDirExists(t, target)
}

func TestOpenWriterResumeSymlink(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.WriteFile(outside, []byte("original"), 0o600))
	mustSymlink(t, outside, filepath.Join(root, "file.partial"))

	fops, err := newFileOps(root)
	require.NoError(t, err)

	_, _, err = fops.OpenWriter("file.partial", 2, 0o600)
	require.Error(t, err)
	got, err := os.ReadFile(outside)
	require.NoError(t, err)
	require.Equal(t, "original", string(got))
}

func TestRenameSymlink(t *testing.T) {
	t.Parallel()

	const content = "same-size"
	for _, tt := range []struct {
		name string
		link string
	}{
		{name: "partial", link: "file.partial"},
		{name: "destination", link: "file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			outside := filepath.Join(t.TempDir(), "outside")
			// Match sizes so a destination symlink would reach the dedup hash if stat errors were ignored.
			require.NoError(t, os.WriteFile(outside, []byte(content), 0o600))
			otherName := "file"
			if tt.link == otherName {
				otherName = "file.partial"
			}
			require.NoError(t, os.WriteFile(filepath.Join(root, otherName), []byte(content), 0o600))
			mustSymlink(t, outside, filepath.Join(root, tt.link))

			fops, err := newFileOps(root)
			require.NoError(t, err)

			_, err = fops.Rename(filepath.Join(root, "file.partial"), "file")
			require.Error(t, err)
			got, err := os.ReadFile(outside)
			require.NoError(t, err)
			require.Equal(t, content, string(got))
		})
	}
}

func TestRenameOutsideRoot(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "file.partial")
	require.NoError(t, os.WriteFile(outside, []byte("content"), 0o600))
	fops, err := newFileOps(root)
	require.NoError(t, err)

	_, err = fops.Rename(outside, "file")
	require.Error(t, err)
	require.NoFileExists(t, filepath.Join(root, "file"))
	require.FileExists(t, outside)
}

func TestOpenReaderSymlink(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.WriteFile(outside, []byte("secret"), 0o600))
	mustSymlink(t, outside, filepath.Join(root, "file"))
	fops, err := newFileOps(root)
	require.NoError(t, err)

	_, err = fops.OpenReader("file")
	require.Error(t, err)
	_, err = fops.Stat("file")
	require.Error(t, err)
}

func TestOpenWriterInRootSymlink(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "target"), []byte("1234"), 0o600))
	mustSymlink(t, "target", filepath.Join(root, "file.partial"))
	fops, err := newFileOps(root)
	require.NoError(t, err)

	w, path, err := fops.OpenWriter("file.partial", 2, 0o600)
	require.NoError(t, err)
	_, err = io.WriteString(w, "56")
	require.NoError(t, err)
	require.NoError(t, w.Close())
	_, err = fops.Rename(path, "file")
	require.NoError(t, err)
	got, err := os.ReadFile(filepath.Join(root, "file"))
	require.NoError(t, err)
	require.Equal(t, "1256", string(got))
}

func TestFSFileOpsRootRecreated(t *testing.T) {
	t.Parallel()

	root := filepath.Join(t.TempDir(), "Taildrop")
	fops, err := newFileOps(root)
	require.NoError(t, err)

	require.NoError(t, os.RemoveAll(root))

	w, path, err := fops.OpenWriter("file.partial", 0, 0o600)
	require.NoError(t, err)
	_, err = io.WriteString(w, "content")
	require.NoError(t, err)
	require.NoError(t, w.Close())
	_, err = fops.Rename(path, "file")
	require.NoError(t, err)
	got, err := os.ReadFile(filepath.Join(root, "file"))
	require.NoError(t, err)
	require.Equal(t, "content", string(got))
}

func TestOpenWriterRootSymlink(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	root := filepath.Join(base, "Taildrop")
	shareA := filepath.Join(base, "shareA")
	shareB := filepath.Join(base, "shareB")
	outside := filepath.Join(base, "outside")
	for _, dir := range []string{shareA, shareB, outside} {
		require.NoError(t, os.Mkdir(dir, 0o700))
	}
	mustSymlink(t, shareA, root)
	fops, err := newFileOps(root)
	require.NoError(t, err)

	// Receive through the symlinked root.
	w, path, err := fops.OpenWriter("file.partial", 0, 0o600)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.FileExists(t, filepath.Join(shareA, "file.partial"))
	_, err = fops.Rename(path, "file")
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(shareA, "file"))

	// Repointing the link takes effect without a restart.
	require.NoError(t, os.Remove(root))
	mustSymlink(t, shareB, root)
	w, _, err = fops.OpenWriter("file.partial", 0, 0o600)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.FileExists(t, filepath.Join(shareB, "file.partial"))
	require.NoFileExists(t, filepath.Join(shareA, "file.partial"))

	// Symlinks inside the root are still refused.
	mustSymlink(t, outside, filepath.Join(shareB, "payload.partial"))
	_, _, err = fops.OpenWriter("payload.partial", 0, 0o600)
	require.Error(t, err)
	require.NoFileExists(t, filepath.Join(outside, "payload.partial"))

	// Replacing the root with a plain directory is honored.
	require.NoError(t, os.Remove(root))
	require.NoError(t, os.Mkdir(root, 0o700))
	w, _, err = fops.OpenWriter("file.partial", 0, 0o600)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.FileExists(t, filepath.Join(root, "file.partial"))
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()

	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("cannot create symlinks: %v", err)
		}
		t.Fatal(err)
	}
}

func TestFSRenameInvalidName(t *testing.T) {
	for _, name := range []string{
		"", ".", "..", "../outside", "sub/file", `sub\file`,
		"/absolute", `C:\absolute`, "file:stream", " file", "file ",
		"file\x00", "\xff", strings.Repeat("a", 256),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			// An absent source ensures validation precedes filesystem access.
			got, err := (&fsFileOps{rootDir: dir}).Rename(filepath.Join(dir, "missing.partial"), name)
			if !errors.Is(err, ErrInvalidFileName) || got != "" {
				t.Fatalf("Rename(_, %q) = %q, %v; want empty path, ErrInvalidFileName", name, got, err)
			}
		})
	}
}

func TestFSRename(t *testing.T) {
	for _, tt := range []struct {
		name     string
		existing string
		wantName string
	}{
		{"new", "", "file.txt"},
		{"duplicate", "incoming", "file.txt"},
		{"collision", "different", "file (1).txt"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			src := filepath.Join(dir, "file.txt.partial")
			if err := os.WriteFile(src, []byte("incoming"), 0600); err != nil {
				t.Fatal(err)
			}
			dst := filepath.Join(dir, "file.txt")
			if tt.existing != "" {
				if err := os.WriteFile(dst, []byte(tt.existing), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := (&fsFileOps{rootDir: dir}).Rename(src, "file.txt")
			if err != nil || got != filepath.Join(dir, tt.wantName) {
				t.Fatalf("Rename = %q, %v; want %q, nil", got, err, filepath.Join(dir, tt.wantName))
			}
			if data, err := os.ReadFile(got); err != nil || string(data) != "incoming" {
				t.Fatalf("destination contents = %q, %v; want incoming", data, err)
			}
			if _, err := os.Stat(src); !os.IsNotExist(err) {
				t.Fatalf("source still exists: %v", err)
			}
			if tt.name == "collision" {
				if data, err := os.ReadFile(dst); err != nil || string(data) != tt.existing {
					t.Fatalf("existing file contents = %q, %v; want %q", data, err, tt.existing)
				}
			}
		})
	}
}
