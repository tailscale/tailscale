// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//go:build !android

package taildrop

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"
)

var renameMu sync.Mutex

// fsFileOps implements FileOps using the local filesystem rooted at a directory.
// It is used on non-Android platforms.
type fsFileOps struct {
	rootDir string
}

func init() {
	newFileOps = func(dir string) (FileOps, error) {
		if dir == "" {
			return nil, errors.New("rootDir cannot be empty")
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("mkdir %q: %w", dir, err)
		}
		return &fsFileOps{rootDir: dir}, nil
	}
}

// root opens rootDir, creating it if needed.
// A fresh root is opened per operation so that deletion or replacement of
// rootDir is handled without a cached handle.
func (f *fsFileOps) root() (*os.Root, error) {
	fi, err := os.Lstat(f.rootDir)
	if err != nil {
		if err := os.MkdirAll(f.rootDir, 0o700); err != nil {
			return nil, fmt.Errorf("mkdir %q: %w", f.rootDir, err)
		}
	} else if fi.Mode()&os.ModeSymlink != 0 {
		// Refuse to follow a symlink at rootDir itself. os.OpenRoot would
		// otherwise resolve it and operate outside the intended directory.
		return nil, fmt.Errorf("root %q is a symlink", f.rootDir)
	}
	root, err := os.OpenRoot(f.rootDir)
	if err != nil {
		return nil, fmt.Errorf("open root %q: %w", f.rootDir, err)
	}
	return root, nil
}

func (f *fsFileOps) OpenWriter(name string, offset int64, perm os.FileMode) (io.WriteCloser, string, error) {
	path, err := joinDir(f.rootDir, name)
	if err != nil {
		return nil, "", err
	}
	root, err := f.root()
	if err != nil {
		return nil, "", err
	}
	defer root.Close()
	fi, err := root.OpenFile(filepath.Base(path), os.O_CREATE|os.O_RDWR, perm)
	if err != nil {
		return nil, "", err
	}
	if offset != 0 {
		curr, err := fi.Seek(0, io.SeekEnd)
		if err != nil {
			fi.Close()
			return nil, "", err
		}
		if offset < 0 || offset > curr {
			fi.Close()
			return nil, "", fmt.Errorf("offset %d out of range", offset)
		}
		if _, err := fi.Seek(offset, io.SeekStart); err != nil {
			fi.Close()
			return nil, "", err
		}
		if err := fi.Truncate(offset); err != nil {
			fi.Close()
			return nil, "", err
		}
	}
	return fi, path, nil
}

func (f *fsFileOps) Remove(name string) error {
	path, err := joinDir(f.rootDir, name)
	if err != nil {
		return err
	}
	root, err := f.root()
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Remove(filepath.Base(path))
}

// Rename moves the partial file into its final name.
// newName must be a base name (not absolute or containing path separators).
// It will retry up to 10 times, de-dup same-checksum files, etc.
func (f *fsFileOps) Rename(oldPath, newName string) (newPath string, err error) {
	if filepath.IsAbs(newName) || strings.ContainsRune(newName, os.PathSeparator) {
		return "", fmt.Errorf("invalid newName %q: must not be an absolute path or contain path separators", newName)
	}
	oldName, err := joinDir("", filepath.Base(oldPath))
	if err != nil {
		return "", fmt.Errorf("invalid oldPath %q: %w", oldPath, err)
	}
	if _, err := joinDir(f.rootDir, newName); err != nil {
		return "", err
	}
	dstName := newName

	root, err := f.root()
	if err != nil {
		return "", err
	}
	defer root.Close()
	st, err := root.Stat(oldName)
	if err != nil {
		return "", err
	}
	wantSize := st.Size()

	const maxRetries = 10
	for range maxRetries {
		renameMu.Lock()
		fi, statErr := root.Stat(dstName)
		// Atomically rename the partial file as the destination file if it doesn't exist.
		// Otherwise, it returns the length of the current destination file.
		// The operation is atomic.
		if os.IsNotExist(statErr) {
			err = root.Rename(oldName, dstName)
			renameMu.Unlock()
			if err != nil {
				return "", err
			}
			return filepath.Join(f.rootDir, dstName), nil
		}
		if statErr != nil {
			renameMu.Unlock()
			return "", statErr
		}
		gotSize := fi.Size()
		renameMu.Unlock()

		// Avoid the final rename if a destination file has the same contents.
		//
		// Note: this is best effort and copying files from iOS from the Media Library
		// results in processing on the iOS side which means the size and shas of the
		// same file can be different.
		if gotSize == wantSize {
			sumP, err := f.sha256File(oldName)
			if err != nil {
				return "", err
			}
			sumD, err := f.sha256File(dstName)
			if err != nil {
				return "", err
			}
			if bytes.Equal(sumP[:], sumD[:]) {
				if err := root.Remove(oldName); err != nil {
					return "", err
				}
				return filepath.Join(f.rootDir, dstName), nil
			}
		}

		// Choose a new destination filename and try again.
		dstName = nextFilename(dstName)
	}

	return "", fmt.Errorf("too many retries trying to rename %q to %q", oldPath, newName)
}

// sha256File computes the SHA‑256 of a file.
func (f *fsFileOps) sha256File(name string) (sum [sha256.Size]byte, _ error) {
	root, err := f.root()
	if err != nil {
		return sum, err
	}
	defer root.Close()
	file, err := root.Open(name)
	if err != nil {
		return sum, err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return sum, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func (f *fsFileOps) ListFiles() ([]string, error) {
	root, err := f.root()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

func (f *fsFileOps) Stat(name string) (fs.FileInfo, error) {
	path, err := joinDir(f.rootDir, name)
	if err != nil {
		return nil, err
	}
	root, err := f.root()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Stat(filepath.Base(path))
}

func (f *fsFileOps) OpenReader(name string) (io.ReadCloser, error) {
	path, err := joinDir(f.rootDir, name)
	if err != nil {
		return nil, err
	}
	root, err := f.root()
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Open(filepath.Base(path))
}

func (f *fsFileOps) Close() error {
	return nil
}

// joinDir is like [filepath.Join] but returns an error if baseName is too long,
// is a relative path instead of a basename, or is otherwise invalid or unsafe for incoming files.
func joinDir(dir, baseName string) (string, error) {
	if !utf8.ValidString(baseName) ||
		strings.TrimSpace(baseName) != baseName ||
		len(baseName) > 255 {
		return "", ErrInvalidFileName
	}
	// TODO: validate unicode normalization form too? Varies by platform.
	clean := path.Clean(baseName)
	if clean != baseName || clean == "." || clean == ".." {
		return "", ErrInvalidFileName
	}
	for _, r := range baseName {
		if !validFilenameRune(r) {
			return "", ErrInvalidFileName
		}
	}
	if !filepath.IsLocal(baseName) {
		return "", ErrInvalidFileName
	}
	return filepath.Join(dir, baseName), nil
}
