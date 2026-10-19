// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package taildrop

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"tailscale.com/ipn"
	"tailscale.com/tstime"
	"tailscale.com/util/must"
)

func TestPutFileSymlink(t *testing.T) {
	t.Parallel()

	for _, offset := range []int64{0, 2} {
		t.Run(fmt.Sprintf("offset_%d", offset), func(t *testing.T) {
			dir := t.TempDir()
			outside := filepath.Join(t.TempDir(), "outside")
			const original = "original"
			if err := os.WriteFile(outside, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}
			id := clientID("peer")
			if err := os.Symlink(outside, filepath.Join(dir, "file.txt"+id.partialSuffix())); err != nil {
				t.Skipf("cannot create symlinks: %v", err)
			}
			fops := must.Get(newFileOps(dir))
			mgr := managerOptions{Logf: t.Logf, fileOps: fops, DirectFileMode: true}.New()
			t.Cleanup(mgr.Shutdown)

			if _, err := mgr.PutFile(id, "file.txt", strings.NewReader("payload"), offset, 7, ""); err == nil {
				t.Fatal("PutFile succeeded through a symlink outside the Taildrop root")
			}
			got, err := os.ReadFile(outside)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != original {
				t.Errorf("outside file contents = %q; want %q", got, original)
			}
		})
	}
}

func TestPutFile(t *testing.T) {
	const content = "hello, world"

	tests := []struct {
		name           string
		directFileMode bool
	}{
		{"DirectFileMode", true},
		{"NonDirectFileMode", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			mgr := managerOptions{
				Logf:           t.Logf,
				Clock:          tstime.DefaultClock{},
				State:          nil,
				fileOps:        must.Get(newFileOps(dir)),
				DirectFileMode: tt.directFileMode,
				SendFileNotify: func() {},
			}.New()
			t.Cleanup(mgr.Shutdown)

			id := clientID("0")
			n, err := mgr.PutFile(id, "file.txt", strings.NewReader(content), 0, int64(len(content)), "")
			if err != nil {
				t.Fatalf("PutFile error: %v", err)
			}
			if n != int64(len(content)) {
				t.Errorf("wrote %d bytes; want %d", n, len(content))
			}

			path := filepath.Join(dir, "file.txt")

			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("ReadFile %q: %v", path, err)
			}
			if string(got) != content {
				t.Errorf("file contents = %q; want %q", string(got), content)
			}

			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.Contains(entry.Name(), ".partial") {
					t.Errorf("unexpected partial file left behind: %s", entry.Name())
				}
			}
		})
	}
}

// hashTestFileOps observes reads and injects failures without changing the
// on-disk contents, so tests can distinguish streaming from post-write hashing.
type hashTestFileOps struct {
	FileOps
	openReader    func(string) (io.ReadCloser, error)
	wrapWriter    func(io.WriteCloser) io.WriteCloser
	openWriterErr error // if non-nil, OpenWriter fails with it
}

func (f hashTestFileOps) OpenReader(name string) (io.ReadCloser, error) {
	return f.openReader(name)
}

func (f hashTestFileOps) OpenWriter(name string, offset int64, perm os.FileMode) (io.WriteCloser, string, error) {
	if f.openWriterErr != nil {
		return nil, "", f.openWriterErr
	}
	w, path, err := f.FileOps.OpenWriter(name, offset, perm)
	if err == nil && f.wrapWriter != nil {
		w = f.wrapWriter(w)
	}
	return w, path, err
}

type hashTestWriter struct {
	io.WriteCloser
	writeErr, closeErr error
}

func (w hashTestWriter) Write(p []byte) (int, error) {
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	return w.WriteCloser.Write(p)
}

func (w hashTestWriter) Close() error {
	err := w.WriteCloser.Close()
	if w.closeErr != nil {
		return w.closeErr
	}
	return err
}

// TestPutFileStreamingHash verifies that consented uploads hash incoming bytes
// plus any resumed prefix before publishing; corrupt content and read, write,
// or close failures must not publish a file.
func TestPutFileStreamingHash(t *testing.T) {
	fault := errors.New("injected failure")
	for _, tt := range []struct {
		name, content, prefix       string
		offset                      int64
		shortPrefix                 bool
		interrupted                 bool
		readErr, writeErr, closeErr error
		wantErr                     error
	}{
		{name: "fresh", content: "hello"},
		{name: "empty"},
		{name: "resume", content: "hello", prefix: "hel", offset: 3},
		{name: "interrupted_resume", content: "hello", prefix: "hel", offset: 3, interrupted: true},
		{name: "resume_earlier", content: "hello", prefix: "hell", offset: 2},
		{name: "resume_complete", content: "hello", prefix: "hello", offset: 5},
		{name: "restart", content: "hello", prefix: "wrong"},
		{name: "corrupt_prefix", content: "hello", prefix: "bad", offset: 3, wantErr: ErrConsentHashMismatch},
		{name: "short_prefix", content: "hello", prefix: "hel", offset: 3, shortPrefix: true, wantErr: io.EOF},
		{name: "prefix_read_error", content: "hello", prefix: "hel", offset: 3, readErr: fault, wantErr: fault},
		{name: "write_error", content: "hello", writeErr: fault, wantErr: fault},
		{name: "close_error", content: "hello", closeErr: fault, wantErr: fault},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			fo := must.Get(newFileOps(dir))
			id := clientID("hash-test")
			const name = "file.txt"
			partialName := name + id.partialSuffix()
			if tt.prefix != "" && !tt.interrupted {
				if err := os.WriteFile(filepath.Join(dir, partialName), []byte(tt.prefix), 0600); err != nil {
					t.Fatal(err)
				}
			}
			reads := 0
			ops := hashTestFileOps{FileOps: fo, openReader: func(n string) (io.ReadCloser, error) {
				reads++
				if tt.readErr != nil {
					return nil, tt.readErr
				}
				if tt.shortPrefix {
					return io.NopCloser(strings.NewReader("h")), nil
				}
				// The new suffix must not have been written yet.
				if fi := must.Get(fo.Stat(n)); fi.Size() != tt.offset {
					t.Errorf("read after suffix was written: size=%d, offset=%d", fi.Size(), tt.offset)
				}
				return fo.OpenReader(n)
			}, wrapWriter: func(w io.WriteCloser) io.WriteCloser {
				return hashTestWriter{w, tt.writeErr, tt.closeErr}
			}}
			m := managerOptions{Logf: t.Logf, Clock: tstime.DefaultClock{}, fileOps: ops, SendFileNotify: func() {}}.New()
			t.Cleanup(m.Shutdown)
			hash := fmt.Sprintf("%x", sha256.Sum256([]byte(tt.content)))
			if tt.interrupted {
				r := io.MultiReader(strings.NewReader(tt.prefix), iotest.ErrReader(fault))
				n, err := m.PutFile(id, name, r, 0, int64(len(tt.content)), hash)
				if !errors.Is(err, fault) || n != int64(len(tt.prefix)) {
					t.Fatalf("interrupted PutFile = %d, %v; want %d, %v", n, err, len(tt.prefix), fault)
				}
				if _, err := fo.Stat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("interrupted transfer published a file: %v", err)
				}
			}
			suffix := tt.content[tt.offset:]
			n, err := m.PutFile(id, name, strings.NewReader(suffix), tt.offset, int64(len(suffix)), hash)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("PutFile: %v; want %v", err, tt.wantErr)
			}
			wantReads := 0
			if tt.offset > 0 {
				wantReads = 1
			}
			if reads != wantReads {
				t.Errorf("OpenReader calls = %d; want %d", reads, wantReads)
			}
			if tt.wantErr != nil {
				if _, err := fo.Stat(name); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("failed transfer published a file: %v", err)
				}
				return
			}
			if n != int64(len(tt.content)) {
				t.Errorf("length = %d; want %d", n, len(tt.content))
			}
			if got := must.Get(os.ReadFile(filepath.Join(dir, name))); string(got) != tt.content {
				t.Errorf("content = %q; want %q", got, tt.content)
			}
		})
	}
}

// TestPutFileWithoutConsentDoesNotReadPrefix verifies that ordinary resumed
// uploads preserve existing bytes without paying the extra prefix-read cost of
// consent hash verification.
func TestPutFileWithoutConsentDoesNotReadPrefix(t *testing.T) {
	dir := t.TempDir()
	fo := must.Get(newFileOps(dir))
	id := clientID("ordinary")
	const name = "file.txt"
	if err := os.WriteFile(filepath.Join(dir, name+id.partialSuffix()), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	ops := hashTestFileOps{FileOps: fo, openReader: func(string) (io.ReadCloser, error) {
		t.Error("ordinary resumed PUT opened its prefix for hashing")
		return nil, errors.New("unexpected prefix read")
	}}
	m := managerOptions{Logf: t.Logf, fileOps: ops}.New()
	t.Cleanup(m.Shutdown)
	n, err := m.PutFile(id, name, strings.NewReader(" world"), 5, 6, "")
	if err != nil || n != 11 {
		t.Fatalf("PutFile = %d, %v", n, err)
	}
	if got := string(must.Get(os.ReadFile(filepath.Join(dir, name)))); got != "hello world" {
		t.Fatalf("content = %q", got)
	}
}

// Progress describes the whole file, including a resumed prefix, and completion
// is only published once the file has passed integrity checks and been renamed.
func TestPutFileIncomingProgress(t *testing.T) {
	for _, hashed := range []bool{false, true} {
		for _, tc := range []struct {
			name           string
			offset, length int64
			interrupted    bool
		}{
			{name: "new", length: 5},
			{name: "resumed", offset: 3, length: 2},
			{name: "complete_prefix", offset: 5},
			{name: "unknown_length", offset: 3, length: -1},
			{name: "interrupted", offset: 3, length: 2, interrupted: true},
		} {
			t.Run(fmt.Sprintf("%s/hash=%v", tc.name, hashed), func(t *testing.T) {
				dir := t.TempDir()
				fo := must.Get(newFileOps(dir))
				id := clientID("sender")
				const name = "file.txt"
				const content = "hello"
				partialName := name + id.partialSuffix()
				if tc.offset > 0 {
					must.Do(os.WriteFile(filepath.Join(dir, partialName), []byte(content[:tc.offset]), 0600))
				}
				var m *manager
				var snapshots [][]ipn.PartialFile
				m = managerOptions{
					Logf: t.Logf, fileOps: fo, DirectFileMode: true,
					SendFileNotify: func() {
						files := m.IncomingFiles()
						snapshots = append(snapshots, files)
						for _, f := range files {
							if f.Done {
								if got := string(must.Get(os.ReadFile(f.FinalPath))); got != content {
									t.Errorf("completed file = %q; want %q", got, content)
								}
							} else if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
								t.Errorf("unfinished file published: %v", err)
							}
						}
					},
				}.New()
				t.Cleanup(m.Shutdown)
				// An earlier failed attempt queued this partial for deletion.
				m.deleter.Insert(partialName)
				var body io.Reader = strings.NewReader(content[tc.offset:])
				fault := errors.New("interrupted")
				if tc.interrupted {
					body = io.MultiReader(body, iotest.ErrReader(fault))
				}
				hash := ""
				if hashed {
					hash = fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
				}
				n, err := m.PutFile(id, name, body, tc.offset, tc.length, hash)
				if n != 5 || (tc.interrupted && !errors.Is(err, fault)) || (!tc.interrupted && err != nil) {
					t.Fatalf("PutFile = %d, %v", n, err)
				}
				if len(snapshots) == 0 {
					t.Fatal("no incoming notifications")
				}
				last := snapshots[len(snapshots)-1]
				if tc.interrupted {
					if len(last) != 0 {
						t.Fatalf("failed transfer remains active: %+v", last)
					}
				} else if len(last) != 1 || !last[0].Done || last[0].FinalPath == "" {
					t.Fatalf("missing completion: %+v", last)
				}
				wantSize := int64(5)
				if tc.length < 0 {
					wantSize = -1
				}
				for _, files := range snapshots {
					for _, f := range files {
						if f.Received != 5 || f.DeclaredSize != wantSize {
							t.Errorf("progress Received=%d DeclaredSize=%d; want 5, %d", f.Received, f.DeclaredSize, wantSize)
						}
						if tc.interrupted && f.Done {
							t.Error("interrupted transfer reported completion")
						}
					}
				}
				if !tc.interrupted {
					m.deleter.mu.Lock()
					queued := m.deleter.byName[partialName] != nil
					m.deleter.mu.Unlock()
					if queued {
						t.Error("resumed partial is still queued for deletion")
					}
				}
			})
		}
	}
}

// TestPutFileRequeuesPartialOnOpenFailure verifies that a PUT which fails
// before it can register its cleanup defer still leaves the partial queued for
// deletion, rather than stranding it on disk unreferenced.
func TestPutFileRequeuesPartialOnOpenFailure(t *testing.T) {
	for _, tc := range []struct {
		name          string
		alreadyQueued bool // an earlier failed attempt had queued the partial
	}{
		{name: "previously_queued", alreadyQueued: true},
		{name: "first_attempt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			id := clientID("sender")
			const name = "file.txt"
			partialName := name + id.partialSuffix()
			must.Do(os.WriteFile(filepath.Join(dir, partialName), []byte("hel"), 0600))

			openErr := errors.New("no space left on device")
			m := managerOptions{
				Logf:    t.Logf,
				fileOps: hashTestFileOps{FileOps: must.Get(newFileOps(dir)), openWriterErr: openErr},
			}.New()
			t.Cleanup(m.Shutdown)
			if tc.alreadyQueued {
				m.deleter.Insert(partialName)
			}

			if _, err := m.PutFile(id, name, strings.NewReader("lo"), 3, 2, ""); !errors.Is(err, openErr) {
				t.Fatalf("PutFile err = %v; want %v", err, openErr)
			}

			m.deleter.mu.Lock()
			queued := m.deleter.byName[partialName] != nil
			m.deleter.mu.Unlock()
			if !queued {
				t.Error("partial left on disk with nothing queued to delete it")
			}
		})
	}
}
