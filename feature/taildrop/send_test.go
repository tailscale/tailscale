// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package taildrop

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"tailscale.com/tstest"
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

			if _, err := mgr.PutFile(id, "file.txt", strings.NewReader("payload"), offset, 7); err == nil {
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
			n, err := mgr.PutFile(id, "file.txt", strings.NewReader(content), 0, int64(len(content)))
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

func TestPutFileTruncatesStalePartialAtOffsetZero(t *testing.T) {
	t.Parallel()

	for _, direct := range []bool{false, true} {
		for _, tc := range []struct {
			name string
			want string
		}{
			{name: "shorter", want: "NEW"},
			{name: "empty", want: ""},
		} {
			t.Run(fmt.Sprintf("direct_%v/%s", direct, tc.name), func(t *testing.T) {
				dir := t.TempDir()
				mgr := managerOptions{
					Logf:           t.Logf,
					Clock:          tstime.DefaultClock{},
					fileOps:        must.Get(newFileOps(dir)),
					DirectFileMode: direct,
					SendFileNotify: func() {},
				}.New()
				t.Cleanup(mgr.Shutdown)

				id := clientID("peer")
				const stale = "OLD-CONTENT"
				partialPath := filepath.Join(dir, "doc.txt"+id.partialSuffix())

				interrupted := io.MultiReader(strings.NewReader(stale), iotest.ErrReader(io.ErrUnexpectedEOF))
				if _, err := mgr.PutFile(id, "doc.txt", interrupted, 0, -1); err == nil {
					t.Fatal("first PutFile unexpectedly succeeded")
				}
				fi, err := os.Stat(partialPath)
				if err != nil {
					t.Fatalf("expected stale partial file: %v", err)
				}
				if fi.Size() != int64(len(stale)) {
					t.Fatalf("partial size = %d; want %d", fi.Size(), len(stale))
				}

				n, err := mgr.PutFile(id, "doc.txt", strings.NewReader(tc.want), 0, int64(len(tc.want)))
				if err != nil {
					t.Fatalf("restart PutFile error: %v", err)
				}
				if n != int64(len(tc.want)) {
					t.Errorf("PutFile returned length %d; want %d", n, len(tc.want))
				}
				got, err := os.ReadFile(filepath.Join(dir, "doc.txt"))
				if err != nil {
					t.Fatalf("ReadFile final: %v", err)
				}
				if string(got) != tc.want {
					t.Errorf("final contents = %q (len %d); want %q (len %d)", got, len(got), tc.want, len(tc.want))
				}
				if _, err := os.Stat(partialPath); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("partial file still exists after completion: err=%v", err)
				}
			})
		}
	}
}

func TestPutFileConcurrentDuplicateDoesNotCorruptOrArmDeleter(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		dupOffset int64
		dupBody   string
	}{
		{name: "offset_nonzero", dupOffset: 2, dupBody: "XX"},
		{name: "offset_zero", dupOffset: 0, dupBody: "NEW"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			clock := tstest.NewClock(tstest.ClockOpts{Start: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
			mgr := managerOptions{
				Logf:           t.Logf,
				Clock:          tstime.DefaultClock{Clock: clock},
				fileOps:        must.Get(newFileOps(dir)),
				DirectFileMode: true,
				SendFileNotify: func() {},
			}.New()
			t.Cleanup(mgr.Shutdown)

			id := clientID("peer")
			partialName := "file.txt" + id.partialSuffix()
			partialPath := filepath.Join(dir, partialName)

			pr, pw := io.Pipe()
			var resN int64
			var resErr error
			done := make(chan struct{})
			go func() {
				defer close(done)
				resN, resErr = mgr.PutFile(id, "file.txt", pr, 0, 11)
			}()
			t.Cleanup(func() {
				pw.Close()
				<-done
			})

			if _, err := pw.Write([]byte("hello")); err != nil {
				t.Fatalf("pipe write 1: %v", err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				fi, err := os.Stat(partialPath)
				if err == nil && fi.Size() >= 5 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("timed out waiting for partial file size >= 5 (last err=%v)", err)
				}
				time.Sleep(5 * time.Millisecond)
			}

			if files := mgr.IncomingFiles(); len(files) != 1 || files[0].PartialPath != partialPath || files[0].Done {
				t.Fatalf("IncomingFiles mid-transfer = %+v; want 1 active file with PartialPath=%q", files, partialPath)
			}

			if _, err := mgr.PutFile(id, "file.txt", strings.NewReader(tt.dupBody), tt.dupOffset, int64(len(tt.dupBody))); !errors.Is(err, ErrFileExists) {
				t.Fatalf("duplicate PutFile err = %v; want ErrFileExists", err)
			}

			gotPartial, err := os.ReadFile(partialPath)
			if err != nil {
				t.Fatalf("ReadFile partial after duplicate: %v", err)
			}
			if string(gotPartial) != "hello" {
				t.Errorf("partial contents after duplicate = %q; want %q", gotPartial, "hello")
			}

			mgr.deleter.mu.Lock()
			_, queued := mgr.deleter.byName[partialName]
			qlen := mgr.deleter.queue.Len()
			mgr.deleter.mu.Unlock()
			if queued || qlen != 0 {
				t.Errorf("deleter armed by rejected duplicate: queued=%v queueLen=%d", queued, qlen)
			}

			clock.Advance(deleteDelay + time.Minute)
			if _, err := os.Stat(partialPath); err != nil {
				t.Errorf("active partial file disappeared after deleteDelay: %v", err)
			}

			if _, err := pw.Write([]byte(" world")); err != nil {
				t.Fatalf("pipe write 2: %v", err)
			}
			if err := pw.Close(); err != nil {
				t.Fatalf("pipe close: %v", err)
			}

			<-done
			if resErr != nil {
				t.Fatalf("first PutFile error: %v", resErr)
			}
			if resN != 11 {
				t.Errorf("first PutFile returned %d; want 11", resN)
			}
			gotFinal, err := os.ReadFile(filepath.Join(dir, "file.txt"))
			if err != nil {
				t.Fatalf("ReadFile final: %v", err)
			}
			if string(gotFinal) != "hello world" {
				t.Errorf("final contents = %q; want %q", gotFinal, "hello world")
			}
		})
	}
}

func TestPutFileOpenWriterFailureReleasesReservation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	mgr := managerOptions{
		Logf:           t.Logf,
		Clock:          tstime.DefaultClock{},
		fileOps:        must.Get(newFileOps(dir)),
		DirectFileMode: true,
		SendFileNotify: func() {},
	}.New()
	t.Cleanup(mgr.Shutdown)

	id := clientID("peer")
	partialName := "retry.txt" + id.partialSuffix()

	if _, err := mgr.PutFile(id, "retry.txt", strings.NewReader("abc"), 10, 3); err == nil {
		t.Fatal("PutFile with invalid offset unexpectedly succeeded")
	}
	if files := mgr.IncomingFiles(); len(files) != 0 {
		t.Errorf("IncomingFiles after OpenWriter failure = %v; want empty", files)
	}
	mgr.deleter.mu.Lock()
	_, queued := mgr.deleter.byName[partialName]
	mgr.deleter.mu.Unlock()
	if queued {
		t.Errorf("deleter armed after OpenWriter failure for %q", partialName)
	}

	n, err := mgr.PutFile(id, "retry.txt", strings.NewReader("abc"), 0, 3)
	if err != nil {
		t.Fatalf("retry PutFile error: %v", err)
	}
	if n != 3 {
		t.Errorf("retry PutFile length = %d; want 3", n)
	}
	got, err := os.ReadFile(filepath.Join(dir, "retry.txt"))
	if err != nil {
		t.Fatalf("ReadFile retry.txt: %v", err)
	}
	if string(got) != "abc" {
		t.Errorf("retry.txt contents = %q; want %q", got, "abc")
	}
}
