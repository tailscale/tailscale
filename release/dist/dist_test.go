// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dist

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestMultiSignerSignFiles(t *testing.T) {
	payload := []byte("release artifact bytes")

	t.Run("single", func(t *testing.T) {
		dir := t.TempDir()
		pkgPath := filepath.Join(dir, "pkg.tgz")
		if err := os.WriteFile(pkgPath, payload, 0644); err != nil {
			t.Fatal(err)
		}

		calls := 0
		ms := MultiSigner(func(name string, r io.Reader) (map[string][]byte, error) {
			calls++
			if name != "pkg.tgz" {
				t.Fatalf("name = %q, want %q", name, "pkg.tgz")
			}
			got, err := io.ReadAll(r)
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("read payload = %q, want %q", got, payload)
			}
			return map[string][]byte{
				".sig": []byte("v1-signature"),
			}, nil
		})

		gotPaths, err := ms.SignFiles(pkgPath)
		if err != nil {
			t.Fatalf("SignFiles: %v", err)
		}
		if calls != 1 {
			t.Fatalf("signer calls = %d, want 1", calls)
		}
		wantPaths := []string{pkgPath + ".sig"}
		if !slices.Equal(gotPaths, wantPaths) {
			t.Fatalf("SignFiles paths = %v, want %v", gotPaths, wantPaths)
		}

		gotSig, err := os.ReadFile(pkgPath + ".sig")
		if err != nil {
			t.Fatal(err)
		}
		if string(gotSig) != "v1-signature" {
			t.Fatalf("sig content = %q, want %q", gotSig, "v1-signature")
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(pkgPath + ".sig")
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0644 {
				t.Fatalf("sig mode = %v, want 0644", fi.Mode().Perm())
			}
		}
	})

	t.Run("dual", func(t *testing.T) {
		dir := t.TempDir()
		pkgPath := filepath.Join(dir, "pkg.tgz")
		if err := os.WriteFile(pkgPath, payload, 0644); err != nil {
			t.Fatal(err)
		}

		calls := 0
		ms := MultiSigner(func(name string, r io.Reader) (map[string][]byte, error) {
			calls++
			if name != "pkg.tgz" {
				t.Fatalf("name = %q, want %q", name, "pkg.tgz")
			}
			got, err := io.ReadAll(r)
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("read payload = %q, want %q", got, payload)
			}
			return map[string][]byte{
				".sig2": []byte("v2-signature"),
				".sig":  []byte("v1-signature"),
			}, nil
		})

		gotPaths, err := ms.SignFiles(pkgPath)
		if err != nil {
			t.Fatalf("SignFiles: %v", err)
		}
		if calls != 1 {
			t.Fatalf("signer calls = %d, want 1", calls)
		}
		wantPaths := []string{pkgPath + ".sig", pkgPath + ".sig2"}
		if !slices.Equal(gotPaths, wantPaths) {
			t.Fatalf("SignFiles paths = %v, want %v", gotPaths, wantPaths)
		}

		for ext, want := range map[string]string{
			".sig":  "v1-signature",
			".sig2": "v2-signature",
		} {
			got, err := os.ReadFile(pkgPath + ext)
			if err != nil {
				t.Fatalf("reading %s: %v", ext, err)
			}
			if string(got) != want {
				t.Fatalf("%s content = %q, want %q", ext, got, want)
			}
		}
	})

	t.Run("skip_empty", func(t *testing.T) {
		dir := t.TempDir()
		pkgPath := filepath.Join(dir, "pkg.tgz")
		if err := os.WriteFile(pkgPath, payload, 0644); err != nil {
			t.Fatal(err)
		}

		ms := MultiSigner(func(name string, r io.Reader) (map[string][]byte, error) {
			return map[string][]byte{
				".sig":  []byte("v1-signature"),
				".sig2": nil,
				".sig3": {},
			}, nil
		})

		gotPaths, err := ms.SignFiles(pkgPath)
		if err != nil {
			t.Fatalf("SignFiles: %v", err)
		}
		wantPaths := []string{pkgPath + ".sig"}
		if !slices.Equal(gotPaths, wantPaths) {
			t.Fatalf("SignFiles paths = %v, want %v", gotPaths, wantPaths)
		}

		for _, skipped := range []string{".sig2", ".sig3"} {
			if _, err := os.Stat(pkgPath + skipped); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s not to exist, stat err = %v", skipped, err)
			}
		}
	})

	t.Run("no_signatures_error", func(t *testing.T) {
		dir := t.TempDir()
		pkgPath := filepath.Join(dir, "pkg.tgz")
		if err := os.WriteFile(pkgPath, payload, 0644); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name string
			res  map[string][]byte
		}{
			{"nil-map", nil},
			{"empty-map", map[string][]byte{}},
			{"only-empty-sigs", map[string][]byte{".sig": nil, ".sig2": {}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ms := MultiSigner(func(name string, r io.Reader) (map[string][]byte, error) {
					return tc.res, nil
				})
				if _, err := ms.SignFiles(pkgPath); err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
			})
		}
	})

	t.Run("invalid_extension", func(t *testing.T) {
		invalidExts := []string{
			"",
			"sig",
			".",
			"/sig",
			`\sig`,
			"../evil",
			"..sig",
			".sig/nested",
			`.sig\nested`,
		}
		for _, ext := range invalidExts {
			t.Run(ext, func(t *testing.T) {
				dir := t.TempDir()
				pkgPath := filepath.Join(dir, "pkg.tgz")
				if err := os.WriteFile(pkgPath, payload, 0644); err != nil {
					t.Fatal(err)
				}

				ms := MultiSigner(func(name string, r io.Reader) (map[string][]byte, error) {
					return map[string][]byte{
						".sig": []byte("v1-signature"),
						ext:    []byte("bad-signature"),
					}, nil
				})

				if _, err := ms.SignFiles(pkgPath); err == nil {
					t.Fatalf("expected error for extension %q, got nil", ext)
				}
				if _, err := os.Stat(pkgPath + ".sig"); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected no signature files to be written on error, stat err = %v", err)
				}
			})
		}
	})

	t.Run("signer_error", func(t *testing.T) {
		dir := t.TempDir()
		pkgPath := filepath.Join(dir, "pkg.tgz")
		if err := os.WriteFile(pkgPath, payload, 0644); err != nil {
			t.Fatal(err)
		}

		wantErr := errors.New("boom")
		ms := MultiSigner(func(name string, r io.Reader) (map[string][]byte, error) {
			return nil, wantErr
		})

		if _, err := ms.SignFiles(pkgPath); !errors.Is(err, wantErr) {
			t.Fatalf("SignFiles err = %v, want %v", err, wantErr)
		}
	})
}
