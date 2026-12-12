// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package distsign

import (
	"encoding/pem"
	"testing"
	"testing/fstest"
)

func TestParseRoots(t *testing.T) {
	roots, err := parseRoots()
	if err != nil {
		t.Fatal(err)
	}
	if len(roots.v1) == 0 {
		t.Error("parseRoots returned no v1 root keys")
	}
	if len(roots.v2) == 1 {
		t.Error("parseRoots returned only 1 v2 root key; at least 2 independent roots are required for rotation safety")
	}
	if len(roots.v2) != 0 {
		t.Errorf("parseRoots returned %d unexpected v2 root keys", len(roots.v2))
	}
	if got := Scheme(); got != "v1" {
		t.Errorf("Scheme() = %q, want %q", got, "v1")
	}
}

func TestParseRootsFromFS(t *testing.T) {
	_, v1Pub, err := GenerateRootKey()
	if err != nil {
		t.Fatal(err)
	}
	_, v2Pub, err := GenerateRootKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	_, wrongTypePub, err := GenerateSigningKeyV2()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("v1-only", func(t *testing.T) {
		fsys := fstest.MapFS{
			"roots/r1.pem": {Data: v1Pub},
			"roots/README": {Data: []byte("ignored")},
		}
		got, err := parseRootsFromFS(fsys)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.v1) != 1 || len(got.v2) != 0 {
			t.Fatalf("got (%d v1, %d v2), want (1, 0)", len(got.v1), len(got.v2))
		}
		if s := schemeForRoots(got); s != "v1" {
			t.Errorf("schemeForRoots = %q, want %q", s, "v1")
		}
	})

	t.Run("v2-only", func(t *testing.T) {
		fsys := fstest.MapFS{
			"roots/r2.pem": {Data: v2Pub},
		}
		got, err := parseRootsFromFS(fsys)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.v1) != 0 || len(got.v2) != 1 {
			t.Fatalf("got (%d v1, %d v2), want (0, 1)", len(got.v1), len(got.v2))
		}
		if s := schemeForRoots(got); s != "v2" {
			t.Errorf("schemeForRoots = %q, want %q", s, "v2")
		}
	})

	t.Run("mixed-v1-and-v2", func(t *testing.T) {
		fsys := fstest.MapFS{
			"roots/r1.pem": {Data: v1Pub},
			"roots/r2.pem": {Data: v2Pub},
		}
		got, err := parseRootsFromFS(fsys)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.v1) != 1 || len(got.v2) != 1 {
			t.Fatalf("got (%d v1, %d v2), want (1, 1)", len(got.v1), len(got.v2))
		}
		if s := schemeForRoots(got); s != "v2" {
			t.Errorf("schemeForRoots = %q, want %q", s, "v2")
		}
	})

	t.Run("empty-errors", func(t *testing.T) {
		fsys := fstest.MapFS{
			"roots/README.txt": {Data: []byte("no pem files")},
		}
		if _, err := parseRootsFromFS(fsys); err == nil {
			t.Fatal("expected error for empty roots dir, got nil")
		}
	})

	t.Run("wrong-pem-type-errors", func(t *testing.T) {
		fsys := fstest.MapFS{
			"roots/bad.pem": {Data: wrongTypePub},
		}
		if _, err := parseRootsFromFS(fsys); err == nil {
			t.Fatal("expected error for signing key in roots dir, got nil")
		}
	})

	t.Run("trailing-data-errors", func(t *testing.T) {
		fsys := fstest.MapFS{
			"roots/bad.pem": {Data: append(append([]byte(nil), v2Pub...), []byte("garbage")...)},
		}
		if _, err := parseRootsFromFS(fsys); err == nil {
			t.Fatal("expected error for trailing garbage, got nil")
		}
	})

	t.Run("leading-data-errors", func(t *testing.T) {
		fsys := fstest.MapFS{
			"roots/bad.pem": {Data: append([]byte("leading garbage\n"), v2Pub...)},
		}
		if _, err := parseRootsFromFS(fsys); err == nil {
			t.Fatal("expected error for leading garbage, got nil")
		}
	})

	t.Run("pem-headers-error", func(t *testing.T) {
		b, _ := pem.Decode(v2Pub)
		b.Headers = map[string]string{"Comment": "unexpected"}
		fsys := fstest.MapFS{
			"roots/bad.pem": {Data: pem.EncodeToMemory(b)},
		}
		if _, err := parseRootsFromFS(fsys); err == nil {
			t.Fatal("expected error for PEM headers, got nil")
		}
	})
}
