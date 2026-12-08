// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/clientupdate/distsign"
)

func TestNewClientWithV2Roots(t *testing.T) {
	rootPriv, rootPub, err := distsign.GenerateRootKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	rk, err := distsign.ParseRootKeyV2(rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	signPriv, signPub, err := distsign.GenerateSigningKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := distsign.ParseSigningKeyV2(signPriv)
	if err != nil {
		t.Fatal(err)
	}
	keysSig, err := rk.SignSigningKeys(signPub)
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte("v2 binary payload")
	h := distsign.NewPackageHashV2()
	h.Write(payload)
	pkgSig, err := sk.SignPackageHash("pkg", h.Sum(nil), h.Len())
	if err != nil {
		t.Fatal(err)
	}

	signedBundle := append(append([]byte(nil), signPub...), keysSig...)
	files := map[string][]byte{
		"distsign.v2.pub": signedBundle,
		"stable/pkg":      payload,
		"stable/pkg.sig2": pkgSig,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	defer srv.Close()

	dir := t.TempDir()
	rootsPath := filepath.Join(dir, "roots.v2.pem")
	if err := os.WriteFile(rootsPath, rootPub, 0600); err != nil {
		t.Fatal(err)
	}

	c, err := newClient(srv.URL, rootsPath)
	if err != nil {
		t.Fatalf("newClient with v2 roots: %v", err)
	}
	dst := filepath.Join(dir, "pkg")
	if err := c.Download(context.Background(), "stable/pkg", dst); err != nil {
		t.Fatalf("Download: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}

	// Default (empty v2RootsPath) succeeds in constructing client.
	if _, err := newClient(srv.URL, ""); err != nil {
		t.Fatalf("newClient without v2 roots: %v", err)
	}

	// Missing or invalid v2RootsPath returns error.
	if _, err := newClient(srv.URL, filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("expected error for missing v2 roots file")
	}
	badRoots := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badRoots, []byte("not pem"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newClient(srv.URL, badRoots); err == nil {
		t.Fatal("expected error for invalid v2 roots file")
	}
}
