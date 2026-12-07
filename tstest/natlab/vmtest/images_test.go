// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package vmtest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestEnsureImageConcurrent checks that concurrent downloads of the same
// image, as by parallel tests or test processes on a cold cache, all succeed
// and leave a complete image in the cache.
func TestEnsureImageConcurrent(t *testing.T) {
	const n = 4
	content := bytes.Repeat([]byte("natlab image "), 64<<10)

	// Hold each response until all n requests have arrived, so the
	// downloads overlap.
	var arrived sync.WaitGroup
	arrived.Add(n)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived.Done()
		arrived.Wait()
		for b := content; len(b) > 0; {
			c := min(len(b), 4<<10)
			w.Write(b[:c])
			b = b[c:]
		}
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	t.Setenv("VMTEST_CACHE_DIR", cacheDir)
	sum := sha256.Sum256(content)
	img := OSImage{Name: "test", URL: srv.URL, SHA256: hex.EncodeToString(sum[:])}

	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() { errs[i] = ensureImage(context.Background(), img) })
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("ensureImage %d: %v", i, err)
		}
	}

	got, err := os.ReadFile(filepath.Join(cacheDir, "test.qcow2"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) {
		t.Errorf("cached image is %d bytes, not the %d downloaded", len(got), len(content))
	}
	ents, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() != "test.qcow2" {
			t.Errorf("leftover file %q in cache", e.Name())
		}
	}
}
