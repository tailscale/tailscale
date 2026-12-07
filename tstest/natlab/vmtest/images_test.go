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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// TestEnsureImageConcurrent checks that concurrent calls to ensureImage for
// the same image, as from parallel tests or test processes sharing a cold
// cache, download it only once and all find it complete.
func TestEnsureImageConcurrent(t *testing.T) {
	const n = 4
	content := bytes.Repeat([]byte("natlab image "), 64<<10)

	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Write(content)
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
	if got := requests.Load(); got != 1 {
		t.Errorf("downloaded the image %d times; want 1", got)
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
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("leftover temp file %q in cache", e.Name())
		}
	}
}
