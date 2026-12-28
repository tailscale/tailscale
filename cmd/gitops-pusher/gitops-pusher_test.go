// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"tailscale.com/client/tailscale"
)

func TestEmbeddedTypeUnmarshal(t *testing.T) {
	var gitopsErr ACLGitopsTestError
	gitopsErr.Message = "gitops response error"
	gitopsErr.Data = []tailscale.ACLTestFailureSummary{
		{
			User:   "GitopsError",
			Errors: []string{"this was initially created as a gitops error"},
		},
	}

	var aclTestErr tailscale.ACLTestError
	aclTestErr.Message = "native ACL response error"
	aclTestErr.Data = []tailscale.ACLTestFailureSummary{
		{
			User:   "ACLError",
			Errors: []string{"this was initially created as an ACL error"},
		},
	}

	t.Run("unmarshal-gitops-from-acl", func(t *testing.T) {
		b, _ := json.Marshal(aclTestErr)
		var e ACLGitopsTestError
		err := json.Unmarshal(b, &e)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(e.Error(), "For user ACLError") { // the gitops error prints out the user, the acl error doesn't
			t.Fatalf("user heading for 'ACLError' not found in gitops error: %v", e.Error())
		}
	})
	t.Run("unmarshal-acl-from-gitops", func(t *testing.T) {
		b, _ := json.Marshal(gitopsErr)
		var e tailscale.ACLTestError
		err := json.Unmarshal(b, &e)
		if err != nil {
			t.Fatal(err)
		}
		expectedErr := `Status: 0, Message: "gitops response error", Data: [{User:GitopsError Errors:[this was initially created as a gitops error] Warnings:[]}]`
		if e.Error() != expectedErr {
			t.Fatalf("got %v\n, expected %v", e.Error(), expectedErr)
		}
	})
}

func TestChecksumCachesFullETagAndHonorsCacheFileFlag(t *testing.T) {
	const wantETag = "abcdef0123456789"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/tailnet/example.com/acl":
			w.Header().Set("ETag", `"`+wantETag+`"`)
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{}`))
		case "/api/v2/tailnet/example.com/acl/validate":
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origClient, origAPIKey := client, apiKey
	origPolicy, origCache, origServer, origFail := *policyFname, *cacheFname, *apiServer, *failOnManualEdits
	t.Cleanup(func() {
		client, apiKey = origClient, origAPIKey
		getCredentialsOnce = sync.Once{}
		*policyFname, *cacheFname, *apiServer, *failOnManualEdits = origPolicy, origCache, origServer, origFail
	})

	getCredentialsOnce = sync.Once{}
	getCredentialsOnce.Do(func() {
		client = srv.Client()
		apiKey = "test-key"
	})

	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.hujson")
	if err := os.WriteFile(policyPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(dir, "custom-cache.json")

	// Run checksum with --cache-file pointing to custom path.
	if err := run([]string{
		"--api-server=" + srv.Listener.Addr().String(),
		"--policy-file=" + policyPath,
		"--cache-file=" + cachePath,
		"checksum",
	}, "example.com"); err != nil {
		t.Fatalf("checksum failed: %v", err)
	}

	gotCache, err := LoadCache(cachePath)
	if err != nil {
		t.Fatalf("expected cache at %s: %v", cachePath, err)
	}
	if gotCache.PrevETag != wantETag {
		t.Fatalf("cached PrevETag = %q, want %q", gotCache.PrevETag, wantETag)
	}

	// Follow up with test --fail-on-manual-edits; cached ETag must match control ETag.
	if err := run([]string{
		"--api-server=" + srv.Listener.Addr().String(),
		"--policy-file=" + policyPath,
		"--cache-file=" + cachePath,
		"--fail-on-manual-edits=true",
		"test",
	}, "example.com"); err != nil {
		t.Fatalf("test after checksum failed: %v", err)
	}
}
