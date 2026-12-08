// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package distsign

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/util/httpm"
)

func TestDownloadV2(t *testing.T) {
	srv := newTestServerV2(t)
	c := srv.client(t)

	tests := []struct {
		desc    string
		before  func(*testing.T)
		src     string
		want    []byte
		wantErr bool
	}{
		{
			desc:    "missing-file",
			before:  func(*testing.T) {},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "success",
			before: func(*testing.T) {
				srv.addSigned("hello", []byte("world"))
			},
			src:  "hello",
			want: []byte("world"),
		},
		{
			desc: "success-promoted-across-tracks",
			before: func(*testing.T) {
				// Signature binds canonical basename, so promoting a package
				// from release-candidate/ to stable/ keeps the signature valid.
				data := []byte("promoted-release")
				srv.add("stable/tailscale_1.104.0_amd64.tgz", data)
				srv.add("stable/tailscale_1.104.0_amd64.tgz.sig2", srv.sign[0].sign("tailscale_1.104.0_amd64.tgz", data))
			},
			src:  "stable/tailscale_1.104.0_amd64.tgz",
			want: []byte("promoted-release"),
		},
		{
			desc: "cross-version-substitution-attack",
			before: func(*testing.T) {
				// Attacker serves an older validly-signed release at a newer
				// version's URL along with the older release's valid .sig2.
				oldData := []byte("old-vulnerable-binary")
				oldSig := srv.sign[0].sign("tailscale_1.80.0_amd64.tgz", oldData)
				srv.add("stable/tailscale_1.104.0_amd64.tgz", oldData)
				srv.add("stable/tailscale_1.104.0_amd64.tgz.sig2", oldSig)
			},
			src:     "stable/tailscale_1.104.0_amd64.tgz",
			wantErr: true,
		},
		{
			desc: "no-sig2",
			before: func(*testing.T) {
				srv.add("hello", []byte("world"))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "bad-sig2",
			before: func(*testing.T) {
				srv.add("hello", []byte("world"))
				srv.add("hello.sig2", []byte("potato"))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "untrusted-key",
			before: func(t *testing.T) {
				srv.add("hello", []byte("world"))
				srv.add("hello.sig2", newSigningKeyPairV2(t).sign("hello", []byte("world")))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "signed-with-root-key",
			before: func(t *testing.T) {
				data := []byte("world")
				sum := sha512.Sum512(data)
				msg, err := packageMessageV2("hello", sum[:], int64(len(data)))
				if err != nil {
					t.Fatal(err)
				}
				sig, err := srv.roots[0].k.Sign(rand.Reader, msg, &mldsa.Options{Context: contextV2Pkg})
				if err != nil {
					t.Fatal(err)
				}
				srv.add("hello", data)
				srv.add("hello.sig2", pem.EncodeToMemory(&pem.Block{Type: pemTypeMLDSA87Signature, Bytes: sig}))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "wrong-context-replay-keys-as-pkg",
			before: func(t *testing.T) {
				data := []byte("world")
				sum := sha512.Sum512(data)
				msg, err := packageMessageV2("hello", sum[:], int64(len(data)))
				if err != nil {
					t.Fatal(err)
				}
				sig, err := srv.sign[0].k.Sign(rand.Reader, msg, &mldsa.Options{Context: contextV2Keys})
				if err != nil {
					t.Fatal(err)
				}
				srv.add("hello", data)
				srv.add("hello.sig2", pem.EncodeToMemory(&pem.Block{Type: pemTypeMLDSA87Signature, Bytes: sig}))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "wrong-context-replay-pkg-as-keys",
			before: func(t *testing.T) {
				keys, err := ParseSigningKeyBundleV2(srv.signingPubBundle())
				if err != nil {
					t.Fatal(err)
				}
				msg, err := signingKeyBundleMessageV2(keys)
				if err != nil {
					t.Fatal(err)
				}
				sig, err := srv.roots[0].k.Sign(rand.Reader, msg, &mldsa.Options{Context: contextV2Pkg})
				if err != nil {
					t.Fatal(err)
				}
				sigPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeMLDSA87Signature, Bytes: sig})
				srv.addSigned("hello", []byte("world"))
				srv.add("distsign.v2.pub", bytes.Join([][]byte{srv.signingPubBundle(), sigPEM}, []byte("\n")))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "bad-signing-key-bundle",
			before: func(t *testing.T) {
				srv.addSigned("hello", []byte("world"))
				srv.add("distsign.v2.pub", []byte("potato"))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "unsigned-signing-key-bundle",
			before: func(t *testing.T) {
				srv.addSigned("hello", []byte("world"))
				srv.add("distsign.v2.pub", srv.signingPubBundle())
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "oversized-sig2",
			before: func(t *testing.T) {
				srv.addSigned("hello", []byte("world"))
				oversized := bytes.Repeat([]byte("A"), signatureV2SizeLimit+1)
				srv.add("hello.sig2", oversized)
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "oversized-signing-keys",
			before: func(t *testing.T) {
				srv.addSigned("hello", []byte("world"))
				oversized := bytes.Repeat([]byte("A"), signingKeysSizeLimit+1)
				srv.add("distsign.v2.pub", oversized)
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "http-404-signing-keys",
			before: func(t *testing.T) {
				srv.addSigned("hello", []byte("world"))
				delete(srv.files, "distsign.v2.pub")
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "trailing-slash-path",
			before: func(t *testing.T) {
				srv.addSigned("hello", []byte("world"))
			},
			src:     "stable/hello/",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			srv.reset()
			tt.before(t)

			dst := filepath.Join(t.TempDir(), "downloaded")
			err := c.Download(context.Background(), tt.src, dst)
			if err != nil {
				if !tt.wantErr {
					t.Fatalf("unexpected error from Download(%q): %v", tt.src, err)
				}
				if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
					t.Errorf("dst %q should not exist on error", dst)
				}
				if _, statErr := os.Stat(dst + ".unverified"); !os.IsNotExist(statErr) {
					t.Errorf("unverified file %q was not cleaned up on error", dst+".unverified")
				}
				return
			}
			if tt.wantErr {
				t.Fatalf("Download(%q) succeeded, expected an error", tt.src)
			}
			got, err := os.ReadFile(dst)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(tt.want, got) {
				t.Errorf("Download(%q): got %q, want %q", tt.src, got, tt.want)
			}
		})
	}
}

func TestValidateLocalBinaryV2(t *testing.T) {
	srv := newTestServerV2(t)
	c := srv.client(t)

	tests := []struct {
		desc       string
		before     func(*testing.T)
		src        string
		modifyFile func(*testing.T, string)
		wantErr    bool
	}{
		{
			desc:    "missing-remote-sig",
			before:  func(*testing.T) {},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "missing-local-file",
			before: func(*testing.T) {
				srv.addSigned("hello", []byte("world"))
			},
			src: "hello",
			modifyFile: func(t *testing.T, path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: true,
		},
		{
			desc: "empty-local-file",
			before: func(*testing.T) {
				srv.addSigned("hello", []byte("world"))
			},
			src: "hello",
			modifyFile: func(t *testing.T, path string) {
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: true,
		},
		{
			desc: "success",
			before: func(*testing.T) {
				srv.addSigned("hello", []byte("world"))
			},
			src: "hello",
		},
		{
			desc: "contents-changed",
			before: func(*testing.T) {
				srv.addSigned("hello", []byte("new world"))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "cross-name-sig-substitution",
			before: func(*testing.T) {
				srv.add("hello", []byte("world"))
				srv.add("hello.sig2", srv.sign[0].sign("other-pkg", []byte("world")))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "no-sig2",
			before: func(*testing.T) {
				srv.add("hello", []byte("world"))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "bad-sig2",
			before: func(*testing.T) {
				srv.add("hello", []byte("world"))
				srv.add("hello.sig2", []byte("potato"))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "untrusted-key",
			before: func(t *testing.T) {
				srv.add("hello", []byte("world"))
				srv.add("hello.sig2", newSigningKeyPairV2(t).sign("hello", []byte("world")))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "signed-with-root-key",
			before: func(t *testing.T) {
				data := []byte("world")
				sum := sha512.Sum512(data)
				msg, err := packageMessageV2("hello", sum[:], int64(len(data)))
				if err != nil {
					t.Fatal(err)
				}
				sig, err := srv.roots[0].k.Sign(rand.Reader, msg, &mldsa.Options{Context: contextV2Pkg})
				if err != nil {
					t.Fatal(err)
				}
				srv.add("hello", data)
				srv.add("hello.sig2", pem.EncodeToMemory(&pem.Block{Type: pemTypeMLDSA87Signature, Bytes: sig}))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "wrong-context-replay",
			before: func(t *testing.T) {
				data := []byte("world")
				sum := sha512.Sum512(data)
				msg, err := packageMessageV2("hello", sum[:], int64(len(data)))
				if err != nil {
					t.Fatal(err)
				}
				sig, err := srv.sign[0].k.Sign(rand.Reader, msg, &mldsa.Options{Context: contextV2Keys})
				if err != nil {
					t.Fatal(err)
				}
				srv.add("hello", data)
				srv.add("hello.sig2", pem.EncodeToMemory(&pem.Block{Type: pemTypeMLDSA87Signature, Bytes: sig}))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "bad-signing-key-bundle",
			before: func(t *testing.T) {
				srv.addSigned("hello", []byte("world"))
				srv.add("distsign.v2.pub", []byte("potato"))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "oversized-sig2",
			before: func(t *testing.T) {
				srv.addSigned("hello", []byte("world"))
				srv.add("hello.sig2", bytes.Repeat([]byte("A"), signatureV2SizeLimit+1))
			},
			src:     "hello",
			wantErr: true,
		},
		{
			desc: "http-404",
			before: func(t *testing.T) {
				srv.addSigned("hello", []byte("world"))
				delete(srv.files, "distsign.v2.pub")
			},
			src:     "hello",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			srv.reset()

			want := []byte("world")
			srv.addSigned("hello", want)
			dst := filepath.Join(t.TempDir(), tt.src)
			if err := c.Download(context.Background(), tt.src, dst); err != nil {
				t.Fatalf("unexpected error from Download(%q): %v", tt.src, err)
			}

			srv.reset()
			tt.before(t)
			if tt.modifyFile != nil {
				tt.modifyFile(t, dst)
			}

			err := c.ValidateLocalBinary(tt.src, dst)
			if err != nil {
				if tt.wantErr {
					return
				}
				t.Fatalf("unexpected error from ValidateLocalBinary(%q): %v", tt.src, err)
			}
			if tt.wantErr {
				t.Fatalf("ValidateLocalBinary(%q) succeeded, expected an error", tt.src)
			}
		})
	}
}

func TestNoFallbackToV1(t *testing.T) {
	v1Srv := newTestServer(t)
	v1Srv.addSigned("hello", []byte("world"))

	r2 := newRootKeyPairV2(t)
	rootsV2, err := ParseRootKeyBundleV2(r2.pubRaw)
	if err != nil {
		t.Fatal(err)
	}

	checkNoFallback := func(t *testing.T, c *Client) {
		t.Helper()
		dst := filepath.Join(t.TempDir(), "hello")
		if err := c.Download(context.Background(), "hello", dst); err == nil {
			t.Fatal("Download succeeded on v1-only server with v2 roots configured; expected failure with no v1 fallback")
		}
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Errorf("dst %q should not exist after failed Download", dst)
		}
		if _, err := os.Stat(dst + ".unverified"); !os.IsNotExist(err) {
			t.Errorf("unverified file %q should not exist after failed Download", dst+".unverified")
		}

		localFile := filepath.Join(t.TempDir(), "hello-local")
		if err := os.WriteFile(localFile, []byte("world"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := c.ValidateLocalBinary("hello", localFile); err == nil {
			t.Fatal("ValidateLocalBinary succeeded on v1-only server with v2 roots configured; expected failure with no v1 fallback")
		}
	}

	t.Run("v2-roots-only", func(t *testing.T) {
		c, err := NewClientWithRootsV2(t.Logf, v1Srv.srv.URL, rootsV2)
		if err != nil {
			t.Fatal(err)
		}
		checkNoFallback(t, c)
	})

	t.Run("dual-roots-v1-and-v2", func(t *testing.T) {
		// Construct a Client with both valid v1 roots for v1Srv and v2 roots
		// populated, matching NewClient once v2 roots are embedded.
		c := v1Srv.client(t)
		c.rootsV2 = rootsV2
		checkNoFallback(t, c)
	})
}

func TestDownloadV2CancelFetchV2(t *testing.T) {
	for _, cancelPath := range []string{"/distsign.v2.pub", "/hello.sig2"} {
		t.Run(strings.TrimPrefix(cancelPath, "/"), func(t *testing.T) {
			srv := newTestServerV2(t)
			srv.addSigned("hello", []byte("world"))

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var fetchEntered atomic.Bool
			cancelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == cancelPath {
					fetchEntered.Store(true)
					cancel()
					select {
					case <-r.Context().Done():
					case <-time.After(5 * time.Second):
						t.Error("timed out waiting for canceled fetchV2 request")
					}
					return
				}
				srv.ServeHTTP(w, r)
			}))
			defer cancelSrv.Close()

			var rootPubs []PublicKeyV2
			for _, r := range srv.roots {
				rootPubs = append(rootPubs, mustParseRootsV2(t, r.pubRaw)...)
			}
			c, err := NewClientWithRootsV2(t.Logf, cancelSrv.URL, rootPubs)
			if err != nil {
				t.Fatal(err)
			}

			dst := filepath.Join(t.TempDir(), "hello")
			err = c.Download(ctx, "hello", dst)
			if !fetchEntered.Load() {
				t.Fatalf("handler for %s was never reached", cancelPath)
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Download error = %v, want context.Canceled", err)
			}
			if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
				t.Errorf("dst %q should not exist after canceled Download", dst)
			}
			if _, statErr := os.Stat(dst + ".unverified"); !os.IsNotExist(statErr) {
				t.Errorf("unverified file %q should not exist after canceled Download", dst+".unverified")
			}
		})
	}
}

func TestDownloadWithHashTransportLimits(t *testing.T) {
	t.Run("redirect-loop-capped", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			http.Redirect(w, r, "/loop", http.StatusFound)
		}))
		defer srv.Close()

		r2 := newRootKeyPairV2(t)
		c, err := NewClientWithRootsV2(t.Logf, srv.URL, mustParseRootsV2(t, r2.pubRaw))
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(t.TempDir(), "out")
		_, _, err = c.downloadWithHash(context.Background(), srv.URL+"/loop", dst, 1024, NewPackageHashV2())
		if err == nil {
			t.Fatal("expected redirect error, got nil")
		}
		if got := hits.Load(); got > 11 {
			t.Errorf("followed %d redirects, want <= 11", got)
		}
	})

	t.Run("head-content-length-exceeds-limit", func(t *testing.T) {
		var getCalled atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == httpm.GET {
				getCalled.Store(true)
			}
			w.Header().Set("Content-Length", "2048")
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		r2 := newRootKeyPairV2(t)
		c, err := NewClientWithRootsV2(t.Logf, srv.URL, mustParseRootsV2(t, r2.pubRaw))
		if err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(t.TempDir(), "out")
		_, _, err = c.downloadWithHash(context.Background(), srv.URL+"/big", dst, 1024, NewPackageHashV2())
		if err == nil {
			t.Fatal("expected Content-Length limit error, got nil")
		}
		if getCalled.Load() {
			t.Error("GET was issued despite HEAD Content-Length exceeding limit")
		}
		if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
			t.Errorf("dst %q should not be created when HEAD exceeds limit", dst)
		}
	})
}

func TestRotateRootV2(t *testing.T) {
	srv := newTestServerV2(t)
	c1 := srv.client(t)
	ctx := context.Background()

	srv.addSigned("hello", []byte("world"))
	if err := c1.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed on a fresh server: %v", err)
	}

	// Remove first root and replace it with a new key.
	srv.roots = append(srv.roots[1:], newRootKeyPairV2(t))

	// Old client can still download because it still trusts the old root key.
	if err := c1.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed after root rotation on old client: %v", err)
	}
	// New client fails because distsign.v2.pub is signed by the revoked root.
	c2 := srv.client(t)
	if err := c2.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err == nil {
		t.Fatalf("Download succeeded on new client, but signing key is signed with revoked root key")
	}

	// Build a dual-root self-contained distsign.v2.pub (keys followed by 2 root
	// signatures) and verify that both an old-only client and a new-only client
	// succeed in a single atomic fetch.
	oldRoot := newRootKeyPairV2(t)
	newRoot := srv.roots[len(srv.roots)-1]
	cOldOnly, err := NewClientWithRootsV2(t.Logf, srv.srv.URL, mustParseRootsV2(t, oldRoot.pubRaw))
	if err != nil {
		t.Fatal(err)
	}
	cNewOnly, err := NewClientWithRootsV2(t.Logf, srv.srv.URL, mustParseRootsV2(t, newRoot.pubRaw))
	if err != nil {
		t.Fatal(err)
	}
	pubBundle := srv.signingPubBundle()
	dualSignedBundle := bytes.Join([][]byte{pubBundle, oldRoot.sign(pubBundle), newRoot.sign(pubBundle)}, []byte("\n"))
	srv.add("distsign.v2.pub", dualSignedBundle)

	if err := cOldOnly.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed on old-only client with dual-root distsign.v2.pub: %v", err)
	}
	if err := cNewOnly.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed on new-only client with dual-root distsign.v2.pub: %v", err)
	}

	// Re-sign signing key with srv.roots[0] (trusted by both c1 and c2).
	srv.resignSigningKeys()
	if err := c1.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed after root rotation on old client with re-signed signing key: %v", err)
	}
	if err := c2.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed after root rotation on new client with re-signed signing key: %v", err)
	}
}

func TestRotateSigningV2(t *testing.T) {
	srv := newTestServerV2(t)
	c := srv.client(t)
	ctx := context.Background()

	srv.addSigned("hello", []byte("world"))
	if err := c.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed on a fresh server: %v", err)
	}

	// Add a new signing key locally without publishing it yet.
	srv.sign = append(srv.sign, newSigningKeyPairV2(t))
	if err := c.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed after new signing key added but before publishing it: %v", err)
	}

	// Publish bundle with both signing keys.
	srv.resignSigningKeys()
	if err := c.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed after new signing key was published: %v", err)
	}

	// Re-sign the file with the new signing key.
	srv.add("hello.sig2", srv.sign[1].sign("hello", []byte("world")))
	if err := c.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed after re-signing with new signing key: %v", err)
	}

	// Drop the old signing key.
	srv.sign = srv.sign[1:]
	srv.resignSigningKeys()
	if err := c.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed after removing old signing key: %v", err)
	}

	// Add another key and sign the file with it before publishing.
	srv.sign = append(srv.sign, newSigningKeyPairV2(t))
	srv.add("hello.sig2", srv.sign[1].sign("hello", []byte("world")))
	if err := c.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err == nil {
		t.Fatalf("Download succeeded when signed with a not-yet-published signing key")
	}
	// Publish the new signing key.
	srv.resignSigningKeys()
	if err := c.Download(ctx, "hello", filepath.Join(t.TempDir(), "hello")); err != nil {
		t.Fatalf("Download failed after publishing new signing key: %v", err)
	}
}

func TestStrictPEMAndBundleValidationV2(t *testing.T) {
	unknownKeyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "SLH-DSA-SHA2-256F SIGNING PUBLIC KEY",
		Bytes: []byte("future-public-key-bytes"),
	})
	unknownSigPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "SLH-DSA-SHA2-256F SIGNATURE",
		Bytes: []byte("future-signature-bytes"),
	})

	_, rootPub, err := GenerateRootKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	rootPriv, rootPub2, err := GenerateRootKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	rk, err := ParseRootKeyV2(rootPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, signPub, err := GenerateSigningKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	signPriv, signPub2, err := GenerateSigningKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := ParseSigningKeyV2(signPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, v1RootPub, err := GenerateRootKey()
	if err != nil {
		t.Fatal(err)
	}
	_, v1SignPub, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}

	roots := mustParseRootsV2(t, rootPub2)
	signKeys := mustParseSigningV2(t, signPub2)
	validKeySig, err := rk.SignSigningKeys(signPub2)
	if err != nil {
		t.Fatal(err)
	}
	validSignedBundle := bytes.Join([][]byte{signPub2, validKeySig}, []byte("\n"))
	data := []byte("hello")
	sum := sha512.Sum512(data)
	validPkgSig, err := sk.SignPackageHash("hello", sum[:], int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("unrecognized-pem-blocks-rejected", func(t *testing.T) {
		if _, err := ParseSigningKeyBundleV2(bytes.Join([][]byte{unknownKeyPEM, signPub2}, []byte("\n"))); err == nil {
			t.Error("ParseSigningKeyBundleV2 accepted unknown PEM block type")
		}
		if _, err := ParseRootKeyBundleV2(bytes.Join([][]byte{unknownKeyPEM, rootPub}, []byte("\n"))); err == nil {
			t.Error("ParseRootKeyBundleV2 accepted unknown PEM block type")
		}
		if VerifySigningKeysV2(roots, signPub2, bytes.Join([][]byte{unknownSigPEM, validKeySig}, []byte("\n"))) {
			t.Error("VerifySigningKeysV2 accepted unknown PEM block type")
		}
		if _, err := VerifySignedSigningKeyBundleV2(roots, bytes.Join([][]byte{signPub2, unknownSigPEM, validKeySig}, []byte("\n"))); err == nil {
			t.Error("VerifySignedSigningKeyBundleV2 accepted unknown PEM block type")
		}
		if VerifyPackageHashV2(signKeys, "hello", sum[:], int64(len(data)), bytes.Join([][]byte{unknownSigPEM, validPkgSig}, []byte("\n"))) {
			t.Error("VerifyPackageHashV2 accepted unknown PEM block type")
		}
	})

	t.Run("wrong-role-pem-blocks-fail", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			data []byte
		}{
			{"root-pub-in-signing", rootPub},
			{"root-priv-in-signing", rootPriv},
			{"signing-priv-in-signing", signPriv},
			{"v1-signing-pub-in-signing", v1SignPub},
			{"v1-root-pub-in-signing", v1RootPub},
			{"mldsa-sig-in-signing", validKeySig},
			{"unknown-in-signing", unknownSigPEM},
		} {
			if _, err := ParseSigningKeyBundleV2(tc.data); err == nil {
				t.Errorf("%s: ParseSigningKeyBundleV2 succeeded, want error", tc.name)
			}
		}

		for _, tc := range []struct {
			name  string
			extra []byte
		}{
			{"root-pub", rootPub},
			{"mldsa-sig", validKeySig},
		} {
			mixedBad := bytes.Join([][]byte{signPub, tc.extra}, []byte("\n"))
			if _, err := ParseSigningKeyBundleV2(mixedBad); err == nil {
				t.Errorf("ParseSigningKeyBundleV2 succeeded with %s mixed into signing bundle", tc.name)
			}
		}

		for _, tc := range []struct {
			name string
			data []byte
		}{
			{"signing-pub-in-root", signPub},
			{"root-priv-in-root", rootPriv},
			{"signing-priv-in-root", signPriv},
			{"v1-root-pub-in-root", v1RootPub},
			{"v1-signing-pub-in-root", v1SignPub},
			{"mldsa-sig-in-root", validKeySig},
		} {
			if _, err := ParseRootKeyBundleV2(tc.data); err == nil {
				t.Errorf("%s: ParseRootKeyBundleV2 succeeded, want error", tc.name)
			}
		}

		if VerifySigningKeysV2(roots, signPub2, bytes.Join([][]byte{validKeySig, signPub}, []byte("\n"))) {
			t.Error("VerifySigningKeysV2 succeeded with signing pubkey mixed into signature bundle")
		}
		if VerifyPackageHashV2(signKeys, "hello", sum[:], int64(len(data)), bytes.Join([][]byte{validPkgSig, signPub}, []byte("\n"))) {
			t.Error("VerifyPackageHashV2 succeeded with signing pubkey mixed into signature bundle")
		}
	})

	t.Run("signed-bundle-ordering-and-tampering", func(t *testing.T) {
		if _, err := VerifySignedSigningKeyBundleV2(roots, validSignedBundle); err != nil {
			t.Fatalf("valid signed bundle failed: %v", err)
		}
		// Key appearing after signature must fail.
		reordered := bytes.Join([][]byte{validKeySig, signPub2}, []byte("\n"))
		if _, err := VerifySignedSigningKeyBundleV2(roots, reordered); err == nil {
			t.Error("VerifySignedSigningKeyBundleV2 accepted signing key after signature")
		}
		interleaved := bytes.Join([][]byte{signPub2, validKeySig, signPub}, []byte("\n"))
		if _, err := VerifySignedSigningKeyBundleV2(roots, interleaved); err == nil {
			t.Error("VerifySignedSigningKeyBundleV2 accepted interleaved key/sig/key")
		}
		// Adding an extra signing key without re-signing must fail.
		addedKey := bytes.Join([][]byte{signPub2, signPub, validKeySig}, []byte("\n"))
		if _, err := VerifySignedSigningKeyBundleV2(roots, addedKey); err == nil {
			t.Error("VerifySignedSigningKeyBundleV2 accepted extra unsigned key")
		}
		// Reordering keys in a multi-key signed bundle must fail.
		twoKeys := bytes.Join([][]byte{signPub, signPub2}, []byte("\n"))
		twoKeysSig, err := rk.SignSigningKeys(twoKeys)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifySignedSigningKeyBundleV2(roots, bytes.Join([][]byte{twoKeys, twoKeysSig}, []byte("\n"))); err != nil {
			t.Fatalf("valid 2-key signed bundle failed: %v", err)
		}
		swappedKeys := bytes.Join([][]byte{signPub2, signPub, twoKeysSig}, []byte("\n"))
		if _, err := VerifySignedSigningKeyBundleV2(roots, swappedKeys); err == nil {
			t.Error("VerifySignedSigningKeyBundleV2 accepted swapped key order")
		}
	})

	t.Run("non-pem-garbage-and-headers-rejected", func(t *testing.T) {
		badCases := []struct {
			name  string
			wrap  func([]byte) []byte
			extra bool
		}{
			{"leading-garbage", func(b []byte) []byte { return append([]byte("leading garbage\n"), b...) }, false},
			{"trailing-garbage", func(b []byte) []byte { return append(append([]byte(nil), b...), []byte("trailing")...) }, false},
			{"mangled-prefix-different-type", func(b []byte) []byte { return append([]byte("-----BEGIN BOGUS-----\nnot-ended\n"), b...) }, false},
			{"mangled-prefix-same-type-sig", func(b []byte) []byte { return append([]byte("-----BEGIN ML-DSA-87 SIGNATURE-----\njunk\n"), b...) }, false},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := ParseSigningKeyBundleV2(tc.wrap(signPub2)); err == nil {
					t.Errorf("ParseSigningKeyBundleV2 accepted %s", tc.name)
				}
				if _, err := ParseRootKeyBundleV2(tc.wrap(rootPub)); err == nil {
					t.Errorf("ParseRootKeyBundleV2 accepted %s", tc.name)
				}
				if VerifySigningKeysV2(roots, signPub2, tc.wrap(validKeySig)) {
					t.Errorf("VerifySigningKeysV2 accepted %s", tc.name)
				}
				if _, err := VerifySignedSigningKeyBundleV2(roots, tc.wrap(validSignedBundle)); err == nil {
					t.Errorf("VerifySignedSigningKeyBundleV2 accepted %s", tc.name)
				}
				if VerifyPackageHashV2(signKeys, "hello", sum[:], int64(len(data)), tc.wrap(validPkgSig)) {
					t.Errorf("VerifyPackageHashV2 accepted %s", tc.name)
				}
			})
		}

		// Inter-block garbage between valid PEM blocks.
		interBlock := bytes.Join([][]byte{signPub2, []byte("inter-block garbage"), validKeySig}, []byte("\n"))
		if _, err := VerifySignedSigningKeyBundleV2(roots, interBlock); err == nil {
			t.Error("VerifySignedSigningKeyBundleV2 accepted inter-block garbage")
		}

		// PEM headers rejected.
		b, _ := pem.Decode(validPkgSig)
		b.Headers = map[string]string{"Comment": "untrusted"}
		withHeader := pem.EncodeToMemory(b)
		if VerifyPackageHashV2(signKeys, "hello", sum[:], int64(len(data)), withHeader) {
			t.Error("VerifyPackageHashV2 accepted PEM block with headers")
		}

		// Malformed-length ML-DSA-87 SIGNATURE rejected even alongside a valid signature.
		shortSig := pem.EncodeToMemory(&pem.Block{Type: pemTypeMLDSA87Signature, Bytes: []byte("short")})
		if VerifyPackageHashV2(signKeys, "hello", sum[:], int64(len(data)), bytes.Join([][]byte{shortSig, validPkgSig}, []byte("\n"))) {
			t.Error("VerifyPackageHashV2 accepted malformed-length signature alongside valid signature")
		}
	})

	t.Run("max-key-and-sig-caps", func(t *testing.T) {
		var tooManyKeys [][]byte
		for range maxSigningKeysV2 + 1 {
			tooManyKeys = append(tooManyKeys, signPub2)
		}
		if _, err := ParseSigningKeyBundleV2(bytes.Join(tooManyKeys, []byte("\n"))); err == nil {
			t.Error("ParseSigningKeyBundleV2 accepted > maxSigningKeysV2 keys")
		}

		var tooManySigs [][]byte
		for range maxSignaturesV2 + 1 {
			tooManySigs = append(tooManySigs, validPkgSig)
		}
		if VerifyPackageHashV2(signKeys, "hello", sum[:], int64(len(data)), bytes.Join(tooManySigs, []byte("\n"))) {
			t.Error("VerifyPackageHashV2 accepted > maxSignaturesV2 signatures")
		}
	})
}

func TestParseRootKeyV2(t *testing.T) {
	validPriv, validPub, err := GenerateRootKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	signPriv, _, err := GenerateSigningKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	v1RootPriv, _, err := GenerateRootKey()
	if err != nil {
		t.Fatal(err)
	}
	bWithHdr, _ := pem.Decode(validPriv)
	bWithHdr.Headers = map[string]string{"Comment": "extra"}

	tests := []struct {
		desc    string
		data    []byte
		wantErr bool
	}{
		{desc: "valid", data: validPriv},
		{desc: "valid-trailing-whitespace", data: append(append([]byte(nil), validPriv...), []byte(" \n\t\n")...)},
		{desc: "signing-key", data: signPriv, wantErr: true},
		{desc: "v1-root-key", data: v1RootPriv, wantErr: true},
		{desc: "public-key", data: validPub, wantErr: true},
		{desc: "nil", data: nil, wantErr: true},
		{desc: "invalid-PEM-tag", data: bytes.ReplaceAll(validPriv, []byte("ROOT "), nil), wantErr: true},
		{desc: "not-PEM", data: []byte("s3cr3t"), wantErr: true},
		{desc: "bad-seed-length", data: pem.EncodeToMemory(&pem.Block{Type: pemTypeMLDSA87RootPrivate, Bytes: []byte("short")}), wantErr: true},
		{desc: "trailing-second-pem-block", data: append(append([]byte(nil), validPriv...), validPriv...), wantErr: true},
		{desc: "trailing-garbage", data: append(append([]byte(nil), validPriv...), []byte("trailing")...), wantErr: true},
		{desc: "leading-garbage", data: append([]byte("leading\n"), validPriv...), wantErr: true},
		{desc: "pem-headers", data: pem.EncodeToMemory(bWithHdr), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			r, err := ParseRootKeyV2(tt.data)
			if err != nil {
				if tt.wantErr {
					return
				}
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr {
				t.Fatal("expected non-nil error")
			}
			if r == nil {
				t.Error("got nil error and nil RootKeyV2")
			}
		})
	}
}

func TestParseSigningKeyV2(t *testing.T) {
	validPriv, validPub, err := GenerateSigningKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	rootPriv, _, err := GenerateRootKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	v1SignPriv, _, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	bWithHdr, _ := pem.Decode(validPriv)
	bWithHdr.Headers = map[string]string{"Comment": "extra"}

	tests := []struct {
		desc    string
		data    []byte
		wantErr bool
	}{
		{desc: "valid", data: validPriv},
		{desc: "valid-trailing-whitespace", data: append(append([]byte(nil), validPriv...), []byte(" \n\t\n")...)},
		{desc: "root-key", data: rootPriv, wantErr: true},
		{desc: "v1-signing-key", data: v1SignPriv, wantErr: true},
		{desc: "public-key", data: validPub, wantErr: true},
		{desc: "nil", data: nil, wantErr: true},
		{desc: "invalid-PEM-tag", data: bytes.ReplaceAll(validPriv, []byte("SIGNING "), nil), wantErr: true},
		{desc: "not-PEM", data: []byte("s3cr3t"), wantErr: true},
		{desc: "bad-seed-length", data: pem.EncodeToMemory(&pem.Block{Type: pemTypeMLDSA87SigningPrivate, Bytes: []byte("short")}), wantErr: true},
		{desc: "trailing-second-pem-block", data: append(append([]byte(nil), validPriv...), validPriv...), wantErr: true},
		{desc: "trailing-garbage", data: append(append([]byte(nil), validPriv...), []byte("trailing")...), wantErr: true},
		{desc: "leading-garbage", data: append([]byte("leading\n"), validPriv...), wantErr: true},
		{desc: "pem-headers", data: pem.EncodeToMemory(bWithHdr), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			s, err := ParseSigningKeyV2(tt.data)
			if err != nil {
				if tt.wantErr {
					return
				}
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr {
				t.Fatal("expected non-nil error")
			}
			if s == nil {
				t.Error("got nil error and nil SigningKeyV2")
			}
		})
	}
}

func TestV2HelpersAndEdgeCases(t *testing.T) {
	if _, err := NewClientWithRootsV2(nil, "https://example.com", nil); err == nil {
		t.Error("NewClientWithRootsV2 succeeded with empty roots")
	}
	if _, err := NewClientWithRootsV2(nil, "https://example.com", []PublicKeyV2{{}}); err == nil {
		t.Error("NewClientWithRootsV2 succeeded with zero-value PublicKeyV2")
	}

	priv, pub, err := GenerateSigningKeyV2()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := ParseSigningKeyV2(priv)
	if err != nil {
		t.Fatal(err)
	}
	keys := mustParseSigningV2(t, pub)

	h := NewPackageHashV2()
	h.Write([]byte("abc"))
	if h.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", h.Len())
	}
	sum := h.Sum(nil)
	if len(sum) != sha512.Size {
		t.Fatalf("hash length = %d, want %d", len(sum), sha512.Size)
	}
	h.Reset()
	if h.Len() != 0 {
		t.Fatalf("Len() after Reset = %d, want 0", h.Len())
	}

	for _, badName := range []string{"", ".", "..", "a/b", `a\b`, "bad\x00name", "bad\nname", strings.Repeat("x", maxPackageNameLen+1)} {
		if _, err := sk.SignPackageHash(badName, sum, 3); err == nil {
			t.Errorf("SignPackageHash succeeded with invalid name %q", badName)
		}
	}
	if _, err := sk.SignPackageHash("pkg.tgz", sum, 0); err == nil {
		t.Error("SignPackageHash succeeded with length 0")
	}
	if _, err := sk.SignPackageHash("pkg.tgz", sum[:32], 3); err == nil {
		t.Error("SignPackageHash succeeded with short hash")
	}
	sig, err := sk.SignPackageHash("pkg.tgz", sum, 3)
	if err != nil {
		t.Fatal(err)
	}
	if VerifyPackageHashV2(keys, "pkg.tgz", sum, 0, sig) {
		t.Error("VerifyPackageHashV2 succeeded with length 0")
	}
	if VerifyPackageHashV2(keys, "pkg.tgz", sum[:32], 3, sig) {
		t.Error("VerifyPackageHashV2 succeeded with short hash")
	}
	if VerifyPackageHashV2(keys, "other.tgz", sum, 3, sig) {
		t.Error("VerifyPackageHashV2 succeeded with mismatched package name")
	}
	if !VerifyPackageHashV2(keys, "pkg.tgz", sum, 3, sig) {
		t.Error("VerifyPackageHashV2 failed for valid signature")
	}
}

type testServerV2 struct {
	roots []rootKeyPairV2
	sign  []signingKeyPairV2
	files map[string][]byte
	srv   *httptest.Server
}

func newTestServerV2(t *testing.T) *testServerV2 {
	var roots []rootKeyPairV2
	for range 3 {
		roots = append(roots, newRootKeyPairV2(t))
	}
	ts := &testServerV2{
		roots: roots,
		sign:  []signingKeyPairV2{newSigningKeyPairV2(t)},
	}
	ts.reset()
	ts.srv = httptest.NewServer(ts)
	t.Cleanup(ts.srv.Close)
	return ts
}

func (s *testServerV2) client(t *testing.T) *Client {
	var rootPubs []PublicKeyV2
	for _, r := range s.roots {
		rootPubs = append(rootPubs, mustParseRootsV2(t, r.pubRaw)...)
	}
	c, err := NewClientWithRootsV2(t.Logf, s.srv.URL, rootPubs)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (s *testServerV2) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/")
	data, ok := s.files[p]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Write(data)
}

func (s *testServerV2) addSigned(urlPath string, data []byte) {
	s.files[urlPath] = data
	s.files[urlPath+".sig2"] = s.sign[0].sign(path.Base(urlPath), data)
}

func (s *testServerV2) add(name string, data []byte) {
	s.files[name] = data
}

func (s *testServerV2) reset() {
	s.files = make(map[string][]byte)
	s.resignSigningKeys()
}

func (s *testServerV2) signingPubBundle() []byte {
	var pubs [][]byte
	for _, k := range s.sign {
		pubs = append(pubs, k.pubRaw)
	}
	return bytes.Join(pubs, []byte("\n"))
}

func (s *testServerV2) resignSigningKeys() {
	bundle := s.signingPubBundle()
	sig := s.roots[0].sign(bundle)
	s.files["distsign.v2.pub"] = bytes.Join([][]byte{bundle, sig}, []byte("\n"))
}

type rootKeyPairV2 struct {
	*RootKeyV2
	keyPair
}

func newRootKeyPairV2(t *testing.T) rootKeyPairV2 {
	privRaw, pubRaw, err := GenerateRootKeyV2()
	if err != nil {
		t.Fatalf("GenerateRootKeyV2: %v", err)
	}
	rk, err := ParseRootKeyV2(privRaw)
	if err != nil {
		t.Fatalf("ParseRootKeyV2: %v", err)
	}
	return rootKeyPairV2{
		RootKeyV2: rk,
		keyPair: keyPair{
			privRaw: privRaw,
			pubRaw:  pubRaw,
		},
	}
}

func (r rootKeyPairV2) sign(bundle []byte) []byte {
	sig, err := r.SignSigningKeys(bundle)
	if err != nil {
		panic(err)
	}
	return sig
}

type signingKeyPairV2 struct {
	*SigningKeyV2
	keyPair
}

func newSigningKeyPairV2(t *testing.T) signingKeyPairV2 {
	privRaw, pubRaw, err := GenerateSigningKeyV2()
	if err != nil {
		t.Fatalf("GenerateSigningKeyV2: %v", err)
	}
	sk, err := ParseSigningKeyV2(privRaw)
	if err != nil {
		t.Fatalf("ParseSigningKeyV2: %v", err)
	}
	return signingKeyPairV2{
		SigningKeyV2: sk,
		keyPair: keyPair{
			privRaw: privRaw,
			pubRaw:  pubRaw,
		},
	}
}

func (s signingKeyPairV2) sign(pkgName string, blob []byte) []byte {
	hash := sha512.Sum512(blob)
	sig, err := s.SignPackageHash(pkgName, hash[:], int64(len(blob)))
	if err != nil {
		panic(err)
	}
	return sig
}

func mustParseRootsV2(t *testing.T, pemData []byte) []PublicKeyV2 {
	t.Helper()
	keys, err := ParseRootKeyBundleV2(pemData)
	if err != nil {
		t.Fatalf("ParseRootKeyBundleV2: %v", err)
	}
	return keys
}

func mustParseSigningV2(t *testing.T, pemData []byte) []PublicKeyV2 {
	t.Helper()
	keys, err := ParseSigningKeyBundleV2(pemData)
	if err != nil {
		t.Fatalf("ParseSigningKeyBundleV2: %v", err)
	}
	return keys
}

func TestDecodePEMBlocksStrictRejectsSmuggledBlocks(t *testing.T) {
	rk := newRootKeyPairV2(t)
	sk := newSigningKeyPairV2(t)
	validBundle, err := rk.SignSigningKeys(sk.pubRaw)
	if err != nil {
		t.Fatalf("SignSigningKeys: %v", err)
	}

	smuggled := append([]byte("-----BEGIN "+pemTypeMLDSA87SigningPublic+"-----\n!!!not-base64!!!\n-----END "+pemTypeMLDSA87SigningPublic+"-----\nARBITRARY INTER-BLOCK GARBAGE\n"), validBundle...)
	if _, err := decodePEMBlocksStrict(smuggled); err == nil {
		t.Fatal("decodePEMBlocksStrict accepted malformed leading block + inter-block garbage")
	}
	if _, err := VerifySignedSigningKeyBundleV2(mustParseRootsV2(t, rk.pubRaw), smuggled); err == nil {
		t.Fatal("VerifySignedSigningKeyBundleV2 accepted smuggled bundle")
	}

	trailingOnEnd := append([]byte("-----BEGIN "+pemTypeMLDSA87SigningPublic+"-----\nAAAA\n-----END "+pemTypeMLDSA87SigningPublic+"-----trailing\n"), sk.pubRaw...)
	if _, err := decodePEMBlocksStrict(trailingOnEnd); err == nil {
		t.Fatal("decodePEMBlocksStrict accepted trailing text on END line")
	}

	nestedBegin := append([]byte("-----BEGIN "+pemTypeMLDSA87SigningPublic+"-----\n"), sk.pubRaw...)
	if _, err := decodePEMBlocksStrict(nestedBegin); err == nil {
		t.Fatal("decodePEMBlocksStrict accepted duplicate BEGIN header line")
	}
}
