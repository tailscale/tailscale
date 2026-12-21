// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/clientupdate/distsign"
)

func runCLI(t *testing.T, args ...string) error {
	t.Helper()
	cmd := CLI(nil)
	return cmd.ParseAndRun(context.Background(), args)
}

func TestCLIRoundTrip(t *testing.T) {
	t.Run("v1", func(t *testing.T) {
		dir := t.TempDir()
		rootPriv := filepath.Join(dir, "root.priv")
		rootPub := filepath.Join(dir, "root.pub")
		signPriv := filepath.Join(dir, "sign.priv")
		signPub := filepath.Join(dir, "sign.pub")
		keySig := filepath.Join(dir, "distsign.pub.sig")
		pkgPath := filepath.Join(dir, "pkg.tgz")
		pkgSig := filepath.Join(dir, "pkg.tgz.sig")

		if err := runCLI(t, "gen-key", "--root", "--alg=ed25519", "--priv-path", rootPriv, "--pub-path", rootPub); err != nil {
			t.Fatalf("gen-key --root --alg=ed25519: %v", err)
		}
		if err := runCLI(t, "gen-key", "--signing", "--alg=ed25519", "--priv-path", signPriv, "--pub-path", signPub); err != nil {
			t.Fatalf("gen-key --signing: %v", err)
		}
		if err := runCLI(t, "sign-key", "--root-priv-path", rootPriv, "--sign-pub-path", signPub, "--sig-path", keySig); err != nil {
			t.Fatalf("sign-key: %v", err)
		}
		if err := runCLI(t, "verify-key-signature", "--root-pub-path", rootPub, "--sign-pub-path", signPub, "--sig-path", keySig); err != nil {
			t.Fatalf("verify-key-signature: %v", err)
		}

		pkgData := []byte("tailscale v1 release artifact")
		if err := os.WriteFile(pkgPath, pkgData, 0600); err != nil {
			t.Fatal(err)
		}
		signPrivRaw, err := os.ReadFile(signPriv)
		if err != nil {
			t.Fatal(err)
		}
		sk, err := distsign.ParseSigningKey(signPrivRaw)
		if err != nil {
			t.Fatalf("ParseSigningKey: %v", err)
		}
		h := distsign.NewPackageHash()
		h.Write(pkgData)
		sig, err := sk.SignPackageHash(h.Sum(nil), h.Len())
		if err != nil {
			t.Fatalf("SignPackageHash: %v", err)
		}
		if err := os.WriteFile(pkgSig, sig, 0600); err != nil {
			t.Fatal(err)
		}

		if err := runCLI(t, "verify-package-signature", "--sign-pub-path", signPub, "--package-path", pkgPath, "--sig-path", pkgSig); err != nil {
			t.Fatalf("verify-package-signature: %v", err)
		}

		// Tampered package fails verification.
		if err := os.WriteFile(pkgPath, []byte("tampered"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := runCLI(t, "verify-package-signature", "--sign-pub-path", signPub, "--package-path", pkgPath, "--sig-path", pkgSig); err == nil {
			t.Fatal("verify-package-signature succeeded on tampered package")
		}
	})

	t.Run("v2", func(t *testing.T) {
		dir := t.TempDir()
		rootPriv := filepath.Join(dir, "root.v2.priv")
		rootPub := filepath.Join(dir, "root.v2.pub")
		signPriv := filepath.Join(dir, "sign.v2.priv")
		signPub := filepath.Join(dir, "sign.v2.pub")
		keySig := filepath.Join(dir, "distsign.v2.pub.sig2")
		pkgPath := filepath.Join(dir, "pkg.tgz")
		pkgSig := filepath.Join(dir, "pkg.tgz.sig2")

		if err := runCLI(t, "gen-key", "--root", "--priv-path", rootPriv, "--pub-path", rootPub); err != nil {
			t.Fatalf("gen-key --root (default mldsa87): %v", err)
		}
		if err := runCLI(t, "gen-key", "--signing", "--alg=mldsa87", "--priv-path", signPriv, "--pub-path", signPub); err != nil {
			t.Fatalf("gen-key --signing --alg=mldsa87: %v", err)
		}
		if err := runCLI(t, "sign-key", "--root-priv-path", rootPriv, "--sign-pub-path", signPub, "--sig-path", keySig); err != nil {
			t.Fatalf("sign-key: %v", err)
		}
		if err := runCLI(t, "verify-key-signature", "--root-pub-path", rootPub, "--sign-pub-path", signPub, "--sig-path", keySig); err != nil {
			t.Fatalf("verify-key-signature (separate): %v", err)
		}

		// Also verify self-contained distsign.v2.pub bundle (keys + signature).
		signPubBytes, err := os.ReadFile(signPub)
		if err != nil {
			t.Fatal(err)
		}
		keySigBytes, err := os.ReadFile(keySig)
		if err != nil {
			t.Fatal(err)
		}
		combinedBundle := filepath.Join(dir, "distsign.v2.pub")
		if err := os.WriteFile(combinedBundle, append(append([]byte(nil), signPubBytes...), keySigBytes...), 0600); err != nil {
			t.Fatal(err)
		}
		if err := runCLI(t, "verify-key-signature", "--root-pub-path", rootPub, "--sign-pub-path", combinedBundle, "--sig-path="); err != nil {
			t.Fatalf("verify-key-signature (self-contained): %v", err)
		}

		pkgData := []byte("tailscale v2 ML-DSA-87 release artifact")
		if err := os.WriteFile(pkgPath, pkgData, 0600); err != nil {
			t.Fatal(err)
		}
		signPrivRaw, err := os.ReadFile(signPriv)
		if err != nil {
			t.Fatal(err)
		}
		sk, err := distsign.ParseSigningKeyV2(signPrivRaw)
		if err != nil {
			t.Fatalf("ParseSigningKeyV2: %v", err)
		}
		h := distsign.NewPackageHashV2()
		h.Write(pkgData)
		sig, err := sk.SignPackageHash(filepath.Base(pkgPath), h.Sum(nil), h.Len())
		if err != nil {
			t.Fatalf("SignPackageHash: %v", err)
		}
		if err := os.WriteFile(pkgSig, sig, 0600); err != nil {
			t.Fatal(err)
		}

		if err := runCLI(t, "verify-package-signature", "--sign-pub-path", signPub, "--package-path", pkgPath, "--sig-path", pkgSig); err != nil {
			t.Fatalf("verify-package-signature: %v", err)
		}

		// Renamed file fails verification unless --package-name matches the signed name.
		renamedPkgPath := filepath.Join(dir, "other.tgz")
		if err := os.WriteFile(renamedPkgPath, pkgData, 0600); err != nil {
			t.Fatal(err)
		}
		if err := runCLI(t, "verify-package-signature", "--sign-pub-path", signPub, "--package-path", renamedPkgPath, "--sig-path", pkgSig); err == nil {
			t.Fatal("verify-package-signature succeeded with mismatched package basename")
		}
		if err := runCLI(t, "verify-package-signature", "--sign-pub-path", signPub, "--package-path", renamedPkgPath, "--package-name", filepath.Base(pkgPath), "--sig-path", pkgSig); err != nil {
			t.Fatalf("verify-package-signature with explicit --package-name: %v", err)
		}

		// Tampered package fails verification.
		if err := os.WriteFile(pkgPath, []byte("tampered"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := runCLI(t, "verify-package-signature", "--sign-pub-path", signPub, "--package-path", pkgPath, "--sig-path", pkgSig); err == nil {
			t.Fatal("verify-package-signature succeeded on tampered package")
		}
	})
}

func TestGenKeyInvalidAlg(t *testing.T) {
	dir := t.TempDir()
	priv := filepath.Join(dir, "priv.pem")
	pub := filepath.Join(dir, "pub.pem")

	if err := runCLI(t, "gen-key", "--root", "--alg=rsa", "--priv-path", priv, "--pub-path", pub); err == nil {
		t.Fatal("expected error for --root --alg=rsa")
	}
	if err := runCLI(t, "gen-key", "--signing", "--alg=invalid", "--priv-path", priv, "--pub-path", pub); err == nil {
		t.Fatal("expected error for --signing --alg=invalid")
	}
	if _, err := os.Stat(priv); !os.IsNotExist(err) {
		t.Fatalf("private key file should not be created on invalid alg, stat err = %v", err)
	}
}

func TestMismatchedV1V2Errors(t *testing.T) {
	dir := t.TempDir()

	v1RootPriv := filepath.Join(dir, "v1-root.priv")
	v1RootPub := filepath.Join(dir, "v1-root.pub")
	v1SignPriv := filepath.Join(dir, "v1-sign.priv")
	v1SignPub := filepath.Join(dir, "v1-sign.pub")
	v1KeySig := filepath.Join(dir, "v1-keys.sig")

	v2RootPriv := filepath.Join(dir, "v2-root.priv")
	v2RootPub := filepath.Join(dir, "v2-root.pub")
	v2SignPriv := filepath.Join(dir, "v2-sign.priv")
	v2SignPub := filepath.Join(dir, "v2-sign.pub")
	v2KeySig := filepath.Join(dir, "v2-keys.sig2")

	for _, args := range [][]string{
		{"gen-key", "--root", "--alg=ed25519", "--priv-path", v1RootPriv, "--pub-path", v1RootPub},
		{"gen-key", "--signing", "--alg=ed25519", "--priv-path", v1SignPriv, "--pub-path", v1SignPub},
		{"gen-key", "--root", "--alg=mldsa87", "--priv-path", v2RootPriv, "--pub-path", v2RootPub},
		{"gen-key", "--signing", "--alg=mldsa87", "--priv-path", v2SignPriv, "--pub-path", v2SignPub},
		{"sign-key", "--root-priv-path", v1RootPriv, "--sign-pub-path", v1SignPub, "--sig-path", v1KeySig},
		{"sign-key", "--root-priv-path", v2RootPriv, "--sign-pub-path", v2SignPub, "--sig-path", v2KeySig},
	} {
		if err := runCLI(t, args...); err != nil {
			t.Fatalf("setup %v: %v", args, err)
		}
	}

	pkgPath := filepath.Join(dir, "pkg.bin")
	pkgData := []byte("package payload")
	if err := os.WriteFile(pkgPath, pkgData, 0600); err != nil {
		t.Fatal(err)
	}

	v1SignPrivRaw, err := os.ReadFile(v1SignPriv)
	if err != nil {
		t.Fatal(err)
	}
	sk1, err := distsign.ParseSigningKey(v1SignPrivRaw)
	if err != nil {
		t.Fatal(err)
	}
	h1 := distsign.NewPackageHash()
	h1.Write(pkgData)
	sig1, err := sk1.SignPackageHash(h1.Sum(nil), h1.Len())
	if err != nil {
		t.Fatal(err)
	}
	v1PkgSig := filepath.Join(dir, "pkg.sig")
	if err := os.WriteFile(v1PkgSig, sig1, 0600); err != nil {
		t.Fatal(err)
	}

	v2SignPrivRaw, err := os.ReadFile(v2SignPriv)
	if err != nil {
		t.Fatal(err)
	}
	sk2, err := distsign.ParseSigningKeyV2(v2SignPrivRaw)
	if err != nil {
		t.Fatal(err)
	}
	h2 := distsign.NewPackageHashV2()
	h2.Write(pkgData)
	sig2, err := sk2.SignPackageHash(filepath.Base(pkgPath), h2.Sum(nil), h2.Len())
	if err != nil {
		t.Fatal(err)
	}
	v2PkgSig := filepath.Join(dir, "pkg.sig2")
	if err := os.WriteFile(v2PkgSig, sig2, 0600); err != nil {
		t.Fatal(err)
	}

	v1RootPubRaw, err := os.ReadFile(v1RootPub)
	if err != nil {
		t.Fatal(err)
	}
	v2RootPubRaw, err := os.ReadFile(v2RootPub)
	if err != nil {
		t.Fatal(err)
	}
	mixedRoots := filepath.Join(dir, "mixed-roots.pub")
	if err := os.WriteFile(mixedRoots, append(append([]byte(nil), v1RootPubRaw...), v2RootPubRaw...), 0600); err != nil {
		t.Fatal(err)
	}

	badSig := filepath.Join(dir, "bad.sig")
	tests := []struct {
		name string
		args []string
	}{
		{
			name: "sign-key-v1-root-v2-signing",
			args: []string{"sign-key", "--root-priv-path", v1RootPriv, "--sign-pub-path", v2SignPub, "--sig-path", badSig},
		},
		{
			name: "sign-key-v2-root-v1-signing",
			args: []string{"sign-key", "--root-priv-path", v2RootPriv, "--sign-pub-path", v1SignPub, "--sig-path", badSig},
		},
		{
			name: "verify-key-mixed-roots",
			args: []string{"verify-key-signature", "--root-pub-path", mixedRoots, "--sign-pub-path", v2SignPub, "--sig-path", v2KeySig},
		},
		{
			name: "verify-key-v1-root-v2-signing",
			args: []string{"verify-key-signature", "--root-pub-path", v1RootPub, "--sign-pub-path", v2SignPub, "--sig-path", v2KeySig},
		},
		{
			name: "verify-key-v2-root-v1-signing",
			args: []string{"verify-key-signature", "--root-pub-path", v2RootPub, "--sign-pub-path", v1SignPub, "--sig-path", v1KeySig},
		},
		{
			name: "verify-key-v1-root-v2-sig",
			args: []string{"verify-key-signature", "--root-pub-path", v1RootPub, "--sign-pub-path", v1SignPub, "--sig-path", v2KeySig},
		},
		{
			name: "verify-key-v2-root-v1-sig",
			args: []string{"verify-key-signature", "--root-pub-path", v2RootPub, "--sign-pub-path", v2SignPub, "--sig-path", v1KeySig},
		},
		{
			name: "verify-pkg-v1-key-v2-sig",
			args: []string{"verify-package-signature", "--sign-pub-path", v1SignPub, "--package-path", pkgPath, "--sig-path", v2PkgSig},
		},
		{
			name: "verify-pkg-v2-key-v1-sig",
			args: []string{"verify-package-signature", "--sign-pub-path", v2SignPub, "--package-path", pkgPath, "--sig-path", v1PkgSig},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := runCLI(t, tt.args...); err == nil {
				t.Fatalf("expected error for %v, got nil", tt.args)
			}
		})
	}
}
