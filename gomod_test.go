// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailscaleroot

import (
	"os"
	"testing"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"
)

func TestGoMod(t *testing.T) {
	goMod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	f, err := modfile.Parse("go.mod", goMod, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Replace) > 0 {
		t.Errorf("go.mod has %d replace directives; expect zero in this repo", len(f.Replace))
	}
	var foundCrypto bool
	for _, req := range f.Require {
		if req.Mod.Path == "golang.org/x/crypto" {
			foundCrypto = true
			// x/crypto v0.60.0 makes nacl/box.Precompute and Seal panic on
			// low-order Curve25519 points. Keep x/crypto below v0.60.0 until
			// all callers in corp are updated as well.
			if semver.Compare(req.Mod.Version, "v0.60.0") >= 0 {
				t.Errorf("go.mod requires golang.org/x/crypto %s; must remain < v0.60.0 until tailscale/corp#53258 is complete", req.Mod.Version)
			}
		}
	}
	if !foundCrypto {
		t.Error("go.mod does not require golang.org/x/crypto")
	}
}
