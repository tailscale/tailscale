// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"strings"
	"testing"

	"tailscale.com/feature"
	"tailscale.com/feature/buildfeatures"
)

func TestFreeBSDEncryptState(t *testing.T) {
	saved := args.statepath
	t.Cleanup(func() { args.statepath = saved })
	args.statepath = "/tmp/test.state"

	if !buildfeatures.HasTPM {
		if feature.TPMAvailable() || canEncryptState() == nil {
			t.Fatal("TPM encryption available in omitted build")
		}
		return
	}
	available := false
	t.Cleanup(feature.HookTPMAvailable.SetForTest(func() bool { return available }))
	if err := canEncryptState(); err == nil || !strings.Contains(err.Error(), "TPM is not accessible") {
		t.Fatalf("missing TPM returned %v", err)
	}
	available = true
	if err := canEncryptState(); err != nil {
		t.Fatalf("local state with TPM: %v", err)
	}
	args.statepath = "mem:"
	if err := canEncryptState(); err == nil || !strings.Contains(err.Error(), "local file path") {
		t.Fatalf("non-file state returned %v", err)
	}
	if canUseHardwareAttestation() == nil {
		t.Fatal("unexpected hardware attestation support")
	}
}
