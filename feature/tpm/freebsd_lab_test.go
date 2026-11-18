// SPDX-License-Identifier: BSD-2-Clause
//go:build freebsd && tpm_lab && !ts_omit_tpm

package tpm

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/feature"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store"
)

func TestFreeBSDLabOpenFailures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tpm0")
	check := func() error {
		t.Helper()
		conn, err := openFreeBSDTPM(path)
		if err == nil {
			conn.Close()
			t.Fatal("opened invalid TPM path")
		}
		if !freeBSDConnectionMu.TryLock() {
			t.Fatal("failed open left the connection lock held")
		}
		freeBSDConnectionMu.Unlock()
		return err
	}
	if err := check(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing path returned %v", err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(); !strings.Contains(err.Error(), "not a character device") {
		t.Fatalf("regular file returned %v", err)
	}
}

func TestFreeBSDLabAttestationHook(t *testing.T) {
	if _, ok := feature.HookHardwareAttestationAvailable.GetOk(); ok {
		t.Fatal("TPM feature registered an attestation availability hook on FreeBSD")
	}
}

// This tests the real Tailscale store, not a reimplementation. It does not start
// tailscaled, contact a control server, or inspect an installed state file.
func TestFreeBSDLabStoreMigration(t *testing.T) {
	if os.Getenv("TPM_LAB_ENABLE") != "1" {
		t.Skip("set TPM_LAB_ENABLE=1 on a disposable TPM 2.0 VM")
	}
	if !tpmSupported() {
		t.Fatal("TPM unsupported: inspect device, family, permissions, owner hierarchy, and ECC support")
	}
	path := filepath.Join(t.TempDir(), "fake-tailscaled.state")
	values := map[ipn.StateKey][]byte{
		"_machinekey": []byte("FAKE-MACHINE-KEY-FOR-STORE-MIGRATION-NOT-A-NODE-IDENTITY"),
		"lab-record":  []byte("test-value-not-a-real-secret"),
	}
	plain, err := store.NewFileStore(t.Logf, path)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range values {
		if err := plain.WriteState(k, v); err != nil {
			t.Fatal(err)
		}
	}
	sealed, err := store.New(t.Logf, store.TPMPrefix+path)
	if err != nil {
		t.Fatal(err)
	}
	check := func(s ipn.StateStore) {
		t.Helper()
		for k, v := range values {
			b, e := s.ReadState(k)
			if e != nil || !bytes.Equal(b, v) {
				t.Fatalf("record %q mismatch: %v", k, e)
			}
		}
	}
	check(sealed)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err != nil {
		t.Fatal(err)
	}
	if len(obj) != 3 || obj["key"] == nil || obj["data"] == nil || obj["nonce"] == nil {
		t.Fatal("not the real sealed store format")
	}
	for _, v := range values {
		if bytes.Contains(b, v) || bytes.Contains(b, []byte(base64.StdEncoding.EncodeToString(v))) {
			t.Fatal("plaintext record visible in sealed file")
		}
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("file mode %o", st.Mode().Perm())
	}
	reopened, err := store.New(t.Logf, store.TPMPrefix+path)
	if err != nil {
		t.Fatal(err)
	}
	check(reopened)
	if err := reopened.WriteState("lab-record", []byte("changed-test-value")); err != nil {
		t.Fatal(err)
	}
	values["lab-record"] = []byte("changed-test-value")
	reopened, err = store.New(t.Logf, store.TPMPrefix+path)
	if err != nil {
		t.Fatal(err)
	}
	check(reopened)
	back, err := store.New(t.Logf, path)
	if err != nil {
		t.Fatal(err)
	}
	check(back)
	back, err = store.NewFileStore(t.Logf, path)
	if err != nil {
		t.Fatal(err)
	}
	check(back)
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("migration temporary remains: %v", err)
	}
}

func TestFreeBSDLabCorruptStore(t *testing.T) {
	if os.Getenv("TPM_LAB_ENABLE") != "1" {
		t.Skip("set TPM_LAB_ENABLE=1 on a disposable TPM 2.0 VM")
	}
	path := filepath.Join(t.TempDir(), "sealed.state")
	s, err := newStore(t.Logf, store.TPMPrefix+path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WriteState("lab-record", []byte("only-test-data")); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ed encryptedData
	if err := json.Unmarshal(original, &ed); err != nil {
		t.Fatal(err)
	}
	if len(ed.Data) == 0 {
		t.Fatal("empty ciphertext")
	}
	ed.Data[len(ed.Data)-1] ^= 1
	corrupt, err := json.Marshal(ed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newStore(t.Logf, store.TPMPrefix+path); err == nil {
		t.Fatal("accepted altered ciphertext")
	} else if !strings.Contains(err.Error(), "failed to unseal data") {
		t.Fatalf("not the expected ciphertext integrity failure: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, corrupt) {
		t.Fatal("failed unseal modified original file")
	}
}
