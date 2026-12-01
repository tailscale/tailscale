// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || (darwin && !ios)

package tailssh

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"tailscale.com/tstest"
)

func TestSSHKeyGen(t *testing.T) {
	dir := t.TempDir()
	keys, err := getTailscaleHostKeys(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Private host keys must be readable by the owner only: 0600, not 0700,
	// which would allow the key directory to be walked into by others.
	for _, typ := range keyTypes {
		fi, err := os.Stat(filepath.Join(dir, "ssh", "ssh_host_"+typ+"_key"))
		if err != nil {
			t.Fatalf("stat host key: %v", err)
		}
		if got := fi.Mode().Perm(); got != 0600 {
			t.Errorf("host key %s mode = %o; want 0600", typ, got)
		}
	}
	got := map[string]bool{}
	for _, k := range keys {
		got[k.PublicKey().Type()] = true
	}
	want := map[string]bool{
		"ssh-rsa":             true,
		"ecdsa-sha2-nistp256": true,
		"ssh-ed25519":         true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("keys = %v; want %v", got, want)
	}

	keys2, err := getTailscaleHostKeys(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(keys, keys2) {
		t.Errorf("got different keys on second call")
	}
}

// useFakeSystemHostKeys makes the system host key files live in a temp
// directory, which it returns.
func useFakeSystemHostKeys(t *testing.T) string {
	sysDir := t.TempDir()
	tstest.Replace(t, &testHookSystemHostKeyFile, func(typ string) string {
		return filepath.Join(sysDir, "ssh_host_"+typ+"_key")
	})
	return sysDir
}

// writeFakeSystemHostKeys generates host keys of the given types into sysDir,
// as OpenSSH would.
func writeFakeSystemHostKeys(t *testing.T, sysDir string, types ...string) {
	t.Helper()
	genRoot := t.TempDir()
	if _, err := getTailscaleHostKeys(genRoot, nil); err != nil {
		t.Fatal(err)
	}
	for _, typ := range types {
		if err := os.Rename(tailscaleHostKeyFile(genRoot, typ), filepath.Join(sysDir, "ssh_host_"+typ+"_key")); err != nil {
			t.Fatal(err)
		}
	}
}

// forgetHostKeys drops the cached host keys for varRoot, as if tailscaled had
// restarted.
func forgetHostKeys(varRoot string) {
	hostKeysMu.Lock()
	defer hostKeysMu.Unlock()
	delete(hostKeysByRoot, varRoot)
}

func publicKeyStrings(t *testing.T, signers []ssh.Signer) []string {
	t.Helper()
	var ret []string
	for _, s := range signers {
		ret = append(ret, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))))
	}
	return ret
}

// TestHostKeysStableWhenSystemKeysAppear tests that the host keys don't change
// when OpenSSH creates its host keys after tailssh has already generated its
// own, as launchd's sshd-keygen-wrapper does on macOS on any connection to
// port 22. Peers only learn this node's keys from Hostinfo, so switching keys
// broke "tailscale ssh" to the node for everyone.
func TestHostKeysStableWhenSystemKeysAppear(t *testing.T) {
	sysDir := useFakeSystemHostKeys(t)
	varRoot := t.TempDir()
	advertised, err := getHostKeyPublicStrings(varRoot, t.Logf)
	if err != nil {
		t.Fatal(err)
	}

	writeFakeSystemHostKeys(t, sysDir, keyTypes...)

	served, err := getHostKeys(varRoot, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if got := publicKeyStrings(t, served); !reflect.DeepEqual(got, advertised) {
		t.Errorf("served host keys changed after system keys appeared:\nadvertised: %q\nserved:     %q", advertised, got)
	}

	forgetHostKeys(varRoot)
	served, err = getHostKeys(varRoot, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if got := publicKeyStrings(t, served); !reflect.DeepEqual(got, advertised) {
		t.Errorf("host keys changed across restart after system keys appeared:\nbefore: %q\nafter:  %q", advertised, got)
	}
}

// TestHostKeysPreferGenerated tests that system host keys are used only for
// key types that tailssh hasn't generated its own key for.
func TestHostKeysPreferGenerated(t *testing.T) {
	sysDir := useFakeSystemHostKeys(t)
	writeFakeSystemHostKeys(t, sysDir, keyTypes...)
	sysKeys := getSystemHostKeys(t.Logf)

	varRoot := t.TempDir()
	genKeys, err := getTailscaleHostKeys(varRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"rsa", "ecdsa"} {
		if err := os.Remove(tailscaleHostKeyFile(varRoot, typ)); err != nil {
			t.Fatal(err)
		}
	}

	served, err := getHostKeys(varRoot, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	want := publicKeyStrings(t, []ssh.Signer{sysKeys["rsa"], sysKeys["ecdsa"], genKeys[2]})
	if got := publicKeyStrings(t, served); !reflect.DeepEqual(got, want) {
		t.Errorf("served = %q; want system rsa and ecdsa keys and generated ed25519 key %q", got, want)
	}
}
