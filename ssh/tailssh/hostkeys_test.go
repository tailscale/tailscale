// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux && !android) || (darwin && !ios) || freebsd || openbsd

package tailssh

import (
	"bytes"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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
	specs := supportedHostKeySpecs()
	// Private host keys must be readable by the owner only: 0600, not 0700,
	// which would allow the key directory to be walked into by others.
	for _, spec := range specs {
		fi, err := os.Stat(filepath.Join(dir, "ssh", "ssh_host_"+spec.typ+"_key"))
		if err != nil {
			t.Fatalf("stat host key: %v", err)
		}
		if got := fi.Mode().Perm(); got != 0600 {
			t.Errorf("host key %s mode = %o; want 0600", spec.typ, got)
		}
	}
	got := map[string]bool{}
	for _, k := range keys {
		got[k.PublicKey().Type()] = true
	}
	want := map[string]bool{
		ssh.KeyAlgoRSA:      true,
		ssh.KeyAlgoECDSA256: true,
		ssh.KeyAlgoED25519:  true,
	}
	if slices.Contains(ssh.SupportedAlgorithms().HostKeys, ssh.KeyAlgoMLDSA44) {
		want[ssh.KeyAlgoMLDSA44] = true
	}
	if slices.Contains(ssh.SupportedAlgorithms().HostKeys, ssh.KeyAlgoMLDSA44Ed25519) {
		want[ssh.KeyAlgoMLDSA44Ed25519] = true
		raw, err := os.ReadFile(filepath.Join(dir, "ssh", "ssh_host_mldsa44_ed25519_key"))
		if err != nil {
			t.Fatalf("read composite host key: %v", err)
		}
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "OPENSSH PRIVATE KEY" {
			t.Errorf("mldsa44_ed25519 PEM block = %v; want OPENSSH PRIVATE KEY", block)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("keys = %v; want %v", got, want)
	}

	keys2, err := getTailscaleHostKeys(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != len(keys2) {
		t.Fatalf("second call returned %d keys; want %d", len(keys2), len(keys))
	}
	for i := range keys {
		if !bytes.Equal(keys[i].PublicKey().Marshal(), keys2[i].PublicKey().Marshal()) {
			t.Errorf("key %d (%s) changed on second call", i, keys[i].PublicKey().Type())
		}
	}

	// Verify authorized_keys strings round-trip for every generated key.
	for _, k := range keys {
		line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k.PublicKey())))
		parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil {
			t.Errorf("ParseAuthorizedKey(%s): %v", k.PublicKey().Type(), err)
			continue
		}
		if !bytes.Equal(parsed.Marshal(), k.PublicKey().Marshal()) {
			t.Errorf("ParseAuthorizedKey(%s) round-trip mismatch", k.PublicKey().Type())
		}
	}
}

func TestHostKeyHandshake(t *testing.T) {
	dir := t.TempDir()
	keys, err := getTailscaleHostKeys(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	byType := map[string]ssh.PublicKey{}
	for _, k := range keys {
		byType[k.PublicKey().Type()] = k.PublicKey()
	}

	for _, spec := range supportedHostKeySpecs() {
		t.Run(spec.typ, func(t *testing.T) {
			serverCfg := &ssh.ServerConfig{NoClientAuth: true}
			for _, k := range keys {
				serverCfg.AddHostKey(k)
			}

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			serverErr := make(chan error, 1)
			go func() {
				c1, err := ln.Accept()
				if err != nil {
					serverErr <- err
					return
				}
				defer c1.Close()
				sc, chans, reqs, err := ssh.NewServerConn(c1, serverCfg)
				if err == nil {
					go ssh.DiscardRequests(reqs)
					go func() {
						for ch := range chans {
							ch.Reject(ssh.Prohibited, "test")
						}
					}()
					defer sc.Close()
				}
				serverErr <- err
			}()

			c2, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer c2.Close()

			var gotKey ssh.PublicKey
			clientCfg := &ssh.ClientConfig{
				User:              "testuser",
				HostKeyAlgorithms: []string{spec.algo},
				HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
					gotKey = key
					return nil
				},
			}
			cc, _, _, err := ssh.NewClientConn(c2, ln.Addr().String(), clientCfg)
			if err != nil {
				t.Fatalf("NewClientConn(%s): %v (server: %v)", spec.algo, err, <-serverErr)
			}
			cc.Close()
			if err := <-serverErr; err != nil {
				t.Fatalf("NewServerConn(%s): %v", spec.algo, err)
			}
			wantKey := byType[gotKey.Type()]
			if wantKey == nil || !bytes.Equal(gotKey.Marshal(), wantKey.Marshal()) {
				t.Errorf("negotiated key type %q did not match generated host key", gotKey.Type())
			}
		})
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

func supportedKeyTypes() []string {
	specs := supportedHostKeySpecs()
	types := make([]string, len(specs))
	for i, spec := range specs {
		types[i] = spec.typ
	}
	return types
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

	writeFakeSystemHostKeys(t, sysDir, supportedKeyTypes()...)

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
	writeFakeSystemHostKeys(t, sysDir, supportedKeyTypes()...)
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
	want := publicKeyStrings(t, append([]ssh.Signer{sysKeys["rsa"], sysKeys["ecdsa"]}, genKeys[2:]...))
	if got := publicKeyStrings(t, served); !reflect.DeepEqual(got, want) {
		t.Errorf("served = %q; want system rsa and ecdsa keys and generated remaining keys %q", got, want)
	}
}
