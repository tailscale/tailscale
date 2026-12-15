// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package safesocket

import (
	"os"
	"strings"
	"testing"

	"tailscale.com/tstest"
)

// TestSetCredentials verifies that calling SetCredentials
// sets the port and token correctly and that LocalTCPPortAndToken
// returns the given values.
func TestSetCredentials(t *testing.T) {
	const (
		wantToken = "token"
		wantPort  = 123
	)

	tstest.Replace(t, &ssd.isMacGUIApp, func() bool { return false })
	SetCredentials(wantToken, wantPort, false)

	gotPort, gotToken, err := LocalTCPPortAndToken()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if gotPort != wantPort {
		t.Errorf("port: got %d, want %d", gotPort, wantPort)
	}

	if gotToken != wantToken {
		t.Errorf("token: got %s, want %s", gotToken, wantToken)
	}
}

// TestFallbackToSameuserproof verifies that we fallback to the
// sameuserproof file via LocalTCPPortAndToken when we're running
//
//	s cmd/tailscale
func TestFallbackToSameuserproof(t *testing.T) {
	dir := t.TempDir()
	const (
		wantToken = "token"
		wantPort  = 123
	)

	// Mimics cmd/tailscale falling back to sameuserproof
	tstest.Replace(t, &ssd.isMacGUIApp, func() bool { return false })
	tstest.Replace(t, &ssd.sharedDir, dir)
	tstest.Replace(t, &ssd.checkConn, false)

	// Behave as macSysExt when initializing sameuserproof
	tstest.Replace(t, &ssd.isMacSysExt, func() bool { return true })
	if err := initSameUserProofToken(dir, wantPort, wantToken); err != nil {
		t.Fatalf("initSameUserProofToken: %v", err)
	}

	gotPort, gotToken, err := LocalTCPPortAndToken()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if gotPort != wantPort {
		t.Errorf("port: got %d, want %d", gotPort, wantPort)
	}

	if gotToken != wantToken {
		t.Errorf("token: got %s, want %s", gotToken, wantToken)
	}
}

// TestInitListenerDarwin verifies that InitListenerDarwin
// returns a listener and a non-zero port and non-empty token.
func TestInitListenerDarwin(t *testing.T) {
	temp := t.TempDir()
	tstest.Replace(t, &ssd.isMacGUIApp, func() bool { return false })

	ln, err := InitListenerDarwin(temp)
	if err != nil || ln == nil {
		t.Fatalf("InitListenerDarwin failed: %v", err)
	}
	defer (*ln).Close()

	port, token, err := LocalTCPPortAndToken()
	if err != nil {
		t.Fatalf("LocalTCPPortAndToken failed: %v", err)
	}

	if port == 0 {
		t.Errorf("port: got %d, want non-zero", port)
	}

	if token == "" {
		t.Errorf("token: got %s, want non-empty", token)
	}
}

func TestTokenGeneration(t *testing.T) {
	token, err := getToken(&rwTokenOnce)
	if err != nil {
		t.Fatalf("getToken: %v", err)
	}

	// Verify token length (hex string is 2x byte length)
	wantLen := sameUserProofTokenLength * 2
	if got := len(token); got != wantLen {
		t.Errorf("token length: got %d, want %d", got, wantLen)
	}

	// Verify token persistence
	subsequentToken, err := getToken(&rwTokenOnce)
	if err != nil {
		t.Fatalf("subsequent getToken: %v", err)
	}
	if subsequentToken != token {
		t.Errorf("subsequent token: got %q, want %q", subsequentToken, token)
	}
}

// TestSameUserProofToken verifies that the sameuserproof file
// is created and read correctly for the macsys variant
func TestMacsysSameuserproof(t *testing.T) {
	dir := t.TempDir()

	tstest.Replace(t, &ssd.isMacSysExt, func() bool { return true })
	tstest.Replace(t, &ssd.checkConn, false)
	tstest.Replace(t, &ssd.sharedDir, dir)

	const (
		wantToken = "token"
		wantPort  = 123
	)

	if err := initSameUserProofToken(dir, wantPort, wantToken); err != nil {
		t.Fatalf("initSameUserProofToken: %v", err)
	}

	gotPort, gotToken, err := readMacsysProof(sameUserProofPrefix)
	if err != nil {
		t.Fatalf("readMacsysProof: %v", err)
	}

	if gotPort != wantPort {
		t.Errorf("port: got %d, want %d", gotPort, wantPort)
	}
	if wantToken != gotToken {
		t.Errorf("token: got %s, want %s", wantToken, gotToken)
	}
	// macsys publishes both the read-write and the read-only token.
	assertFileCount(t, dir, 2, sameUserProofPrefix)
	assertFileCount(t, dir, 1, readOnlyProofPrefix)
}

// TestMacosSameuserproof verifies that the sameuserproof file
// is created correctly for the macos variant
func TestMacosSameuserproof(t *testing.T) {
	dir := t.TempDir()
	wantToken := "token"
	wantPort := 123

	initSameUserProofToken(dir, wantPort, wantToken)

	// initSameUserProofToken should never leave duplicates
	initSameUserProofToken(dir, wantPort, wantToken)

	// we can't just call readMacosSameUserProof because it relies on lsof
	// and makes some assumptions about the user.  But we can make sure
	// the file exists
	assertFileCount(t, dir, 1, "sameuserproof-")
}

// TestMacsysReadOnlyProof verifies that the read-only proof file is created
// world-readable alongside the sameuserproof file, and can be read back.
func TestMacsysReadOnlyProof(t *testing.T) {
	dir := t.TempDir()

	tstest.Replace(t, &ssd.isMacSysExt, func() bool { return true })
	tstest.Replace(t, &ssd.checkConn, false)
	tstest.Replace(t, &ssd.sharedDir, dir)
	tstest.Replace(t, &ssd.roToken, "")

	const wantPort = 123

	if err := initSameUserProofToken(dir, wantPort, "token"); err != nil {
		t.Fatalf("initSameUserProofToken: %v", err)
	}

	wantToken := ReadOnlyToken()
	if len(wantToken) != sameUserProofTokenLength*2 {
		t.Errorf("read-only token: got %q, want %d hex chars", wantToken, sameUserProofTokenLength*2)
	}

	// Every local user must be able to read it; that is the whole point.
	fi, err := os.Stat(macsysProofPath(dir, readOnlyProofPrefix, wantPort))
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := fi.Mode().Perm(); got != 0644 {
		t.Errorf("mode: got %o, want %o", got, 0644)
	}

	gotPort, gotToken, err := readMacsysProof(readOnlyProofPrefix)
	if err != nil {
		t.Fatalf("readMacsysProof: %v", err)
	}
	if gotPort != wantPort {
		t.Errorf("port: got %d, want %d", gotPort, wantPort)
	}
	if gotToken != wantToken {
		t.Errorf("token: got %s, want %s", gotToken, wantToken)
	}
}

// TestFallbackToReadOnlyProof verifies that a user who cannot read the
// sameuserproof file falls back to the read-only one, and that we remember
// that the credentials are read-only.
func TestFallbackToReadOnlyProof(t *testing.T) {
	dir := t.TempDir()

	tstest.Replace(t, &ssd.isMacGUIApp, func() bool { return false })
	tstest.Replace(t, &ssd.isMacSysExt, func() bool { return true })
	tstest.Replace(t, &ssd.checkConn, false)
	tstest.Replace(t, &ssd.sharedDir, dir)
	tstest.Replace(t, &ssd.roToken, "")
	tstest.Replace(t, &ssd.readOnly, false)
	// Nothing has set credentials explicitly, so we take the proof file path.
	tstest.Replace(t, &ssd.token, "")
	tstest.Replace(t, &ssd.port, 0)

	const wantPort = 123

	if err := initSameUserProofToken(dir, wantPort, "token"); err != nil {
		t.Fatalf("initSameUserProofToken: %v", err)
	}
	// Stand in for a user who is not in the admin group: the file is there,
	// but out of reach.
	if err := os.Remove(macsysProofPath(dir, sameUserProofPrefix, wantPort)); err != nil {
		t.Fatalf("removing sameuserproof file: %v", err)
	}

	gotPort, gotToken, err := LocalTCPPortAndToken()
	if err != nil {
		t.Fatalf("LocalTCPPortAndToken: %v", err)
	}
	if gotPort != wantPort {
		t.Errorf("port: got %d, want %d", gotPort, wantPort)
	}
	if want := ReadOnlyToken(); gotToken != want {
		t.Errorf("token: got %s, want the read-only token %s", gotToken, want)
	}
	if !IsReadOnly() {
		t.Error("IsReadOnly: got false, want true")
	}
}

// TestSetCredentialsReadOnly verifies that the caller saying which token it
// is handing us is what decides whether our credentials are read-only.
func TestSetCredentialsReadOnly(t *testing.T) {
	const port = 123

	tstest.Replace(t, &ssd.readOnly, false)
	tstest.Replace(t, &ssd.token, "")
	tstest.Replace(t, &ssd.port, 0)

	SetCredentials("ro-token", port, true)
	if !IsReadOnly() {
		t.Error("IsReadOnly after a read-only SetCredentials: got false, want true")
	}

	ssd.token, ssd.port, ssd.readOnly = "", 0, false
	SetCredentials("rw-token", port, false)
	if IsReadOnly() {
		t.Error("IsReadOnly after a read-write SetCredentials: got true, want false")
	}
}

func assertFileCount(t *testing.T, dir string, want int, prefix string) {
	t.Helper()

	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("[unexpected] error: %v", err)
	}
	count := 0
	for _, file := range files {
		if strings.HasPrefix(file.Name(), prefix) {
			count += 1
		}
	}
	if count != want {
		t.Errorf("files: got %d, want 1", count)
	}
}
