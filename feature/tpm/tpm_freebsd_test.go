// SPDX-License-Identifier: BSD-2-Clause
package tpm

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tailscale.com/feature"
)

func TestFreeBSDOpenFailures(t *testing.T) {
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

func TestFreeBSDAttestationHook(t *testing.T) {
	if _, ok := feature.HookHardwareAttestationAvailable.GetOk(); ok {
		t.Fatal("TPM feature registered an attestation availability hook on FreeBSD")
	}
}

// A close error must still release the lifetime lock and prevent further I/O.
type failingCloseTPM struct {
	closes int
}

func (*failingCloseTPM) Send(b []byte) ([]byte, error) {
	return b, nil
}

func (t *failingCloseTPM) Close() error {
	t.closes++
	return os.ErrInvalid
}

func TestFreeBSDConnectionClose(t *testing.T) {
	inner := new(failingCloseTPM)
	freeBSDConnectionMu.Lock()
	conn := &freeBSDTPM{inner: inner}
	if err := conn.Close(); !errors.Is(err, os.ErrInvalid) {
		t.Errorf("first Close returned %v", err)
	}
	if !freeBSDConnectionMu.TryLock() {
		t.Fatal("Close error left the connection lock held")
	}
	defer freeBSDConnectionMu.Unlock()
	if err := conn.Close(); err != nil || inner.closes != 1 {
		t.Errorf("second Close returned %v, inner Close count %d", err, inner.closes)
	}
	if _, err := conn.Send(nil); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Send after Close returned %v", err)
	}
}

type blockingTPM struct {
	started chan struct{}
	resume  chan struct{}
}

func (b blockingTPM) Send(cmd []byte) ([]byte, error) {
	close(b.started)
	<-b.resume
	return cmd, nil
}

func (blockingTPM) Close() error { return nil }

func TestFreeBSDConcurrentSendClose(t *testing.T) {
	inner := blockingTPM{make(chan struct{}), make(chan struct{})}
	freeBSDConnectionMu.Lock()
	conn := &freeBSDTPM{inner: inner}
	sent := make(chan error, 1)
	closed := make(chan error, 1)
	go func() {
		_, err := conn.Send([]byte{1})
		sent <- err
	}()
	<-inner.started
	if conn.mu.TryLock() {
		conn.mu.Unlock()
		t.Error("Send released the connection mutex before receiving the response")
	}
	go func() { closed <- conn.Close() }()
	close(inner.resume)
	if err := <-sent; err != nil {
		t.Error(err)
	}
	if err := <-closed; err != nil {
		t.Error(err)
	}
}
