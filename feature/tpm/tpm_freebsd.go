// SPDX-License-Identifier: BSD-2-Clause
// Experimental FreeBSD state-encryption transport. See workspace docs before use.
package tpm

import (
	"fmt"
	"os"
	"runtime"
	"sync"

	"github.com/google/go-tpm/tpm2/transport"
)

// With no kernel resource manager, serialize connection lifetimes inside this
// process. Existing seal/unseal code closes each connection after flushing its
// transient objects. This is NOT coordination with other processes and is NOT
// an upstream-ready resource manager. Do not call open recursively.
var freeBSDConnectionMu sync.Mutex

type freeBSDTPM struct {
	mu     sync.Mutex
	inner  transport.TPMCloser
	closed bool
}

func open() (transport.TPMCloser, error) {
	return openFreeBSDTPM("/dev/tpm0")
}

func openFreeBSDTPM(path string) (transport.TPMCloser, error) {
	freeBSDConnectionMu.Lock()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		freeBSDConnectionMu.Unlock()
		return nil, fmt.Errorf("open FreeBSD TPM: %w", err)
	}
	st, err := f.Stat()
	if err != nil || st.Mode()&os.ModeCharDevice == 0 {
		f.Close()
		freeBSDConnectionMu.Unlock()
		if err != nil {
			return nil, fmt.Errorf("stat FreeBSD TPM: %w", err)
		}
		return nil, fmt.Errorf("%q is not a character device", path)
	}
	return &freeBSDTPM{inner: transport.FromReadWriteCloser(f)}, nil
}
func (t *freeBSDTPM) Send(b []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, os.ErrClosed
	}
	// Legacy tpm20 ties its response to the writing OS thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return t.inner.Send(b)
}
func (t *freeBSDTPM) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	defer freeBSDConnectionMu.Unlock()
	return t.inner.Close()
}
