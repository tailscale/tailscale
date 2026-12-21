// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package winnet

import (
	"runtime"
	"testing"

	"golang.org/x/sys/windows"
)

func TestNetworkConnections(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// S_FALSE means that COM is already initialized on this thread.
	if err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); err != nil && err != windows.Errno(windows.S_FALSE) {
		t.Fatalf("CoInitializeEx: %v", err)
	}
	defer windows.CoUninitialize()

	m, err := NewNetworkListManager()
	if err != nil {
		t.Fatalf("NewNetworkListManager: %v", err)
	}
	defer m.Release()

	cl, err := m.GetNetworkConnections()
	if err != nil {
		t.Fatalf("GetNetworkConnections: %v", err)
	}
	defer cl.Release()

	for _, conn := range cl {
		id, err := conn.GetAdapterId()
		if err != nil {
			t.Fatalf("GetAdapterId: %v", err)
		}
		if _, err := windows.GUIDFromString(id); err != nil {
			t.Errorf("GetAdapterId = %q: %v", id, err)
		}
		n, err := conn.GetNetwork()
		if err != nil {
			t.Fatalf("GetNetwork: %v", err)
		}
		cat, err := n.GetCategory()
		n.Release()
		if err != nil {
			t.Fatalf("GetCategory: %v", err)
		}
		// NLM_NETWORK_CATEGORY is public, private or domain.
		if cat < 0 || cat > 2 {
			t.Errorf("GetCategory = %d; want 0, 1 or 2", cat)
		}
		t.Logf("adapter %v: category %d", id, cat)
	}
}
