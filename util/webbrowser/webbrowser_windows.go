// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package webbrowser

import (
	"fmt"
	"runtime"
	"syscall"

	"golang.org/x/sys/windows"
)

func open(s string) error {
	// COM must stay initialized on the thread that calls ShellExecute.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	switch err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED|windows.COINIT_DISABLE_OLE1DDE); err {
	case nil, syscall.Errno(windows.S_FALSE):
		defer windows.CoUninitialize()
	case syscall.Errno(windows.RPC_E_CHANGED_MODE):
		// COM is already initialized on this thread in another mode.
	default:
		return fmt.Errorf("webbrowser: CoInitializeEx: %w", err)
	}
	verb := windows.StringToUTF16Ptr("open")
	file, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return errInvalidURL
	}
	if err := windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("webbrowser: ShellExecute: %w", err)
	}
	return nil
}
