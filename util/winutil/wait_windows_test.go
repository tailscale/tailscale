// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package winutil

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWaitForContextOrHandle(t *testing.T) {
	newEvent := func(t *testing.T) windows.Handle {
		evt, err := windows.CreateEvent(nil, 1, 0, nil) // manual-reset
		if err != nil {
			t.Fatalf("CreateEvent: %v", err)
		}
		t.Cleanup(func() { windows.CloseHandle(evt) })
		return evt
	}

	t.Run("signaled", func(t *testing.T) {
		evt := newEvent(t)
		time.AfterFunc(10*time.Millisecond, func() { windows.SetEvent(evt) })
		if err := WaitForContextOrHandle(t.Context(), evt); err != nil {
			t.Errorf("WaitForContextOrHandle = %v; want nil", err)
		}
	})

	t.Run("canceled", func(t *testing.T) {
		evt := newEvent(t)
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(10*time.Millisecond, cancel)
		if err := WaitForContextOrHandle(ctx, evt); !errors.Is(err, context.Canceled) {
			t.Errorf("WaitForContextOrHandle = %v; want %v", err, context.Canceled)
		}
	})

	t.Run("already-canceled", func(t *testing.T) {
		evt := newEvent(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := WaitForContextOrHandle(ctx, evt); !errors.Is(err, context.Canceled) {
			t.Errorf("WaitForContextOrHandle = %v; want %v", err, context.Canceled)
		}
	})
}
