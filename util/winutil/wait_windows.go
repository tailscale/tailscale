// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package winutil

import (
	"context"

	"golang.org/x/sys/windows"
)

// WaitForContextOrHandle waits until either handle is signaled or ctx is done.
// It returns nil if handle was signaled, and ctx.Err() if ctx is done first.
func WaitForContextOrHandle(ctx context.Context, handle windows.Handle) error {
	contextDoneEvent, cleanup, err := ChannelToEvent(ctx.Done())
	if err != nil {
		return err
	}
	defer cleanup()

	handles := [...]windows.Handle{contextDoneEvent, handle}
	waitCode, err := waitForMultipleObjects(uint32(len(handles)), &handles[0], false, windows.INFINITE)
	if err != nil {
		return err
	}

	waitCode -= windows.WAIT_OBJECT_0
	if waitCode == 0 { // contextDoneEvent
		return ctx.Err()
	}
	return nil
}

// ChannelToEvent returns an auto-reset event that is set when c
// becomes receivable, including when c is closed.
// It lets a channel, such as [context.Context.Done],
// be waited on together with other handles.
//
// The caller must call cleanup when it no longer needs the event.
// The event handle is invalid after cleanup returns.
func ChannelToEvent[T any](c <-chan T) (evt windows.Handle, cleanup func(), err error) {
	evt, err = windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		return 0, nil, err
	}

	cancel := make(chan struct{})
	done := make(chan struct{})

	go func() {
		defer close(done)
		select {
		case <-cancel:
			return
		case <-c:
		}
		windows.SetEvent(evt)
	}()

	cleanup = func() {
		close(cancel)
		// Wait for the goroutine, so that it doesn't set the event
		// after the handle is closed.
		<-done
		windows.CloseHandle(evt)
	}

	return evt, cleanup, nil
}
