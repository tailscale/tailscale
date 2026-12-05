// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/control/controlclient"
	"tailscale.com/ipn"
	"tailscale.com/types/logger"
)

type serialStartControl struct {
	controlclient.Client
	entered, release, finished chan struct{}
}

func (c *serialStartControl) Shutdown() {
	close(c.entered)
	<-c.release
	c.Client.Shutdown()
	close(c.finished)
}

func TestStartSerializesControlReplacement(t *testing.T) {
	b := newTestBackend(t)
	gate := func() *serialStartControl {
		return &serialStartControl{Client: newClient(t, controlclient.Options{Observer: b, Logf: logger.Discard}), entered: make(chan struct{}), release: make(chan struct{}), finished: make(chan struct{})}
	}
	old, first := gate(), gate()
	releaseOld := sync.OnceFunc(func() { close(old.release) })
	releaseFirst := sync.OnceFunc(func() { close(first.release) })
	defer releaseOld()
	defer releaseFirst()
	b.mu.Lock()
	b.cc = old
	b.mu.Unlock()
	var created atomic.Int32
	var premature atomic.Bool
	b.ForTest().SetControlClientGetter(func(opts controlclient.Options) (controlclient.Client, error) {
		previous := old
		if created.Load() != 0 {
			previous = first
		}
		select {
		case <-previous.finished:
		default:
			premature.Store(true)
		}
		if created.Add(1) == 1 {
			return first, nil
		}
		return newClient(t, opts), nil
	})
	done := make(chan error, 2)
	go func() { done <- b.Start(ipn.Options{}) }()
	select {
	case <-old.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("first Start did not stop old control")
	}
	go func() { done <- b.Start(ipn.Options{}) }()
	// No replacement may be created while the old control can still send a
	// stale map request. The second replacement must obey the same ordering.
	select {
	case <-first.entered:
		t.Fatal("second Start overtook old shutdown")
	case <-time.After(50 * time.Millisecond):
	}
	releaseOld()
	select {
	case <-first.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("second Start did not stop first replacement")
	}
	if created.Load() != 1 || premature.Load() {
		t.Fatal("control replacements overlapped shutdown", created.Load())
	}
	releaseFirst()
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Start did not complete")
		}
	}
	if created.Load() != 2 || premature.Load() {
		t.Fatal("replacement ordering lost", created.Load())
	}
}
