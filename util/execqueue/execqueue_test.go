// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package execqueue

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestExecQueue(t *testing.T) {
	ctx := context.Background()
	var n atomic.Int32
	q := &ExecQueue{}
	defer q.Shutdown()
	q.Add(func() { n.Add(1) })
	q.Wait(ctx)
	if got := n.Load(); got != 1 {
		t.Errorf("n=%d; want 1", got)
	}
}

// Test that RunSync doesn't hold q.mu and block Shutdown
// as we saw in tailscale/tailscale#18502
func TestExecQueueRunSyncLocking(t *testing.T) {
	q := &ExecQueue{}
	q.RunSync(t.Context(), func() {
		q.Shutdown()
	})
}

func TestShutdownAndWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &ExecQueue{}
		started := make(chan struct{})
		release := make(chan struct{})
		var finished, ranPending atomic.Bool
		q.Add(func() {
			close(started)
			<-release
			finished.Store(true)
		})
		q.Add(func() { ranPending.Store(true) })
		<-started

		// The fake clock only advances once ShutdownAndWait below is
		// blocked, so the release cannot fire early.
		go func() {
			time.Sleep(time.Second)
			close(release)
		}()
		if err := q.ShutdownAndWait(context.Background()); err != nil {
			t.Fatalf("ShutdownAndWait: %v", err)
		}
		if !finished.Load() {
			t.Error("ShutdownAndWait returned before the in-flight function completed")
		}
		if ranPending.Load() {
			t.Error("pending function ran after shutdown")
		}
	})
}

func TestShutdownAndWaitTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &ExecQueue{}
		started := make(chan struct{})
		release := make(chan struct{})
		q.Add(func() {
			close(started)
			<-release
		})
		<-started

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := q.ShutdownAndWait(ctx); err == nil {
			t.Error("ShutdownAndWait = nil; want deadline exceeded")
		}
		close(release)
	})
}

func TestRunSyncAfterShutdownNeverUsed(t *testing.T) {
	q := &ExecQueue{}
	q.Shutdown()

	for i := range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		var ran atomic.Bool
		err := q.RunSync(ctx, func() { ran.Store(true) })
		cancel()
		if !errors.Is(err, errExecQueueShutdown) {
			t.Fatalf("attempt %d: RunSync = %v; want %v", i, err, errExecQueueShutdown)
		}
		if ran.Load() {
			t.Fatalf("attempt %d: function ran after Shutdown", i)
		}
		q.Shutdown() // idempotent
	}
}

func TestRunSyncAfterShutdownAndWaitNeverUsed(t *testing.T) {
	q := &ExecQueue{}
	if err := q.ShutdownAndWait(context.Background()); err != nil {
		t.Fatalf("ShutdownAndWait: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var ran atomic.Bool
	if err := q.RunSync(ctx, func() { ran.Store(true) }); !errors.Is(err, errExecQueueShutdown) {
		t.Fatalf("RunSync = %v; want %v", err, errExecQueueShutdown)
	}
	if ran.Load() {
		t.Fatal("function ran after ShutdownAndWait")
	}
}

func TestRunSyncAfterShutdownCanceledCtx(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	t.Run("never_used", func(t *testing.T) {
		q := &ExecQueue{}
		q.Shutdown()
		var ran atomic.Bool
		if err := q.RunSync(canceled, func() { ran.Store(true) }); !errors.Is(err, errExecQueueShutdown) {
			t.Fatalf("RunSync = %v; want %v", err, errExecQueueShutdown)
		}
		if ran.Load() {
			t.Fatal("function ran after Shutdown")
		}
	})

	t.Run("previously_used", func(t *testing.T) {
		q := &ExecQueue{}
		q.Add(func() {})
		if err := q.Wait(context.Background()); err != nil {
			t.Fatalf("Wait: %v", err)
		}
		q.Shutdown()
		var ran atomic.Bool
		if err := q.RunSync(canceled, func() { ran.Store(true) }); !errors.Is(err, errExecQueueShutdown) {
			t.Fatalf("RunSync = %v; want %v", err, errExecQueueShutdown)
		}
		if ran.Load() {
			t.Fatal("function ran after Shutdown")
		}
	})
}

func TestRunSyncAfterShutdownPreviouslyUsed(t *testing.T) {
	q := &ExecQueue{}
	q.Add(func() {})
	if err := q.Wait(context.Background()); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	q.Shutdown()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var ran atomic.Bool
	if err := q.RunSync(ctx, func() { ran.Store(true) }); !errors.Is(err, errExecQueueShutdown) {
		t.Fatalf("RunSync = %v; want %v", err, errExecQueueShutdown)
	}
	if ran.Load() {
		t.Fatal("function ran after Shutdown")
	}
}

func TestWaitAndAddAfterShutdownNeverUsed(t *testing.T) {
	q := &ExecQueue{}
	q.Shutdown()

	var ran atomic.Bool
	q.Add(func() { ran.Store(true) })
	if err := q.Wait(context.Background()); !errors.Is(err, errExecQueueShutdown) {
		t.Fatalf("Wait(Background) = %v; want %v", err, errExecQueueShutdown)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := q.Wait(canceled); !errors.Is(err, errExecQueueShutdown) {
		t.Fatalf("Wait(canceled) = %v; want %v", err, errExecQueueShutdown)
	}
	if ran.Load() {
		t.Fatal("function added after Shutdown ran")
	}
}

func TestRunSyncShutdownConcurrent(t *testing.T) {
	for _, tc := range []struct {
		name     string
		shutdown func(q *ExecQueue)
	}{
		{name: "Shutdown", shutdown: func(q *ExecQueue) { q.Shutdown() }},
		{name: "ShutdownAndWait", shutdown: func(q *ExecQueue) { _ = q.ShutdownAndWait(context.Background()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for range 500 {
				q := &ExecQueue{}
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				errs := make([]error, 2)
				var wg sync.WaitGroup
				wg.Add(3)
				go func() {
					defer wg.Done()
					tc.shutdown(q)
				}()
				for i := range 2 {
					go func() {
						defer wg.Done()
						errs[i] = q.RunSync(ctx, func() {})
					}()
				}
				wg.Wait()
				cancel()
				for i, err := range errs {
					if err != nil && !errors.Is(err, errExecQueueShutdown) {
						t.Fatalf("RunSync[%d] = %v; want nil or %v", i, err, errExecQueueShutdown)
					}
				}
			}
		})
	}
}
