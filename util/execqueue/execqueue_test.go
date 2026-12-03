// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package execqueue

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func waitIdle[T any](q *Queue[T]) {
	for {
		q.mu.Lock()
		idle := !q.inFlight
		q.mu.Unlock()
		if idle {
			return
		}
		runtime.Gosched()
	}
}

func TestExecQueue(t *testing.T) {
	ctx := context.Background()
	var n atomic.Int32
	q := &ExecQueue{}
	defer q.Shutdown()
	q.Add(func() { n.Add(1) })
	if err := q.Wait(ctx); err != nil {
		t.Fatalf("Wait: %v", err)
	}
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

func TestExecQueueRunSync(t *testing.T) {
	t.Run("ordered", func(t *testing.T) {
		var q ExecQueue
		defer q.Shutdown()

		var mu sync.Mutex
		var got []int
		for i := range 5 {
			q.Add(func() {
				mu.Lock()
				got = append(got, i)
				mu.Unlock()
			})
		}
		if err := q.RunSync(t.Context(), func() {
			mu.Lock()
			got = append(got, 5)
			mu.Unlock()
		}); err != nil {
			t.Fatalf("RunSync: %v", err)
		}
		want := []int{0, 1, 2, 3, 4, 5}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v; want %v", got, want)
		}
	})

	t.Run("already_shutdown", func(t *testing.T) {
		var q ExecQueue
		q.Shutdown()
		ran := false
		err := q.RunSync(t.Context(), func() { ran = true })
		if !errors.Is(err, errExecQueueShutdown) {
			t.Fatalf("RunSync = %v; want %v", err, errExecQueueShutdown)
		}
		if ran {
			t.Fatal("function ran on shut down queue")
		}
	})

	t.Run("ctx_canceled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var q ExecQueue
			defer q.Shutdown()

			started := make(chan struct{})
			release := make(chan struct{})
			q.Add(func() {
				close(started)
				<-release
			})
			<-started

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := q.RunSync(ctx, func() {}); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("RunSync = %v; want %v", err, context.DeadlineExceeded)
			}
			close(release)
		})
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

func TestWaitSemantics(t *testing.T) {
	t.Run("idle", func(t *testing.T) {
		var q ExecQueue
		if err := q.Wait(t.Context()); err != nil {
			t.Fatalf("Wait on idle queue: %v", err)
		}
		q.Shutdown()
		if err := q.Wait(t.Context()); !errors.Is(err, errExecQueueShutdown) {
			t.Fatalf("Wait on shut down queue = %v; want %v", err, errExecQueueShutdown)
		}
	})

	t.Run("shutdown_wakes_wait_while_shutdownAndWait_waits", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var q ExecQueue
			started := make(chan struct{})
			release := make(chan struct{})
			q.Add(func() {
				close(started)
				<-release
			})
			<-started

			waitErrCh := make(chan error, 1)
			go func() {
				waitErrCh <- q.Wait(context.Background())
			}()
			synctest.Wait()

			shutdownDone := make(chan error, 1)
			go func() {
				shutdownDone <- q.ShutdownAndWait(context.Background())
			}()

			if err := <-waitErrCh; !errors.Is(err, errExecQueueShutdown) {
				t.Fatalf("Wait = %v; want %v", err, errExecQueueShutdown)
			}
			select {
			case err := <-shutdownDone:
				t.Fatalf("ShutdownAndWait returned early: %v", err)
			default:
			}

			close(release)
			if err := <-shutdownDone; err != nil {
				t.Fatalf("ShutdownAndWait = %v; want nil", err)
			}
		})
	})

	t.Run("ctx_canceled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var q ExecQueue
			defer q.Shutdown()

			started := make(chan struct{})
			release := make(chan struct{})
			q.Add(func() {
				close(started)
				<-release
			})
			<-started

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := q.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Wait = %v; want %v", err, context.DeadlineExceeded)
			}
			close(release)
		})
	})
}

func TestQueueFIFOAndLifecycle(t *testing.T) {
	var mu sync.Mutex
	var got []int
	q := NewQueue(func(v int) {
		mu.Lock()
		got = append(got, v)
		mu.Unlock()
	})
	defer q.Shutdown()

	const n = 50
	for i := range n {
		q.Add(i)
	}
	if err := q.Wait(t.Context()); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	want := make([]int, n)
	for i := range want {
		want[i] = i
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v; want %v", got, want)
	}

	// Capacity above maxRetainedQueueCap should have been released on drain.
	q.mu.Lock()
	gotCap := cap(q.queue)
	q.mu.Unlock()
	if gotCap > maxRetainedQueueCap {
		t.Fatalf("retained cap(queue) = %d; want <= %d", gotCap, maxRetainedQueueCap)
	}

	// Shutdown is idempotent and ignores subsequent Adds.
	q.Shutdown()
	q.Shutdown()
	q.Add(999)
	if err := q.ShutdownAndWait(t.Context()); err != nil {
		t.Fatalf("ShutdownAndWait: %v", err)
	}
	mu.Lock()
	afterLen := len(got)
	mu.Unlock()
	if afterLen != n {
		t.Fatalf("len(got) after Shutdown = %d; want %d", afterLen, n)
	}
}

func TestQueueInitAndZeroValue(t *testing.T) {
	t.Run("zero_value_safe_ops", func(t *testing.T) {
		var q Queue[int]
		if err := q.Wait(t.Context()); err != nil {
			t.Fatalf("Wait on zero Queue: %v", err)
		}
		if err := q.ShutdownAndWait(t.Context()); err != nil {
			t.Fatalf("ShutdownAndWait on zero Queue: %v", err)
		}
		q.Shutdown()
		q.Add(1) // no-op after Shutdown
	})

	t.Run("init_in_place", func(t *testing.T) {
		var q Queue[int]
		var sum atomic.Int64
		q.Init(func(v int) { sum.Add(int64(v)) })
		q.Add(10)
		q.Add(32)
		if err := q.Wait(t.Context()); err != nil {
			t.Fatalf("Wait: %v", err)
		}
		if got := sum.Load(); got != 42 {
			t.Fatalf("sum = %d; want 42", got)
		}
	})

	assertPanics := func(t *testing.T, name string, fn func()) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("expected panic")
				}
			}()
			fn()
		})
	}

	assertPanics(t, "new_nil", func() { NewQueue[int](nil) })
	assertPanics(t, "init_nil", func() {
		var q Queue[int]
		q.Init(nil)
	})
	assertPanics(t, "init_twice", func() {
		var q Queue[int]
		q.Init(func(int) {})
		q.Init(func(int) {})
	})
	assertPanics(t, "add_before_init", func() {
		var q Queue[int]
		q.Add(1)
	})
}

func TestQueueSustainedOverlapCompacts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan int, 1)
		release := make(chan struct{})
		var got []int
		q := NewQueue(func(v int) {
			started <- v
			<-release
			got = append(got, v)
		})
		defer q.Shutdown()

		// Keep 1 item queued ahead of the running item for 100 iterations so
		// the queue never fully drains until the end. Compaction must keep the
		// backing slice capacity bounded.
		const n = 100
		q.Add(0)
		for i := 1; i < n; i++ {
			<-started
			q.Add(i)
			release <- struct{}{}
		}
		<-started
		release <- struct{}{}

		if err := q.Wait(context.Background()); err != nil {
			t.Fatalf("Wait: %v", err)
		}
		if len(got) != n {
			t.Fatalf("len(got) = %d; want %d", len(got), n)
		}
		for i, v := range got {
			if v != i {
				t.Fatalf("got[%d] = %d; want %d", i, v, i)
			}
		}
		q.mu.Lock()
		gotCap := cap(q.queue)
		q.mu.Unlock()
		if gotCap > maxRetainedQueueCap {
			t.Fatalf("cap(queue) = %d; want <= %d", gotCap, maxRetainedQueueCap)
		}
	})
}

func TestQueueZeroesSlots(t *testing.T) {
	done := make(chan struct{}, 1)
	q := NewQueue(func(p *int) {
		done <- struct{}{}
	})
	defer q.Shutdown()

	v1, v2 := 1, 2
	q.Add(&v1)
	q.Add(&v2)
	<-done
	<-done
	waitIdle(q)

	q.mu.Lock()
	defer q.mu.Unlock()
	if q.first != nil {
		t.Fatalf("q.first = %v; want nil", q.first)
	}
	full := q.queue[:cap(q.queue)]
	for i, p := range full {
		if p != nil {
			t.Fatalf("q.queue[%d] = %v; want nil", i, p)
		}
	}
}

func TestQueueConcurrentRace(t *testing.T) {
	var total atomic.Int64
	q := NewQueue(func(v int) {
		total.Add(int64(v))
	})

	const workers = 8
	const perWorker = 100
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range perWorker {
				q.Add(j)
				if j%17 == 0 {
					_ = q.Wait(t.Context())
				}
			}
		}()
	}
	wg.Wait()
	if err := q.Wait(t.Context()); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	want := int64(workers * perWorker * (perWorker - 1) / 2)
	if got := total.Load(); got != want {
		t.Fatalf("total = %d; want %d", got, want)
	}
	if err := q.ShutdownAndWait(t.Context()); err != nil {
		t.Fatalf("ShutdownAndWait: %v", err)
	}
}

func TestExecQueueConcurrentShutdownRace(t *testing.T) {
	for range 20 {
		var q ExecQueue
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 50 {
					q.Add(func() {})
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = q.Wait(t.Context())
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = q.RunSync(t.Context(), func() {})
		}()
		runtime.Gosched()
		if err := q.ShutdownAndWait(t.Context()); err != nil {
			t.Fatalf("ShutdownAndWait: %v", err)
		}
		wg.Wait()
	}
}

var (
	benchDoneCh = make(chan struct{}, 2)
	benchGateCh = make(chan struct{}, 1)
)

func signalDone() {
	benchDoneCh <- struct{}{}
}

func waitGateAndSignalDone() {
	<-benchGateCh
	benchDoneCh <- struct{}{}
}

func TestAllocs(t *testing.T) {
	t.Run("ExecQueue_0_1_0", func(t *testing.T) {
		var q ExecQueue
		defer q.Shutdown()

		// Warm up one cycle to cache q.runFunc and warm the runtime goroutine pool.
		q.Add(signalDone)
		<-benchDoneCh
		waitIdle(&q.q)

		allocs := testing.AllocsPerRun(100, func() {
			q.Add(signalDone)
			<-benchDoneCh
			waitIdle(&q.q)
		})
		if allocs != 0 {
			t.Fatalf("ExecQueue 0->1->0 allocs/op = %v; want 0", allocs)
		}
	})

	t.Run("ExecQueue_1_2_0", func(t *testing.T) {
		var q ExecQueue
		defer q.Shutdown()

		// Warm up one 1->2->0 cycle so the small queue slice is retained.
		q.Add(waitGateAndSignalDone)
		q.Add(signalDone)
		benchGateCh <- struct{}{}
		<-benchDoneCh
		<-benchDoneCh
		waitIdle(&q.q)

		allocs := testing.AllocsPerRun(100, func() {
			q.Add(waitGateAndSignalDone)
			q.Add(signalDone)
			benchGateCh <- struct{}{}
			<-benchDoneCh
			<-benchDoneCh
			waitIdle(&q.q)
		})
		if allocs != 0 {
			t.Fatalf("ExecQueue 1->2->0 allocs/op = %v; want 0", allocs)
		}
		if cap(q.q.queue) == 0 || cap(q.q.queue) > maxRetainedQueueCap {
			t.Fatalf("ExecQueue retained cap(queue) = %d; want in (0, %d]", cap(q.q.queue), maxRetainedQueueCap)
		}
	})

	type testEvent struct {
		a uint64
		b uint64
		c bool
	}

	t.Run("Queue_0_1_0", func(t *testing.T) {
		done := make(chan struct{}, 1)
		q := NewQueue(func(ev testEvent) {
			done <- struct{}{}
		})
		defer q.Shutdown()

		ev := testEvent{a: 1, b: 2, c: true}
		// Warm up runtime goroutine pool.
		q.Add(ev)
		<-done
		waitIdle(q)

		allocs := testing.AllocsPerRun(100, func() {
			q.Add(ev)
			<-done
			waitIdle(q)
		})
		if allocs != 0 {
			t.Fatalf("Queue 0->1->0 allocs/op = %v; want 0", allocs)
		}
	})

	t.Run("Queue_1_2_0", func(t *testing.T) {
		gate := make(chan struct{}, 1)
		done := make(chan struct{}, 2)
		q := NewQueue(func(ev testEvent) {
			if ev.c {
				<-gate
			}
			done <- struct{}{}
		})
		defer q.Shutdown()

		ev1 := testEvent{a: 1, c: true}
		ev2 := testEvent{a: 2, c: false}
		// Warm up one 1->2->0 cycle so the small queue slice is retained.
		q.Add(ev1)
		q.Add(ev2)
		gate <- struct{}{}
		<-done
		<-done
		waitIdle(q)

		allocs := testing.AllocsPerRun(100, func() {
			q.Add(ev1)
			q.Add(ev2)
			gate <- struct{}{}
			<-done
			<-done
			waitIdle(q)
		})
		if allocs != 0 {
			t.Fatalf("Queue 1->2->0 allocs/op = %v; want 0", allocs)
		}
		if cap(q.queue) == 0 || cap(q.queue) > maxRetainedQueueCap {
			t.Fatalf("Queue retained cap(queue) = %d; want in (0, %d]", cap(q.queue), maxRetainedQueueCap)
		}
	})

	t.Run("Wait_idle", func(t *testing.T) {
		var q ExecQueue
		defer q.Shutdown()
		ctx := context.Background()

		allocs := testing.AllocsPerRun(100, func() {
			if err := q.Wait(ctx); err != nil {
				t.Fatalf("Wait: %v", err)
			}
		})
		if allocs != 0 {
			t.Fatalf("Wait on idle queue allocs/op = %v; want 0", allocs)
		}
	})
}

func BenchmarkExecQueue010(b *testing.B) {
	var q ExecQueue
	defer q.Shutdown()
	q.Add(signalDone)
	<-benchDoneCh
	waitIdle(&q.q)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		q.Add(signalDone)
		<-benchDoneCh
		waitIdle(&q.q)
	}
}

func BenchmarkExecQueue120(b *testing.B) {
	var q ExecQueue
	defer q.Shutdown()
	q.Add(waitGateAndSignalDone)
	q.Add(signalDone)
	benchGateCh <- struct{}{}
	<-benchDoneCh
	<-benchDoneCh
	waitIdle(&q.q)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		q.Add(waitGateAndSignalDone)
		q.Add(signalDone)
		benchGateCh <- struct{}{}
		<-benchDoneCh
		<-benchDoneCh
		waitIdle(&q.q)
	}
}

type benchEvent struct {
	key [32]byte
	st  uint8
	at  time.Time
}

func BenchmarkQueue010(b *testing.B) {
	done := make(chan struct{}, 1)
	var sink uint8
	q := NewQueue(func(ev benchEvent) {
		if ev.at.IsZero() {
			sink ^= ev.key[0] ^ ev.st
		}
		done <- struct{}{}
	})
	defer q.Shutdown()

	ev := benchEvent{key: [32]byte{1}, st: 1}
	q.Add(ev)
	<-done
	waitIdle(q)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		q.Add(ev)
		<-done
		waitIdle(q)
	}
	_ = sink
}

func BenchmarkQueue120(b *testing.B) {
	gate := make(chan struct{}, 1)
	done := make(chan struct{}, 2)
	var sink uint8
	q := NewQueue(func(ev benchEvent) {
		if ev.st == 1 {
			<-gate
		}
		if ev.at.IsZero() {
			sink ^= ev.key[0] ^ ev.st
		}
		done <- struct{}{}
	})
	defer q.Shutdown()

	ev1 := benchEvent{key: [32]byte{1}, st: 1}
	ev2 := benchEvent{key: [32]byte{2}, st: 2}
	q.Add(ev1)
	q.Add(ev2)
	gate <- struct{}{}
	<-done
	<-done
	waitIdle(q)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		q.Add(ev1)
		q.Add(ev2)
		gate <- struct{}{}
		<-done
		<-done
		waitIdle(q)
	}
	_ = sink
}
