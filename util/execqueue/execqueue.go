// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package execqueue implements ordered asynchronous queues for executing work.
package execqueue

import (
	"context"
	"errors"

	"tailscale.com/syncs"
)

// maxRetainedQueueCap is the maximum backing slice capacity retained after a
// queue drains. Larger backing arrays are released so temporary bursts do not
// retain memory indefinitely.
const maxRetainedQueueCap = 16

var errExecQueueShutdown = errors.New("execqueue shut down")

// Queue is an ordered asynchronous queue that passes each enqueued value of
// type T to a single handler function on an on-demand goroutine.
//
// A Queue must be initialized with [NewQueue] or [Queue.Init] before calling
// [Queue.Add]. Calling [Queue.Wait], [Queue.Shutdown], or
// [Queue.ShutdownAndWait] on an uninitialized zero-value Queue is safe.
// A Queue must not be copied after first use or after [Queue.Init].
type Queue[T any] struct {
	mu         syncs.Mutex
	fn         func(T)
	runFunc    func()        // cached q.run method value to avoid per-launch closure alloc
	closedCh   chan struct{} // lazily allocated when waited on before Shutdown, then closed on Shutdown
	doneWaiter chan struct{} // non-nil while waiters are blocked on drain, then closed
	queue      []T
	first      T    // inline slot for the 0 -> 1 item
	closed     bool // whether Shutdown has been called
	inFlight   bool // whether a goroutine is running q.run
}

// NewQueue returns a new [Queue] that executes enqueued values with fn.
// It panics if fn is nil.
func NewQueue[T any](fn func(T)) *Queue[T] {
	q := new(Queue[T])
	q.Init(fn)
	return q
}

// Init configures q to execute enqueued values with fn.
// It must be called once before [Queue.Add] on a zero-value Queue.
// Init panics if fn is nil or if q has already been initialized.
func (q *Queue[T]) Init(fn func(T)) {
	if fn == nil {
		panic("execqueue: nil handler")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.fn != nil {
		panic("execqueue: Queue.Init called more than once")
	}
	q.fn = fn
	q.runFunc = q.run
}

// Add enqueues v for execution in FIFO order.
// It does nothing if the queue has been shut down.
// Add panics if q has not been initialized with [NewQueue] or [Queue.Init].
func (q *Queue[T]) Add(v T) {
	q.add(v, nil)
}

func (q *Queue[T]) add(v T, defaultFn func(T)) {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	if q.fn == nil {
		if defaultFn == nil {
			q.mu.Unlock()
			panic("execqueue: Queue.Add called before Init")
		}
		q.fn = defaultFn
	}
	if q.inFlight {
		q.queue = append(q.queue, v)
		q.mu.Unlock()
		return
	}
	q.inFlight = true
	q.first = v
	if q.runFunc == nil {
		q.runFunc = q.run
	}
	runFunc := q.runFunc
	q.mu.Unlock()
	go runFunc()
}

func (q *Queue[T]) run() {
	var zero T
	v := q.first
	q.first = zero
	q.fn(v)

	head := 0
	q.mu.Lock()
	for head < len(q.queue) && !q.closed {
		v := q.queue[head]
		q.queue[head] = zero
		head++
		if head == len(q.queue) {
			q.queue = q.queue[:0]
			head = 0
		} else if head*2 >= cap(q.queue) {
			n := copy(q.queue, q.queue[head:])
			clear(q.queue[max(n, head):])
			q.queue = q.queue[:n]
			head = 0
		}
		q.mu.Unlock()
		q.fn(v)
		q.mu.Lock()
	}
	q.inFlight = false
	if q.closed || cap(q.queue) > maxRetainedQueueCap {
		q.queue = nil
	}
	if q.doneWaiter != nil {
		close(q.doneWaiter)
		q.doneWaiter = nil
	}
	q.mu.Unlock()
}

func (q *Queue[T]) closeLocked() {
	if !q.closed {
		q.closed = true
		q.queue = nil
		if q.closedCh != nil {
			close(q.closedCh)
		}
	}
}

// Shutdown asynchronously signals the queue to stop.
func (q *Queue[T]) Shutdown() {
	q.mu.Lock()
	q.closeLocked()
	q.mu.Unlock()
}

// ShutdownAndWait signals the queue to stop, discards any queued
// values that have not started, and waits for the currently
// executing value, if any, to complete or ctx to expire.
//
// It must not be called while holding a lock that the handler
// may acquire, or it will not return until ctx expires.
func (q *Queue[T]) ShutdownAndWait(ctx context.Context) error {
	q.mu.Lock()
	q.closeLocked()
	waitCh := q.doneWaiter
	if q.inFlight && waitCh == nil {
		waitCh = make(chan struct{})
		q.doneWaiter = waitCh
	}
	q.mu.Unlock()

	if waitCh == nil {
		return nil
	}
	select {
	case <-waitCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Wait waits for the queue to be empty or shut down.
func (q *Queue[T]) Wait(ctx context.Context) error {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return errExecQueueShutdown
	}
	if !q.inFlight {
		q.mu.Unlock()
		return nil
	}
	waitCh := q.doneWaiter
	if waitCh == nil {
		waitCh = make(chan struct{})
		q.doneWaiter = waitCh
	}
	closedCh := q.closedCh
	if closedCh == nil {
		closedCh = make(chan struct{})
		q.closedCh = closedCh
	}
	q.mu.Unlock()

	select {
	case <-waitCh:
		return nil
	case <-closedCh:
		return errExecQueueShutdown
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ExecQueue is an ordered asynchronous queue for executing functions.
//
// The zero value is ready to use. An ExecQueue must not be copied after first use.
type ExecQueue struct {
	q Queue[func()]
}

func callFunc(f func()) {
	f()
}

// Add enqueues f to be executed in FIFO order.
// It does nothing if the queue has been shut down.
func (q *ExecQueue) Add(f func()) {
	q.q.add(f, callFunc)
}

// RunSync waits for the queue to be drained and then synchronously runs f.
// It returns an error if the queue is closed before f is run or ctx expires.
func (q *ExecQueue) RunSync(ctx context.Context, f func()) error {
	q.q.mu.Lock()
	if q.q.closed {
		q.q.mu.Unlock()
		return errExecQueueShutdown
	}
	closedCh := q.q.closedCh
	if closedCh == nil {
		closedCh = make(chan struct{})
		q.q.closedCh = closedCh
	}
	q.q.mu.Unlock()

	ch := make(chan struct{})
	q.Add(f)
	q.Add(func() { close(ch) })
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-closedCh:
		return errExecQueueShutdown
	}
}

// Shutdown asynchronously signals the queue to stop.
func (q *ExecQueue) Shutdown() {
	q.q.Shutdown()
}

// ShutdownAndWait signals the queue to stop, discards any queued
// functions that have not started, and waits for the currently
// executing function, if any, to complete or ctx to expire.
//
// It must not be called while holding a lock that a queued function
// may acquire, or it will not return until ctx expires.
func (q *ExecQueue) ShutdownAndWait(ctx context.Context) error {
	return q.q.ShutdownAndWait(ctx)
}

// Wait waits for the queue to be empty or shut down.
func (q *ExecQueue) Wait(ctx context.Context) error {
	return q.q.Wait(ctx)
}
