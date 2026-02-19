// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn

import (
	"fmt"
	"math"
	"slices"
	"testing"
	"unsafe"
)

func TestMaxNumberOfRequestsIsPow2(t *testing.T) {
	if floorPowerOfTwo(uint(maxNumberOfRequests)) != maxNumberOfRequests {
		t.Fatalf("maxNumberOfRRequests %d is not a power of two", maxNumberOfRequests)
	}
}

func TestFloorPowerOfTwo(t *testing.T) {
	tests := []struct {
		n    uint64
		want uint64
	}{
		{0, 0},
		{1, 1},
		{16, 16},
		{17, 16},
		{31, 16},
		{32, 32},
		{uint64(1 << 63), uint64(1 << 63)},
		{uint64(1<<64 - 1), uint64(1) << 63},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%x", tt.n), func(t *testing.T) {
			if got := floorPowerOfTwo(tt.n); got != tt.want {
				t.Fatalf("got %d; want %d", got, tt.want)
			}
		})
	}
}

func TestMaxRingBufferCapacity(t *testing.T) {
	tests := []struct {
		name         string
		dataSize     uint16
		maxBytes     uintptr
		wantCapacity uint32
		wantErr      bool
	}{
		{
			name:     "invalid/data-length-zero",
			dataSize: 0,
			maxBytes: 65536,
			wantErr:  true,
		},
		{
			name:     "invalid/max-bytes-too-small",
			dataSize: 512,
			maxBytes: requestStride(512) - 1, // less than one request
			wantErr:  true,
		},
		{
			name:     "invalid/max-bytes-too-large",
			dataSize: 512,
			maxBytes: maxRequestRingSize + 1,
			wantErr:  true,
		},
		{
			name:         "valid/exact-fit",
			dataSize:     512,
			maxBytes:     requestStride(512) * 16,
			wantCapacity: 16,
		},
		{
			name:         "valid/round-down",
			dataSize:     512,
			maxBytes:     65536, // can fit [0; 128) requests
			wantCapacity: 64,    // the max power of two that fits
		},
		{
			name:         "valid/max-requests",
			dataSize:     512,
			maxBytes:     1 << 30,             // can fit more than [maxNumberOfRequests]
			wantCapacity: maxNumberOfRequests, // but cannot exceed it
		},
		{
			name:         "valid/large-requests/exact-fit",
			dataSize:     math.MaxUint16,
			maxBytes:     requestStride(math.MaxUint16) * 8192,
			wantCapacity: 8192,
		},
		{
			name:         "valid/large-requests/round-down",
			dataSize:     math.MaxUint16,
			maxBytes:     requestStride(math.MaxUint16) * 8191, // can fit only 8191
			wantCapacity: 4096,                                 // the next lower power of two
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := maxRequestRingCapacity(tt.dataSize, tt.maxBytes)
			if (err != nil) != tt.wantErr {
				t.Fatalf("maxRequestRingCapacity error: got %v; want %v", err, tt.wantErr)
			}
			if got != tt.wantCapacity {
				t.Fatalf("maxRequestRingCapacity: got %v; want %v", got, tt.wantCapacity)
			}
		})
	}
}

func TestPreferredRequestRingSize(t *testing.T) {
	tests := []struct {
		name         string
		dataSize     uint16
		target       uintptr
		want         uintptr
		wantCapacity uint32
	}{
		{
			// 127 requests fit, so one more doubles the capacity.
			name:         "just-short-of-double",
			dataSize:     512,
			target:       requestStride(512)*128 - 1,
			want:         requestStride(512) * 128,
			wantCapacity: 128,
		},
		{
			name:         "within-an-eighth-of-double",
			dataSize:     512,
			target:       requestStride(512) * 120,
			want:         requestStride(512) * 128,
			wantCapacity: 128,
		},
		{
			name:         "too-far-from-double",
			dataSize:     512,
			target:       requestStride(512) * 100,
			want:         requestStride(512) * 100,
			wantCapacity: 64,
		},
		{
			name:         "exact-fit",
			dataSize:     512,
			target:       requestStride(512) * 64,
			want:         requestStride(512) * 64,
			wantCapacity: 64,
		},
		{
			name:     "less-than-one-request",
			dataSize: 512,
			target:   requestStride(512) - 1,
			want:     requestStride(512) - 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := preferredRequestRingSize(tt.dataSize, tt.target)
			if got != tt.want {
				t.Errorf("preferredRequestRingSize(%d, %d) = %d; want %d", tt.dataSize, tt.target, got, tt.want)
			}
			if tt.wantCapacity == 0 {
				return
			}
			gotCapacity, err := maxRequestRingCapacity(tt.dataSize, got)
			if err != nil {
				t.Fatalf("maxRequestRingCapacity: %v", err)
			}
			if gotCapacity != tt.wantCapacity {
				t.Errorf("capacity = %d; want %d", gotCapacity, tt.wantCapacity)
			}
		})
	}
}

func TestNewRingBuffer(t *testing.T) {
	tests := []struct {
		name           string
		dataSize       uint16
		maxSizeInBytes uintptr
		wantCapacity   uint32
		wantErr        bool
	}{
		{
			name:           "small-buffer",
			dataSize:       256,
			maxSizeInBytes: requestStride(256) * 4,
			wantCapacity:   4,
		},
		{
			name:           "large-buffer/small-requests",
			dataSize:       1280,
			maxSizeInBytes: requestStride(1280) * 8192,
			wantCapacity:   8192,
		},
		{
			name:           "large-buffer/large-requests",
			dataSize:       65535,
			maxSizeInBytes: requestStride(65535) * 32,
			wantCapacity:   32,
		},
		{
			// A multiple of the large page size, so large pages
			// are used if the test runs with SeLockMemoryPrivilege.
			name:           "large-buffer/large-page-multiple",
			dataSize:       1280,
			maxSizeInBytes: 4 << 20,
			wantCapacity:   uint32(floorPowerOfTwo((4 << 20) / requestStride(1280))),
		},
		{
			name:           "invalid/limit-too-small",
			dataSize:       256,
			maxSizeInBytes: 100,
			wantErr:        true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rb, err := newRequestRing(tt.dataSize, tt.maxSizeInBytes)
			if (err != nil) != tt.wantErr {
				t.Fatalf("newRequestRing error: got %v; wantErr %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			t.Cleanup(func() {
				if err := rb.Close(); err != nil {
					t.Fatalf("requestRing.Close() failed: %v", err)
				}
			})

			t.Logf("large pages: %v", rb.largePages)
			if gotCapacity := rb.Cap(); gotCapacity != tt.wantCapacity {
				t.Errorf("requestRing.Cap() = %v; want %v", gotCapacity, tt.wantCapacity)
			}
		})
	}
}

func TestRingBufferPeekAdvance(t *testing.T) {
	const capacity = 4
	rb := newTestRequestRing(t, 4, capacity)

	var acquired []*request
	for i := range capacity {
		if got := rb.Len(); got != uint32(i) {
			t.Fatalf("Len() = %d; want %d", got, i)
		}
		if rb.IsFull() {
			t.Fatalf("IsFull() = true with %d of %d requests in use", i, capacity)
		}
		// Peek does not acquire the request...
		req := rb.Peek()
		if again := rb.Peek(); again != req {
			t.Fatalf("Peek() = %p, then %p", req, again)
		}
		if slices.Contains(acquired, req) {
			t.Fatalf("Peek() returned request %p, which is in use", req)
		}
		// ...Advance does.
		rb.Advance()
		if last := rb.Last(); last != req {
			t.Fatalf("Last() = %p; want %p", last, req)
		}
		acquired = append(acquired, req)
	}
	if !rb.IsFull() {
		t.Fatal("IsFull() = false with all requests in use")
	}
	CheckPanic(t, true, func() { rb.Peek() })
	CheckPanic(t, true, func() { rb.Advance() })
}

func TestRingBufferSequential(t *testing.T) {
	const capacity = 16
	rb := newTestRequestRing(t, 4, capacity)

	// Acquire all requests. They must be adjacent in memory, in order.
	requests := acquireAll(rb)
	if len(requests) != capacity {
		t.Fatalf("acquired %d requests; want %d", len(requests), capacity)
	}
	for i, req := range requests {
		if want := rb.at(uint32(i)); req != want {
			t.Fatalf("request %d = %p; want %p", i, req, want)
		}
	}

	// Release them in order, a few at a time, and acquire again:
	// we must get the same requests in the same order, wrapping around.
	for round := range 3 {
		for i, wantReq := range requests {
			rb.Release(wantReq)
			gotReq := rb.Peek()
			rb.Advance()
			if gotReq != wantReq {
				t.Fatalf("round %d: acquired request %d = %p; want %p", round, i, gotReq, wantReq)
			}
		}
	}
}

func TestRingBufferRelease(t *testing.T) {
	const capacity = 4
	rb := newTestRequestRing(t, 4, capacity)
	other := newTestRequestRing(t, 4, capacity)

	checkLen := func(want uint32) {
		t.Helper()
		if got := rb.Len(); got != want {
			t.Fatalf("Len() = %d; want %d", got, want)
		}
	}

	// Nothing to release yet.
	CheckPanic(t, true, func() { rb.Release(rb.at(0)) })

	requests := acquireAll(rb)
	checkLen(4)

	// Releasing a request that is not the oldest in use,
	// or is not ours, must panic.
	CheckPanic(t, true, func() { rb.Release(requests[1]) })
	CheckPanic(t, true, func() { rb.Release(other.Peek()) })
	checkLen(4)

	// A released request is reused once the ring wraps around.
	rb.Release(requests[0])
	checkLen(3)
	CheckPanic(t, true, func() { rb.Release(requests[0]) })
	if got := rb.Peek(); got != requests[0] {
		t.Fatalf("Peek() = %p; want %p", got, requests[0])
	}
	rb.Advance()
	checkLen(4)

	for _, i := range []int{1, 2, 3, 0} {
		rb.Release(requests[i])
	}
	checkLen(0)
}

func TestRingBufferFromContext(t *testing.T) {
	const capacity = 4
	rb := newTestRequestRing(t, 4, capacity)
	for _, req := range acquireAll(rb) {
		if got := rb.FromContext(uintptr(unsafe.Pointer(req))); got != req {
			t.Errorf("FromContext(%p) = %p", req, got)
		}
	}
	first := uintptr(unsafe.Pointer(rb.at(0)))
	CheckPanic(t, true, func() { rb.FromContext(0) })
	CheckPanic(t, true, func() { rb.FromContext(first + 1) })
	CheckPanic(t, true, func() { rb.FromContext(first + uintptr(capacity)*rb.stride) })
}

// acquireAll acquires all available requests of rb, in order.
func acquireAll(rb *requestRing) []*request {
	var reqs []*request
	for !rb.IsFull() {
		reqs = append(reqs, rb.Peek())
		rb.Advance()
	}
	return reqs
}

// newTestRequestRing returns a new [requestRing] with the given per-request
// data size and power-of-two capacity. It is closed when the test ends.
func newTestRequestRing(t *testing.T, dataSize uint16, capacity uint32) *requestRing {
	t.Helper()
	rb, err := newRequestRing(dataSize, requestStride(dataSize)*uintptr(capacity))
	if err != nil {
		t.Fatalf("newRequestRing failed: %v", err)
	}
	if rb.Cap() != capacity {
		t.Fatalf("Cap() = %d; want %d", rb.Cap(), capacity)
	}
	t.Cleanup(func() { rb.Close() })
	return rb
}

// CheckPanic checks whether the given function panics or not,
// and fails the test if the result does not match wantPanic.
func CheckPanic(t *testing.T, wantPanic bool, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			if !wantPanic {
				t.Fatalf("unexpected panic: %v", r)
			}
		} else if wantPanic {
			t.Fatal("expected panic but none occurred")
		}
	}()
	fn()
}
