// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn

import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/tailscale/wireguard-go/conn/winrio"
	"golang.org/x/sys/windows"
	"tailscale.com/util/winutil"
)

// requestRing is a circular buffer of [request]s.
//
// Requests are acquired sequentially and must be released in the order
// they were acquired, which is the order in which RIO completes them.
//
// It is not safe for concurrent use.
type requestRing struct {
	capacity  uint32  // number of requests in the ring; always a power of two
	stride    uintptr // byte offset from one request to the next
	indexMask uint32  // masks an index to [0, capacity)

	base       unsafe.Pointer // base address of the ring buffer allocation
	size       uintptr        // size of the allocation in bytes
	buff       []byte         // a byte slice view of the allocated buffer
	largePages bool           // whether the allocation used large pages

	head uint32 // the oldest request in use, if any; apply &indexMask for indexing
	tail uint32 // the next request to acquire; apply &indexMask for indexing

	id winrio.BufferId
}

// When a memory buffer is registered with RIO, the virtual memory pages
// containing the buffer are locked into physical memory.
// Set hard limits to avoid excessive memory usage.
// TODO(nickkhyl): derive preferred values from system parameters?
const (
	maxRequestRingSize  = 1 << 30 // 1 GiB; arbitrary limit
	maxNumberOfRequests = 16384   // arbitrary power-of-two limit
)

// requestStride returns the byte offset from the start of one [request]
// in a [requestRing] to the start of the next, given the per-request data buffer length.
func requestStride(dataSize uint16) uintptr {
	return totalRequestSize(uintptr(dataSize))
}

// maxRequestRingCapacity returns the maximum ring buffer capacity,
// a power of two not exceeding [maxNumberOfRequests],
// that fits within maxBytes given the per-request data size.
//
// It returns an error if dataSize is zero, if maxBytes cannot hold
// at least one request, or if maxBytes exceeds [maxRequestRingSize].
func maxRequestRingCapacity(dataSize uint16, maxBytes uintptr) (uint32, error) {
	if dataSize == 0 {
		return 0, errors.New("the data size must not be zero")
	}
	stride := requestStride(dataSize)
	if maxBytes < stride {
		return 0, fmt.Errorf("cannot fit any requests within maxBytes %d", maxBytes)
	}
	if maxBytes > maxRequestRingSize {
		return 0, fmt.Errorf("maxBytes %d exceeds limit of %d", maxBytes, maxRequestRingSize)
	}
	return uint32(min(floorPowerOfTwo(maxBytes/stride), maxNumberOfRequests)), nil
}

const (
	// seLockMemoryPrivilege is the name of the Windows privilege required to allocate large pages.
	seLockMemoryPrivilege = "SeLockMemoryPrivilege"
)

// newRequestRing creates a ring buffer of up to maxBytes bytes,
// with each element representing a RIO request backed by a data buffer
// of dataSize bytes.
//
// It determines the buffer capacity as the maximum power-of-two number
// of requests that fits within the allocation size limit, using large
// pages when possible.
//
// If the allocation fails due to insufficient memory, it retries
// with progressively smaller sizes until it succeeds or cannot fit
// at least one request.
//
// The returned buffer is registered with RIO and must be closed with
// [requestRing.Close] to unregister it and free the memory.
func newRequestRing(dataSize uint16, maxBytes uintptr) (_ *requestRing, err error) {
	rb := &requestRing{
		stride: requestStride(dataSize),
	}
	defer func() {
		if err != nil {
			rb.Close()
		}
	}()

	// The SeLockMemoryPrivilege privilege is required to allocate large pages.
	// By default, this privilege can be requested only by processes
	// running as Local System, such as the Tailscale service,
	// and is not available to regular user processes (e.g., when running tests).
	// If enabling the privilege fails, we fall back to normal pages.
	// For testing, you can grant the privilege to your user account
	// using the Local Security Policy management console (secpol.msc).
	//
	// We only enable it once we know that the ring can use large pages,
	// which is when its size, rounded up to a multiple of the large
	// page size, does not exceed maxBytes.
	largePageSize := windows.GetLargePageMinimum() // 0 means "do not use large pages"
	var dropPrivs func()
	defer func() {
		if dropPrivs != nil {
			dropPrivs()
		}
	}()

loop:
	for {
		capacity, err := maxRequestRingCapacity(dataSize, maxBytes)
		if err != nil {
			// The requested parameters are invalid.
			return nil, err
		}

		rb.capacity = uint32(capacity)
		rb.indexMask = uint32(capacity - 1)
		rb.size = rb.stride * uintptr(capacity)

		var largePageFlags uint32
		if largePageSize != 0 {
			if alignedSize := alignUp(rb.size, largePageSize); alignedSize <= maxBytes {
				if dropPrivs == nil {
					dropPrivs, err = winutil.EnableCurrentThreadPrivilege(seLockMemoryPrivilege)
				}
				if err == nil {
					largePageFlags = windows.MEM_LARGE_PAGES
					rb.size = alignedSize
				} else {
					largePageSize = 0
				}
			}
		}

		ptr, err := windows.VirtualAlloc(
			0, // no preferred address
			rb.size,
			windows.MEM_COMMIT|windows.MEM_RESERVE|largePageFlags,
			windows.PAGE_READWRITE,
		)
		switch {
		case err == nil:
			// Allocation succeeded.
			rb.base = unsafe.Add(unsafe.Pointer(nil), ptr)
			rb.buff = unsafe.Slice((*byte)(rb.base), rb.size)
			rb.largePages = largePageFlags != 0
			break loop
		case largePageFlags != 0:
			// Cannot use large pages, try again without them.
			largePageSize = 0
			continue
		case err == windows.ERROR_NOT_ENOUGH_MEMORY, err == windows.ERROR_COMMITMENT_LIMIT:
			// Try again with a smaller buffer.
			maxBytes /= 2
			continue
		default:
			return nil, fmt.Errorf("failed to allocate request ring buffer: %w", err)
		}
	}

	// The actual RIO initialization is guarded by [sync.Once], and we usually
	// perform it much earlier. We check it here as well to ensure that calling
	// [winrio.RegisterPointer] won't panic (e.g., in tests).
	if err := Initialize(); err != nil {
		return nil, err
	}

	// Register the allocated buffer with RIO.
	if rb.id, err = winrio.RegisterPointer(rb.base, uint32(rb.size)); err != nil {
		return nil, fmt.Errorf("failed to register request ring buffer with RIO: %w", err)
	}

	// Initialize each request in the ring.
	for i := uintptr(0); i < uintptr(rb.capacity); i++ {
		_, bytesUsed, ok := unsafeMapRequest(rb.id, rb.buff, i*rb.stride, uintptr(dataSize))
		if !ok || bytesUsed != rb.stride {
			// This should never happen.
			panic("failed to map request in newly created request ring")
		}
	}
	return rb, nil
}

// preferredRequestRingSize returns the maximum size, in bytes, to use for
// a ring of requests with dataSize-byte data buffers, given a target size.
//
// The capacity of a ring is a power of two, so a ring limited to target bytes
// may end up using little more than half of them. If exceeding the target
// by at most 1/8 doubles the capacity, it returns that larger size.
// Otherwise, it returns target.
func preferredRequestRingSize(dataSize uint16, target uintptr) uintptr {
	stride := requestStride(dataSize)
	capacity := floorPowerOfTwo(target / stride)
	if larger := 2 * capacity * stride; capacity != 0 && larger <= target+target/8 {
		return larger
	}
	return target
}

// Cap returns the total number of requests the ring can hold.
func (rb *requestRing) Cap() uint32 {
	return rb.capacity
}

// Len returns the number requests currently in use (acquired and not yet released).
func (rb *requestRing) Len() uint32 {
	return rb.tail - rb.head
}

// IsFull reports whether all requests are currently in use.
func (rb *requestRing) IsFull() bool {
	return rb.Len() == rb.capacity
}

// Peek returns the next unused request without acquiring it.
// It panics if [requestRing.IsFull] reports true.
func (rb *requestRing) Peek() *request {
	if rb.IsFull() {
		panic("ring is full")
	}
	req := rb.at(rb.tail)
	req.Reset()
	return req
}

// Advance acquires the request returned by [requestRing.Peek].
// It panics if [requestRing.IsFull] reports true.
func (rb *requestRing) Advance() {
	if rb.IsFull() {
		panic("ring is full")
	}
	rb.tail++
}

// Last returns the most recently acquired request.
func (rb *requestRing) Last() *request {
	return rb.at(rb.tail - 1)
}

// at returns the request with the given index, modulo the capacity.
func (rb *requestRing) at(index uint32) *request {
	return (*request)(unsafe.Add(rb.base, uintptr(index&rb.indexMask)*rb.stride))
}

// Release marks req, which must be the oldest request in use, as unused.
// It panics otherwise.
func (rb *requestRing) Release(req *request) {
	if rb.Len() == 0 || req != rb.at(rb.head) {
		panic("ring: releasing a request that is not the oldest in use")
	}
	rb.head++
}

// Index returns the index of req, which must be one of the ring's requests,
// in the range [0, [requestRing.Cap]). It panics otherwise.
func (rb *requestRing) Index(req *request) uint32 {
	index, ok := rb.indexOf(uintptr(unsafe.Pointer(req)))
	if !ok {
		panic("ring: not a ring request")
	}
	return index
}

// FromContext returns the request that passed the given RIO request context
// to [request.PostSend] or [request.PostReceive], that is, its own address.
// It panics if the context is not the address of one of the ring's requests.
func (rb *requestRing) FromContext(requestContext uintptr) *request {
	index, ok := rb.indexOf(requestContext)
	if !ok {
		panic("ring: invalid request context")
	}
	return rb.at(index)
}

// indexOf returns the index of the request at the given address,
// and whether it is the address of one of the ring's requests.
func (rb *requestRing) indexOf(addr uintptr) (index uint32, ok bool) {
	offset := addr - uintptr(rb.base)
	if offset >= uintptr(rb.capacity)*rb.stride || offset%rb.stride != 0 {
		return 0, false
	}
	return uint32(offset / rb.stride), true
}

// Close frees the memory allocated for the request ring.
func (rb *requestRing) Close() error {
	if rb.id != 0 {
		winrio.DeregisterBuffer(rb.id)
		rb.id = 0
	}

	if rb.base != nil {
		if err := windows.VirtualFree(uintptr(rb.base), 0, windows.MEM_RELEASE); err != nil {
			return fmt.Errorf("failed to free request ring buffer: %w", err)
		}
		rb.base = nil
	}
	return nil
}
