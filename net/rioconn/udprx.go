// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/tailscale/wireguard-go/conn/winrio"
	"golang.org/x/sys/windows"
	"tailscale.com/net/batching"
)

// udpRx is the receive half of [UDPConn].
//
// Its exported methods are safe for concurrent use.
// The caller must ensure that the connection is not closed
// while any unexported methods are in flight, unless
// otherwise specified by the method.
type udpRx struct {
	udpNx
	useURO bool // whether URO is enabled
	// pendingResultIdx is the index in [udpNx.results]
	// of the next pending result to process.
	pendingResultIdx int
	// pendingResultOffset is the offset into the pending result's data.
	// It is used when the result contains coalesced packets and only
	// part of the data has been processed and returned to the caller.
	pendingResultOffset int
}

// init initializes the receive half of a [UDPConn] with the
// specified underlying connection and options.
func (rx *udpRx) init(conn *conn, options UDPConfig) error {
	var dataSize uint16
	uro := options.URO()
	if uro.Enabled() {
		// Enable URO, unless the system does not support it.
		err := SetSockOption(conn, windows.IPPROTO_UDP,
			windows.UDP_RECV_MAX_COALESCED_SIZE,
			uint32(uro.MaxCoalesceSize()),
		)
		rx.useURO = err == nil
	}
	if rx.useURO {
		// When URO is enabled, the data buffer for each receive request
		// must be large enough to hold multiple coalesced packets up
		// to the maximum coalescing size, or a single packet up to
		// the maximum payload size, whichever is larger.
		dataSize = max(uro.MaxCoalesceSize(), options.Rx().MaxPayloadLen())
	} else {
		// Otherwise, the data buffer for each receive request only needs
		// to hold a single packet's payload.
		dataSize = min(options.Rx().MaxPayloadLen(), MaxUDPPayload)
	}
	if err := rx.udpNx.init(conn, dataSize, options.Rx().ringSize(dataSize)); err != nil {
		return fmt.Errorf("failed to initialize udpRx: %w", err)
	}
	return nil
}

// ReadBatch implements [batching.Conn.ReadBatch] by reading datagrams
// into slab and describing them in packets.
// It returns the number of populated packet descriptors.
//
// Unlike [batching.Conn.ReadBatch], it does not require the slab to have
// a length >= [batching.ReadSlabMultiple], or packets to have a length >=
// [batching.MinimumReadBatchSize], although shorter ones hold fewer packets.
// A packet that does not fit in the whole slab is discarded
// and reported as zero-length.
func (rx *udpRx) ReadBatch(slab []byte, packets []batching.ReceivedPacket) (n int, err error) {
	if len(packets) == 0 {
		return 0, nil
	}
	// Prevent the connection from closing while in use.
	if err := rx.conn.acquire(); err != nil {
		return 0, &net.OpError{Op: "read", Net: rx.conn.Network(), Source: rx.conn.LocalAddr(), Err: err}
	}
	defer rx.conn.release()

	rx.mu.Lock()
	defer rx.mu.Unlock()
	// Post the receive requests that a previous read failed to post, if any.
	postErr := rx.postReceiveRequestsLocked()
	// Keep trying to read until we get at least one packet or an error.
	for n == 0 && err == nil {
		// We only wait for the close notification when there are
		// no completions to process, which may not happen for a while.
		if rx.conn.IsClosed() {
			err = net.ErrClosed
			break
		}
		// If posting fails, return the packets we have already received, if any,
		// and the error otherwise. Do not wait for more, as there may be
		// no outstanding requests. The next read tries to post again.
		if postErr != nil && !rx.dequeueCompletionsLocked() {
			err = postErr
			break
		}
		if err = rx.awaitCompletionsLocked(); err != nil {
			break
		}
		n, err = rx.processCompletionsLocked(slab, packets)
		// Always post the receive requests released above, even if an error
		// occurred or all packets were skipped, so that we do not run out
		// of outstanding requests.
		postErr = rx.postReceiveRequestsLocked()
	}
	if err != nil {
		return 0, &net.OpError{Op: "read", Net: rx.conn.Network(), Source: rx.conn.LocalAddr(), Err: err}
	}
	return n, nil
}

// ReadFromUDPAddrPort implements [nettype.PacketConn.ReadFromUDPAddrPort].
//
// Unlike [batching.Conn.ReadFromUDPAddrPort], it does not fail,
// and can be used interchangeably with [udpRx.ReadBatch].
// A packet that does not fit in p is discarded and reported as zero-length.
func (rx *udpRx) ReadFromUDPAddrPort(p []byte) (n int, addr netip.AddrPort, err error) {
	var packets [1]batching.ReceivedPacket
	numPackets, err := rx.ReadBatch(p, packets[:])
	if numPackets != 0 {
		n = packets[0].Size
		addr = packets[0].Source
	}
	return n, addr, err
}

// ReadFrom implements [net.PacketConn.ReadFrom].
func (rx *udpRx) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, addrPort, err := rx.ReadFromUDPAddrPort(p)
	if addrPort.IsValid() {
		addr = net.UDPAddrFromAddrPort(addrPort)
	}
	return n, addr, err
}

// postReceiveRequests posts available receive requests to the
// RIO request queue. The caller must ensure that the connection
// is not closed until this call returns.
func (rx *udpRx) postReceiveRequests() error {
	rx.mu.Lock()
	defer rx.mu.Unlock()
	return rx.postReceiveRequestsLocked()
}

// postReceiveRequestsLocked posts all available receive requests
// to the RIO request queue.
// rx.mu must be held.
func (rx *udpRx) postReceiveRequestsLocked() (err error) {
	return rx.conn.postReceiveRequests(rx.requests)
}

// awaitCompletionsLocked dequeues completed receive requests, returning when
// there's at least one completion to process, the connection is closed,
// or an error occurs.
// rx.mu must be held.
func (rx *udpRx) awaitCompletionsLocked() error {
	for !rx.dequeueCompletionsLocked() {
		// Wait for more, and try dequeueing them again.
		if err := rx.waitForCompletionsLocked(windows.INFINITE); err != nil {
			return err
		}
	}
	return nil
}

// dequeueCompletionsLocked dequeues completed receive requests, unless some
// of those it dequeued earlier have not been fully processed yet.
// It reports whether there are completions to process, and does not wait.
// rx.mu must be held.
func (rx *udpRx) dequeueCompletionsLocked() bool {
	if rx.pendingResultIdx < len(rx.results) {
		return true
	}
	count := winrio.DequeueCompletion(rx.cq, rx.results[:cap(rx.results)])
	rx.results = rx.results[:count]
	rx.pendingResultIdx = 0
	rx.pendingResultOffset = 0
	return count != 0
}

// processCompletionsLocked processes completed receive requests,
// copying the received packets into slab and describing them in packets.
// It stops when it runs out of completed requests, packet descriptors,
// or space in the slab, and returns the number of populated packet descriptors.
// It returns an error only if no packet descriptors were populated.
// rx.mu must be held.
func (rx *udpRx) processCompletionsLocked(slab []byte, packets []batching.ReceivedPacket) (n int, err error) {
	slabOffset := 0
	for rx.pendingResultIdx < len(rx.results) && n < len(packets) {
		res := &rx.results[rx.pendingResultIdx]
		req := rx.requests.FromContext(uintptr(res.RequestContext))
		r, err := req.CompleteReceive(res.Status, res.BytesTransferred)
		if err == windows.WSAEMSGSIZE {
			// The packet is larger than [RxConfig.MaxPayloadLen].
			// Skip it and try to process the next one, if any.
			rx.releasePendingResultLocked(req)
			continue
		}
		var source netip.AddrPort
		if err == nil {
			if source, err = r.RemoteAddrPort(); err != nil {
				err = fmt.Errorf("invalid remote address: %w", err)
			}
		}
		if err != nil {
			if n != 0 {
				// Return the packets read so far,
				// and leave the error for the next read.
				break
			}
			// Otherwise, skip the packet and return the error to the caller.
			rx.releasePendingResultLocked(req)
			return 0, err
		}

		var packetSize uint32
		if rx.useURO {
			// When URO is enabled, the result may contain multiple coalesced packets,
			// so we need to get the size of the first packet to know how to split them.
			packetSize = r.ControlMessages().GetUInt32(windows.IPPROTO_UDP, windows.UDP_COALESCED_INFO)
		}
		packetsProcessed, bytesProcessed := splitCoalescedPackets(
			source, r.Bytes()[rx.pendingResultOffset:], int(packetSize),
			slab, slabOffset, packets[n:],
		)
		if packetsProcessed == 0 {
			break // no more space in the slab; leave the rest for the next read
		}
		n += packetsProcessed
		slabOffset = packets[n-1].Offset + packets[n-1].Size
		rx.pendingResultOffset += bytesProcessed
		if rx.pendingResultOffset >= r.Len() {
			rx.releasePendingResultLocked(req)
		}
	}
	return n, nil
}

// releasePendingResultLocked releases req, the request of the pending result,
// and moves on to the next result.
// rx.mu must be held.
func (rx *udpRx) releasePendingResultLocked(req *request) {
	rx.requests.Release(req)
	rx.pendingResultIdx++
	rx.pendingResultOffset = 0
}
