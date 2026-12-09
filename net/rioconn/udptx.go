// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package rioconn

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/tailscale/wireguard-go/conn/winrio"
	"golang.org/x/sys/windows"
	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
)

// txStallTimeout is how long a write waits for a send request to complete
// when all of them are in flight, before it drops the packets.
const txStallTimeout = 100 * time.Millisecond

// errSendStalled is the error of the writes that drop
// packets while the system is not completing sends.
var errSendStalled = fmt.Errorf("%w: %w", neterror.ErrUDPSendStalled, windows.WSAENOBUFS)

// udpTx is the transmit half of [UDPConn].
//
// Its exported methods are safe for concurrent use.
// The caller must ensure that the connection is not closed
// while any unexported methods are in flight, unless
// otherwise specified by the method.
type udpTx struct {
	udpNx
	errorHandler func(dst netip.AddrPort, err error) // or nil
	// dsts are the destinations of the send requests in flight, by request
	// index, as passed to the write. It is nil if errorHandler is nil.
	dsts []netip.AddrPort

	maxCoalescedPackets int  // the maximum number of coalesced packets, or 0 if no limit
	maxCoalescedBytes   int  // the maximum total length of coalesced packets, or 0 if no limit
	stalled             bool // whether a write timed out waiting for a send request to complete
}

// init initializes the transmit half of a [UDPConn] with the
// specified underlying connection and options.
func (tx *udpTx) init(conn *conn, options UDPConfig) error {
	var dataSize uint16
	if uso := options.USO(); uso.Enabled() {
		// When USO is enabled, the request's data buffer may need to
		// hold multiple coalesced packets up to the maximum offload size,
		// or a single packet up to the maximum payload size, whichever is larger.
		dataSize = max(options.Tx().MaxPayloadLen(), uso.MaxOffloadSize())
		tx.maxCoalescedBytes = int(uso.MaxOffloadSize())
		tx.maxCoalescedPackets = uso.MaxSegments()
	} else {
		// Otherwise, the data buffer for each send request only needs to hold
		// a single packet's payload.
		dataSize = min(options.Tx().MaxPayloadLen(), MaxUDPPayload)
		tx.maxCoalescedPackets = 1
	}
	if err := tx.udpNx.init(conn, dataSize, options.Tx().ringSize(dataSize)); err != nil {
		return fmt.Errorf("failed to initialize udpTx: %w", err)
	}
	if tx.errorHandler = options.Tx().errorHandler; tx.errorHandler != nil {
		tx.dsts = make([]netip.AddrPort, tx.requests.Cap())
	}
	return nil
}

// WriteBatchTo implements [batching.Conn.WriteBatchTo] by writing
// buffs to the specified remote address.
//
// If geneve.VNI.IsSet(), then geneve is encoded into the space preceding
// offset, and offset must equal [packet.GeneveFixedHeaderLength].
// Otherwise, the space preceding offset is ignored.
//
// The system sends the packets after WriteBatchTo returns, and reports
// those it fails to send to the [TxErrorHandler], if any.
//
// If the system rejects a send of coalesced packets, WriteBatchTo stops
// coalescing, sends the packets one by one, and returns
// a [neterror.ErrUDPGSODisabled] that wraps the error of doing so, if any.
// If the system rejects it after WriteBatchTo has returned,
// the [TxErrorHandler] receives the [neterror.ErrUDPGSODisabled].
//
// If the system stops completing sends, WriteBatchTo drops the packets
// it has no send requests for and returns an error that is both
// [neterror.ErrUDPSendStalled] and [windows.WSAENOBUFS].
func (tx *udpTx) WriteBatchTo(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, offset int) error {
	return tx.writeTo(buffs, addr, geneve, offset, false)
}

// writeTo implements [udpTx.WriteBatchTo] and [udpTx.WriteToUDPAddrPort].
// If immediate is true, it also returns the error of the last send request
// if that request fails right away.
func (tx *udpTx) writeTo(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, offset int, immediate bool) error {
	dst := addr // as the caller knows it
	switch ip := addr.Addr(); {
	case tx.conn.Family() == windows.AF_INET && ip.Is4In6():
		// An IPv4 socket cannot send to an IPv4-mapped IPv6 address,
		// which is what [net.UDPAddr.AddrPort] returns for a 16-byte IPv4 address.
		addr = netip.AddrPortFrom(ip.Unmap(), addr.Port())
	case tx.conn.IsDualStack() && ip.Is4():
		// Convert to an IPv4-mapped IPv6 address
		addr = netip.AddrPortFrom(netip.AddrFrom16(ip.As16()), addr.Port())
	}
	if err := tx.writeBatchTo(buffs, addr, dst, geneve, offset, immediate); err != nil {
		return &net.OpError{Op: "write", Net: tx.conn.Network(), Source: tx.conn.LocalAddr(), Addr: net.UDPAddrFromAddrPort(dst), Err: err}
	}
	return nil
}

// writeBatchTo implements [udpTx.writeTo]. It returns an
// error if the connection is already closed and prevents the
// connection from closing until it returns.
//
// It sends the packets to addr, and reports the ones the system fails
// to send to the [TxErrorHandler] as sent to dst, the address that
// the caller passed and addr was derived from.
func (tx *udpTx) writeBatchTo(buffs [][]byte, addr, dst netip.AddrPort, geneve packet.GeneveHeader, offset int, immediate bool) (err error) {
	if len(buffs) == 0 {
		return nil
	}

	raddr, err := rawSockaddrFromAddrPort(addr)
	if err != nil {
		return fmt.Errorf("failed to convert address: %w", err)
	}

	// Prevent the connection from closing while in use.
	if err := tx.conn.acquire(); err != nil {
		return err
	}
	defer tx.conn.release()

	tx.mu.Lock()
	defer tx.mu.Unlock()

	n := 0
	var usoRejectedErr error // non-nil if the system rejected a send of coalesced packets
	defer func() {
		if n != 0 {
			if commitErr := tx.conn.commitSendRequests(); commitErr != nil {
				err = errors.Join(err, commitErr)
			}
		}
		if usoRejectedErr != nil {
			err = neterror.ErrUDPGSODisabled{OnLaddr: tx.conn.LocalAddr().String(), RetryErr: err, Cause: usoRejectedErr}
		}
	}()

	// Reclaim the requests that have completed since the last write.
	tx.processCompletionsLocked(nil)

	for n < len(buffs) {
		if tx.conn.IsClosed() {
			return net.ErrClosed
		}
		if tx.requests.IsFull() {
			if err := tx.awaitUnusedRequestLocked(); err != nil {
				return err
			}
		}

		req := tx.requests.Peek()
		w := req.Writer()
		w.SetRemoteAddr(raddr)
		if tx.dsts != nil {
			tx.dsts[tx.requests.Index(req)] = dst
		}

		buf := w.Reserve(w.Cap()) // reserve the entire buffer
		packets, bytes, packetSize, err := coalescePackets(
			buf, geneve, buffs[n:], offset,
			tx.maxCoalescedPackets,
			tx.maxCoalescedBytes,
		)
		w.SetLen(bytes) // shrink the buffer to the actual number of bytes coalesced
		if err != nil {
			return err
		}
		if packets == 0 {
			return io.ErrNoProgress
		}

		if packets > 1 {
			if err := w.ControlMessages().AppendUInt32(windows.IPPROTO_UDP, windows.UDP_SEND_MSG_SIZE, uint32(packetSize)); err != nil {
				return fmt.Errorf("failed to append UDP_SEND_MSG_SIZE cmsg: %w", err)
			}
		}
		if err = tx.conn.postSendRequest(req, winrio.MsgDefer); err != nil {
			if packets > 1 && tx.disableUSOIfRejectedLocked(err) {
				usoRejectedErr = err
				continue // send the packets one by one
			}
			return fmt.Errorf("failed to post send request: %w", err)
		}

		tx.requests.Advance() // advance after posting the request
		n += packets
	}
	if !immediate {
		return nil
	}
	n = 0 // committed below
	if err := tx.conn.commitSendRequests(); err != nil {
		return err
	}
	// Return the error of the request we have just committed if the system
	// has already completed it. That is the case when it cannot send the
	// packet at all, for example for the lack of a route to the destination,
	// and no earlier send is still pending.
	//
	// We do not wait for the request to complete. That may take as long as
	// it takes the system to resolve the next hop's address, and nothing
	// else could be sent meanwhile. An error reported later goes to
	// the [TxErrorHandler], if any.
	return tx.processCompletionsLocked(tx.requests.Last())
}

// WriteToUDPAddrPort implements [nettype.PacketConn.WriteToUDPAddrPort].
//
// It returns the error of the send if the system has failed it by the time
// the call returns. That is the case when the system cannot send the packet
// at all, for example for the lack of a route to addr, unless an earlier send
// is still pending, as the system completes sends in order.
// Otherwise, the error, if any, goes to the [TxErrorHandler].
// So, unlike with a regular socket, a nil error does not mean
// that the system has accepted the packet.
func (tx *udpTx) WriteToUDPAddrPort(p []byte, addr netip.AddrPort) (n int, err error) {
	if err := tx.writeTo([][]byte{p}, addr, packet.GeneveHeader{}, 0, true); err != nil {
		return 0, err
	}
	return len(p), nil
}

// WriteTo implements [net.PacketConn.WriteTo].
func (tx *udpTx) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, &net.OpError{
			Op:     "write",
			Net:    tx.conn.Network(),
			Source: tx.conn.LocalAddr(),
			Addr:   addr,
			Err:    net.InvalidAddrError("address is not a *net.UDPAddr"),
		}
	}
	return tx.WriteToUDPAddrPort(p, udpAddr.AddrPort())
}

// awaitUnusedRequestLocked waits until at least one of the send requests,
// all of which are in flight, completes and can be reused,
// or until the connection is closed.
//
// It returns [errSendStalled] if none completes within [txStallTimeout],
// and then right away until one does. That happens when a send is pending,
// for example until the system resolves an on-link address, as RIO
// completes the sends on a socket in order.
//
// tx.mu must be held, and the caller must ensure that the connection
// is not closed until this call returns.
func (tx *udpTx) awaitUnusedRequestLocked() error {
	for {
		if tx.processCompletionsLocked(nil); !tx.requests.IsFull() {
			return nil
		}
		if tx.stalled {
			return errSendStalled
		}
		// Commit any deferred sends and wait for some of them to complete.
		if err := tx.conn.commitSendRequests(); err != nil {
			return err
		}
		switch err := tx.waitForCompletionsLocked(uint32(txStallTimeout.Milliseconds())); {
		case errors.Is(err, os.ErrDeadlineExceeded):
			tx.stalled = true
			return errSendStalled
		case err != nil:
			return err
		}
	}
}

// processCompletionsLocked dequeues and processes
// the send requests that have completed so far.
//
// If awaited is one of them, it returns the error awaited completed with,
// if any, instead of reporting it to the [TxErrorHandler].
//
// tx.mu must be held.
func (tx *udpTx) processCompletionsLocked(awaited *request) (awaitedErr error) {
	count := winrio.DequeueCompletion(tx.cq, tx.results[:cap(tx.results)])
	if count != 0 {
		tx.stalled = false
	}
	for _, res := range tx.results[:count] {
		req := tx.requests.FromContext(uintptr(res.RequestContext))
		coalesced := !req.control.Empty()
		err := req.CompleteSend(res.Status, res.BytesTransferred)
		if coalesced && tx.disableUSOIfRejectedLocked(err) {
			err = neterror.ErrUDPGSODisabled{OnLaddr: tx.conn.LocalAddr().String(), RetryErr: err, Cause: err}
		}
		switch {
		case req == awaited:
			awaitedErr = err
		case err != nil && tx.errorHandler != nil:
			// The write that queued the packet has already returned,
			// so all we can do is tell the handler.
			tx.errorHandler(tx.dsts[tx.requests.Index(req)], err)
		}
		tx.requests.Release(req)
	}
	return awaitedErr
}

// usoSupported reports whether the system supports USO on conn's socket.
func usoSupported(conn *conn) bool {
	var err error
	controlErr := conn.rawControl(func(s uintptr) {
		_, err = windows.GetsockoptInt(windows.Handle(s), windows.IPPROTO_UDP, windows.UDP_SEND_MSG_SIZE)
	})
	return controlErr == nil && err == nil
}

// disableUSOIfRejectedLocked stops coalescing packets if err, the error
// of a send of coalesced packets, means that the system does not accept
// such sends. It reports whether it did, which is not the case
// if it has already stopped coalescing.
//
// tx.mu must be held.
func (tx *udpTx) disableUSOIfRejectedLocked(err error) bool {
	if tx.maxCoalescedPackets == 1 {
		return false
	}
	// TODO(nickkhyl): confirm the errors on a system that rejects
	// coalesced sends. The ones below are those it fails socket options
	// and control messages it does not support with.
	switch {
	case errors.Is(err, windows.WSAEINVAL),
		errors.Is(err, windows.WSAENOPROTOOPT),
		errors.Is(err, windows.WSAEOPNOTSUPP):
		tx.maxCoalescedPackets = 1
		return true
	}
	return false
}
