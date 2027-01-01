// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package batching

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"tailscale.com/control/controlknobs"
	"tailscale.com/envknob"
	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
	"tailscale.com/types/nettype"
)

var (
	// [windowsBatchingConn] implements [Conn].
	_ Conn = (*windowsBatchingConn)(nil)
)

const (
	// udpSegmentMaxDatagrams caps the number of datagrams coalesced into a
	// single Windows USO (UDP_SEND_MSG_SIZE) send, matching Linux's GSO limit
	// and staying within MinimumReadBatchSize (64).
	udpSegmentMaxDatagrams = 64

	// Maximum UDP payload lengths before EMSGSIZE.
	maxIPv4PayloadLen = 1<<16 - 1 - 20 - 8
	maxIPv6PayloadLen = 1<<16 - 1 - 8

	// rxControlBufSize provides ample room for UDP_COALESCED_INFO and any
	// auxiliary control messages returned by WSARecvMsg.
	rxControlBufSize = 128

	// fionread is Winsock's FIONREAD ioctl code (IOC_OUT | (4 << 16) | ('f' << 8) | 127),
	// returning the number of bytes immediately readable from a UDP socket.
	fionread = 0x4004667F
)

// WSACMSGHDR alignment helpers matching Winsock's ws2def.h macros:
//   - WSA_CMSGHDR_ALIGN(len): align to TYPE_ALIGNMENT(WSACMSGHDR)
//   - WSA_CMSGDATA_ALIGN(len): align to MAX_NATURAL_ALIGNMENT (sizeof(uintptr))
//   - WSA_CMSG_LEN(len): WSA_CMSGDATA_ALIGN(sizeof(WSACMSGHDR)) + len
//   - WSA_CMSG_SPACE(len): WSA_CMSGDATA_ALIGN(sizeof(WSACMSGHDR)) + WSA_CMSGHDR_ALIGN(len)
const (
	wsaCmsgHdrSize    = unsafe.Sizeof(windows.WSACMSGHDR{})
	wsaCmsgHdrAlign   = unsafe.Alignof(windows.WSACMSGHDR{})
	wsaCmsgDataAlign  = unsafe.Sizeof(uintptr(0))
	wsaCmsgDataOffset = (wsaCmsgHdrSize + wsaCmsgDataAlign - 1) &^ (wsaCmsgDataAlign - 1)
	wsaCmsgLen4       = wsaCmsgDataOffset + 4
	wsaCmsgSpace4     = wsaCmsgDataOffset + ((4 + wsaCmsgHdrAlign - 1) &^ (wsaCmsgHdrAlign - 1))
)

func alignUp(n, align uintptr) uintptr {
	return (n + align - 1) &^ (align - 1)
}

// setUSOSizeInControl encodes a Windows UDP_SEND_MSG_SIZE control message
// (DWORD / uint32 segment size) into *control without allocating.
func setUSOSizeInControl(control *[]byte, segSize uint32) {
	if cap(*control) < int(wsaCmsgSpace4) {
		*control = (*control)[:0]
		return
	}
	buf := (*control)[:wsaCmsgSpace4]
	clear(buf)
	hdr := (*windows.WSACMSGHDR)(unsafe.Pointer(&buf[0]))
	hdr.Len = wsaCmsgLen4
	hdr.Level = windows.IPPROTO_UDP
	hdr.Type = windows.UDP_SEND_MSG_SIZE
	binary.NativeEndian.PutUint32(buf[wsaCmsgDataOffset:wsaCmsgDataOffset+4], segSize)
	*control = buf
}

// getUROSizeFromControl extracts the DWORD segment size from a Windows
// UDP_COALESCED_INFO control message in oob. If no UDP_COALESCED_INFO message
// is present, it returns 0, nil.
func getUROSizeFromControl(oob []byte) (int, error) {
	rem := oob
	for len(rem) >= int(wsaCmsgHdrSize) {
		hdr := (*windows.WSACMSGHDR)(unsafe.Pointer(&rem[0]))
		if hdr.Len < wsaCmsgHdrSize || hdr.Len > uintptr(len(rem)) {
			return 0, fmt.Errorf("malformed WSACMSGHDR: len=%d remaining=%d", hdr.Len, len(rem))
		}
		if hdr.Level == windows.IPPROTO_UDP && hdr.Type == windows.UDP_COALESCED_INFO && hdr.Len >= wsaCmsgDataOffset+4 {
			return int(binary.NativeEndian.Uint32(rem[wsaCmsgDataOffset : wsaCmsgDataOffset+4])), nil
		}
		step := alignUp(hdr.Len, wsaCmsgHdrAlign)
		if step < hdr.Len || step > uintptr(len(rem)) {
			break
		}
		rem = rem[step:]
	}
	return 0, nil
}

// winMsgConn is the subset of [*net.UDPConn] used by [windowsBatchingConn],
// allowing unit tests to inject USO error/fallback behavior cleanly.
type winMsgConn interface {
	ReadMsgUDPAddrPort(b, oob []byte) (n, oobn, flags int, addr netip.AddrPort, err error)
	WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (n, oobn int, err error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	Write(b []byte) (int, error)
}

type winTXBatch struct {
	txBuf []byte
	txOOB []byte
}

func newWinTXBatch() *winTXBatch {
	return &winTXBatch{
		txBuf: make([]byte, 0, maxIPv6PayloadLen),
		txOOB: make([]byte, 0, wsaCmsgSpace4),
	}
}

type winRXBatch struct {
	rxOOB    []byte
	avail    uint32
	availErr error
	availFn  func(fd uintptr)
}

func newWinRXBatch() *winRXBatch {
	b := &winRXBatch{
		rxOOB: make([]byte, rxControlBufSize),
	}
	b.availFn = func(fd uintptr) {
		var ret uint32
		b.availErr = windows.WSAIoctl(
			windows.Handle(fd),
			fionread,
			nil,
			0,
			(*byte)(unsafe.Pointer(&b.avail)),
			uint32(unsafe.Sizeof(b.avail)),
			&ret,
			nil,
			0,
		)
	}
	return b
}

// windowsBatchingConn is a Windows UDP socket providing batched I/O via
// Winsock USO (UDP_SEND_MSG_SIZE via WSASendMsg) and URO
// (UDP_RECV_MAX_COALESCED_SIZE / UDP_COALESCED_INFO via WSARecvMsg).
//
// It delegates I/O through [*net.UDPConn]'s IOCP-integrated methods so Go's
// runtime netpoller, deadlines, and Close() wakeups work natively.
type windowsBatchingConn struct {
	pc              *net.UDPConn
	rc              syscall.RawConn
	mc              winMsgConn
	isIPv6          bool
	connectedRemote netip.AddrPort // valid when pc is a connected UDP socket
	rxOffload       bool           // URO enabled on socket
	txOffload       atomic.Bool    // USO enabled on socket (disabled on runtime error)
	txPool          sync.Pool
	rxPool          sync.Pool
	readOpMu        sync.Mutex
	writeOpMu       sync.Mutex
	connectedRX     *winRXBatch // non-nil for connected sockets; guarded by readOpMu
	connectedTX     *winTXBatch // non-nil for connected sockets; guarded by writeOpMu
}

func (c *windowsBatchingConn) ReadFromUDPAddrPort(p []byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, errors.New("single packet reads are unsupported")
}

func (c *windowsBatchingConn) SetDeadline(t time.Time) error {
	return c.pc.SetDeadline(t)
}

func (c *windowsBatchingConn) SetReadDeadline(t time.Time) error {
	return c.pc.SetReadDeadline(t)
}

func (c *windowsBatchingConn) SetWriteDeadline(t time.Time) error {
	return c.pc.SetWriteDeadline(t)
}

func (c *windowsBatchingConn) LocalAddr() net.Addr {
	return c.pc.LocalAddr().(*net.UDPAddr)
}

func (c *windowsBatchingConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return c.pc.WriteToUDPAddrPort(b, addr)
}

func (c *windowsBatchingConn) Close() error {
	return c.pc.Close()
}

func (c *windowsBatchingConn) SyscallConn() (syscall.RawConn, error) {
	return c.pc.SyscallConn()
}

func (c *windowsBatchingConn) sendSingle(payload []byte, addr netip.AddrPort) error {
	var err error
	if !addr.IsValid() && c.connectedRemote.IsValid() {
		_, err = c.mc.Write(payload)
	} else {
		_, err = c.mc.WriteToUDPAddrPort(payload, addr)
	}
	return err
}

func (c *windowsBatchingConn) sendIndividually(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, offset int) error {
	vniIsSet := geneve.VNI.IsSet()
	sliceOffset := offset
	if vniIsSet {
		sliceOffset -= packet.GeneveFixedHeaderLength
	}
	for _, buf := range buffs {
		if vniIsSet {
			geneve.Encode(buf)
		}
		if err := c.sendSingle(buf[sliceOffset:], addr); err != nil {
			return err
		}
	}
	return nil
}

func (c *windowsBatchingConn) WriteBatchTo(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, offset int) error {
	if len(buffs) == 0 {
		return nil
	}
	if !c.txOffload.Load() || len(buffs) == 1 {
		return c.sendIndividually(buffs, addr, geneve, offset)
	}

	maxPayloadLen := maxIPv4PayloadLen
	if addr.IsValid() {
		if addr.Addr().Unmap().Is6() {
			maxPayloadLen = maxIPv6PayloadLen
		}
	} else if c.isIPv6 {
		maxPayloadLen = maxIPv6PayloadLen
	}

	vniIsSet := geneve.VNI.IsSet()
	sliceOffset := offset
	if vniIsSet {
		sliceOffset -= packet.GeneveFixedHeaderLength
	}

	var b *winTXBatch
	if c.connectedTX != nil {
		c.writeOpMu.Lock()
		b = c.connectedTX
		defer c.writeOpMu.Unlock()
	} else {
		b = c.txPool.Get().(*winTXBatch)
		defer c.txPool.Put(b)
	}

	i := 0
	for i < len(buffs) {
		runStart := i
		firstBuf := buffs[i]
		if vniIsSet {
			geneve.Encode(firstBuf)
		}
		firstPayload := firstBuf[sliceOffset:]
		segSize := len(firstPayload)
		i++

		// Zero-length or oversized single datagrams cannot be USO-coalesced.
		if segSize == 0 || segSize >= maxPayloadLen || i == len(buffs) {
			if err := c.sendSingle(firstPayload, addr); err != nil {
				return err
			}
			continue
		}

		// Peek next datagram to see if we can form a USO group of >= 2 datagrams
		// without copying when only 1 datagram fits.
		nextBuf := buffs[i]
		if vniIsSet {
			geneve.Encode(nextBuf)
		}
		nextPayload := nextBuf[sliceOffset:]
		if len(nextPayload) == 0 || len(nextPayload) > segSize || segSize+len(nextPayload) > maxPayloadLen {
			if err := c.sendSingle(firstPayload, addr); err != nil {
				return err
			}
			continue
		}

		// Build a contiguous USO buffer for this run.
		b.txBuf = append(b.txBuf[:0], firstPayload...)
		b.txBuf = append(b.txBuf, nextPayload...)
		dgramCnt := 2
		endBatchDueToSmallerTail := len(nextPayload) < segSize
		i++

		for i < len(buffs) && !endBatchDueToSmallerTail && dgramCnt < udpSegmentMaxDatagrams {
			curBuf := buffs[i]
			if vniIsSet {
				geneve.Encode(curBuf)
			}
			curPayload := curBuf[sliceOffset:]
			curLen := len(curPayload)
			if curLen == 0 || curLen > segSize || len(b.txBuf)+curLen > maxPayloadLen {
				break
			}
			b.txBuf = append(b.txBuf, curPayload...)
			dgramCnt++
			if curLen < segSize {
				endBatchDueToSmallerTail = true
			}
			i++
		}

		setUSOSizeInControl(&b.txOOB, uint32(segSize))
		_, _, err := c.mc.WriteMsgUDPAddrPort(b.txBuf, b.txOOB, addr)
		if err != nil {
			if c.txOffload.Load() && neterror.ShouldDisableUDPGSO(err) {
				c.txOffload.Store(false)
				retryErr := c.sendIndividually(buffs[runStart:], addr, geneve, offset)
				return neterror.ErrUDPGSODisabled{
					OnLaddr:  c.pc.LocalAddr().String(),
					RetryErr: retryErr,
				}
			}
			return err
		}
	}
	return nil
}

func (c *windowsBatchingConn) appendUROPackets(
	baseOffset int,
	n int,
	oob []byte,
	src netip.AddrPort,
	packets []ReceivedPacket,
	totalPkts int,
) (int, error) {
	source := c.connectedRemote
	if !source.IsValid() && src.IsValid() {
		source = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	}

	var segSize int
	if c.rxOffload && len(oob) > 0 {
		var err error
		segSize, err = getUROSizeFromControl(oob)
		if err != nil {
			return totalPkts, err
		}
	}

	if segSize <= 0 || segSize >= n {
		if totalPkts >= len(packets) {
			return totalPkts, fmt.Errorf("%w: packets slice full", io.ErrShortBuffer)
		}
		packets[totalPkts] = ReceivedPacket{
			Offset: baseOffset,
			Size:   n,
			Source: source,
		}
		return totalPkts + 1, nil
	}

	numToSplit := (n + segSize - 1) / segSize
	if totalPkts+numToSplit > len(packets) {
		return totalPkts, fmt.Errorf("%w: URO split produced %d packets > remaining %d", io.ErrShortBuffer, numToSplit, len(packets)-totalPkts)
	}

	start := 0
	for range numToSplit {
		end := min(start+segSize, n)
		packets[totalPkts] = ReceivedPacket{
			Offset: baseOffset + start,
			Size:   end - start,
			Source: source,
		}
		totalPkts++
		start = end
	}
	return totalPkts, nil
}

func (c *windowsBatchingConn) ReadBatch(slab []byte, packets []ReceivedPacket) (int, error) {
	if len(slab) < ReadSlabMultiple {
		return 0, fmt.Errorf("len(slab): %d < ReadSlabMultiple(%d)", len(slab), ReadSlabMultiple)
	}
	if len(packets) < MinimumReadBatchSize {
		return 0, fmt.Errorf("len(packets): %d < MinimumReadBatchSize(%d)", len(packets), MinimumReadBatchSize)
	}

	c.readOpMu.Lock()
	defer c.readOpMu.Unlock()
	var b *winRXBatch
	if c.connectedRX != nil {
		b = c.connectedRX
	} else {
		b = c.rxPool.Get().(*winRXBatch)
		defer c.rxPool.Put(b)
	}

	var oob []byte
	if c.rxOffload {
		oob = b.rxOOB
	}
	n, oobn, _, src, err := c.mc.ReadMsgUDPAddrPort(slab[:ReadSlabMultiple], oob)
	if err != nil {
		return 0, err
	}

	totalPkts, err := c.appendUROPackets(0, n, oob[:oobn], src, packets, 0)
	if err != nil {
		return 0, err
	}

	// Drain additional already-queued URO datagrams (e.g. interleaved bursts
	// from distinct peers on a shared seed socket) without blocking, as long
	// as slab and packets still have room for a full URO coalesced read.
	slabOff := n
	for c.rc != nil &&
		slabOff+ReadSlabMultiple <= len(slab) &&
		totalPkts+udpSegmentMaxDatagrams <= len(packets) {
		b.avail = 0
		b.availErr = nil
		if cerr := c.rc.Control(b.availFn); cerr != nil || b.availErr != nil || b.avail == 0 {
			break
		}
		n2, oobn2, _, src2, err2 := c.mc.ReadMsgUDPAddrPort(slab[slabOff:slabOff+ReadSlabMultiple], oob)
		if err2 != nil || n2 == 0 {
			break
		}
		nextTotal, splitErr := c.appendUROPackets(slabOff, n2, oob[:oobn2], src2, packets, totalPkts)
		if splitErr != nil {
			break
		}
		totalPkts = nextTotal
		slabOff += n2
	}

	return totalPkts, nil
}

// tryEnableUDPOffload probes Windows USO (UDP_SEND_MSG_SIZE) support and
// attempts to enable URO (UDP_RECV_MAX_COALESCED_SIZE) on uc.
func tryEnableUDPOffload(uc *net.UDPConn, knobs *controlknobs.Knobs) (hasTX, hasRX bool) {
	disableUSO := envknob.Bool("TS_DEBUG_DISABLE_UDP_GSO") ||
		(knobs != nil && knobs.DisableUDPGSO.Load())
	disableURO := envknob.Bool("TS_DEBUG_DISABLE_UDP_GRO") ||
		(knobs != nil && knobs.DisableUDPGRO.Load())

	rc, err := uc.SyscallConn()
	if err != nil {
		return false, false
	}
	err = rc.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if !disableUSO {
			if _, serr := windows.GetsockoptInt(h, windows.IPPROTO_UDP, windows.UDP_SEND_MSG_SIZE); serr == nil {
				hasTX = true
			}
		}
		if !disableURO {
			if serr := windows.SetsockoptInt(h, windows.IPPROTO_UDP, windows.UDP_RECV_MAX_COALESCED_SIZE, ReadSlabMultiple); serr == nil {
				hasRX = true
			}
		}
	})
	if err != nil {
		return false, false
	}
	return hasTX, hasRX
}

// TryUpgradeToConn probes Windows USO/URO capabilities on pconn and upgrades
// it to a [Conn] backed by WSASendMsg / WSARecvMsg.
func TryUpgradeToConn(pconn nettype.PacketConn, network string, _ string, knobs *controlknobs.Knobs) nettype.PacketConn {
	if network != "udp4" && network != "udp6" {
		return pconn
	}
	uc, ok := pconn.(*net.UDPConn)
	if !ok {
		return pconn
	}

	var connectedRemote netip.AddrPort
	if ra, ok := uc.RemoteAddr().(*net.UDPAddr); ok && ra != nil {
		ap := ra.AddrPort()
		connectedRemote = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}

	rc, _ := uc.SyscallConn()
	hasTX, hasRX := tryEnableUDPOffload(uc, knobs)
	c := &windowsBatchingConn{
		pc:              uc,
		rc:              rc,
		mc:              uc,
		isIPv6:          network == "udp6",
		connectedRemote: connectedRemote,
		rxOffload:       hasRX,
		txPool: sync.Pool{
			New: func() any {
				return newWinTXBatch()
			},
		},
		rxPool: sync.Pool{
			New: func() any {
				return newWinRXBatch()
			},
		},
	}
	if connectedRemote.IsValid() {
		c.connectedRX = newWinRXBatch()
		c.connectedTX = newWinTXBatch()
	}
	c.txOffload.Store(hasTX)
	return c
}
