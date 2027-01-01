// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package batching

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"tailscale.com/control/controlknobs"
	"tailscale.com/envknob"
	"tailscale.com/hostinfo"
	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
	"tailscale.com/types/nettype"
	"tailscale.com/util/clientmetric"
)

// xnetBatchReaderWriter defines the batching i/o methods of
// golang.org/x/net/ipv4.PacketConn (and ipv6.PacketConn).
// TODO(jwhited): This should eventually be replaced with the standard library
// implementation of https://github.com/golang/go/issues/45886
type xnetBatchReaderWriter interface {
	xnetBatchReader
	xnetBatchWriter
}

type xnetBatchReader interface {
	ReadBatch([]ipv6.Message, int) (int, error)
}

type xnetBatchWriter interface {
	WriteBatch([]ipv6.Message, int) (int, error)
}

var (
	// [linuxBatchingConn] implements [Conn].
	_ Conn = (*linuxBatchingConn)(nil)
)

// linuxRXBatch holds dedicated, non-pooled recvmmsg(2) state for a UDP socket
// (both connected per-peer sockets and unconnected seed sockets) so ReadBatch
// avoids x/net/internal/socket's per-slot parseInetAddr (*net.UDPAddr)
// allocations and sync.Pool eviction churn.
type linuxRXBatch struct {
	mmsghdrs []unix.Mmsghdr
	iovs     []unix.Iovec
	addrs    []unix.RawSockaddrAny // non-nil for unconnected sockets
	oob      []byte                // flat backing array: len(mmsghdrs) * controlMessageSize when OOB is needed
	opCount  int
	opN      int
	opErr    syscall.Errno
	readFn   func(fd uintptr) bool
}

func newLinuxRXBatch(needOOB, withAddr bool) *linuxRXBatch {
	rx := &linuxRXBatch{
		mmsghdrs: make([]unix.Mmsghdr, MaximumWriteBatchSize),
		iovs:     make([]unix.Iovec, MaximumWriteBatchSize),
	}
	if withAddr {
		rx.addrs = make([]unix.RawSockaddrAny, MaximumWriteBatchSize)
	}
	if needOOB {
		rx.oob = make([]byte, MaximumWriteBatchSize*controlMessageSize)
	}
	rx.readFn = func(fd uintptr) bool {
		for {
			n, _, errno := syscall.Syscall6(
				unix.SYS_RECVMMSG,
				fd,
				uintptr(unsafe.Pointer(&rx.mmsghdrs[0])),
				uintptr(rx.opCount),
				0,
				0,
				0,
			)
			if errno == unix.EINTR {
				continue
			}
			if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
				return false
			}
			rx.opN = int(n)
			rx.opErr = errno
			return true
		}
	}
	return rx
}

// linuxConnectedTXBatch holds dedicated, non-pooled sendmmsg(2) state for a
// connected UDP socket so WriteBatchTo avoids x/net/internal/socket's per-call
// mmsghdrs.pack overhead and sync.Pool churn while preserving UDP GSO and
// runtime GSO fallback.
type linuxConnectedTXBatch struct {
	mmsghdrs []unix.Mmsghdr
	iovs     []unix.Iovec // 2*MaximumWriteBatchSize to accommodate sentinel tails
	oob      []byte       // flat backing array: MaximumWriteBatchSize * controlMessageSize
	opHead   int
	opCount  int
	opN      int
	opErr    syscall.Errno
	writeFn  func(fd uintptr) bool
}

func newLinuxConnectedTXBatch() *linuxConnectedTXBatch {
	tx := &linuxConnectedTXBatch{
		mmsghdrs: make([]unix.Mmsghdr, MaximumWriteBatchSize),
		iovs:     make([]unix.Iovec, 2*MaximumWriteBatchSize),
		oob:      make([]byte, MaximumWriteBatchSize*controlMessageSize),
	}
	tx.writeFn = func(fd uintptr) bool {
		for {
			n, _, errno := syscall.Syscall6(
				unix.SYS_SENDMMSG,
				fd,
				uintptr(unsafe.Pointer(&tx.mmsghdrs[tx.opHead])),
				uintptr(tx.opCount),
				0,
				0,
				0,
			)
			if errno == unix.EINTR {
				continue
			}
			if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
				return false
			}
			tx.opN = int(n)
			tx.opErr = errno
			return true
		}
	}
	return tx
}

// parseRawSockaddr decodes a Linux sockaddr_in / sockaddr_in6 into a
// netip.AddrPort without allocating on the IPv4 or global IPv6 hot paths.
func parseRawSockaddr(rsa *unix.RawSockaddrAny, namelen uint32) netip.AddrPort {
	switch rsa.Addr.Family {
	case unix.AF_INET:
		if namelen < unix.SizeofSockaddrInet4 {
			return netip.AddrPort{}
		}
		sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(rsa))
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
		return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), port)
	case unix.AF_INET6:
		if namelen < unix.SizeofSockaddrInet6 {
			return netip.AddrPort{}
		}
		sa := (*unix.RawSockaddrInet6)(unsafe.Pointer(rsa))
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sa.Port))[:])
		addr := netip.AddrFrom16(sa.Addr).Unmap()
		if sa.Scope_id != 0 && addr.Is6() {
			if ifi, err := net.InterfaceByIndex(int(sa.Scope_id)); err == nil {
				addr = addr.WithZone(ifi.Name)
			}
		}
		return netip.AddrPortFrom(addr, port)
	}
	return netip.AddrPort{}
}

// linuxBatchingConn is a UDP socket that provides batched i/o. It implements
// [Conn].
type linuxBatchingConn struct {
	pc                 *net.UDPConn
	rc                 syscall.RawConn
	xpc                xnetBatchReaderWriter
	network            string
	isIPv6             bool
	connectedRemote    netip.AddrPort // valid when pc is a connected UDP socket
	rxOffload          bool           // supports UDP GRO or similar
	txOffload          atomic.Bool    // supports UDP GSO or similar
	msgsPool           sync.Pool
	rxBatch            *linuxRXBatch          // non-nil when SyscallConn succeeded; guarded by readOpMu
	connectedTX        *linuxConnectedTXBatch // non-nil for connected sockets; guarded by writeOpMu
	rxqOverflowsMetric *clientmetric.Metric
	// neverGSOEqualTail, when non-nil and true, enables a sentinel-tail
	// workaround in the UDP GSO TX path. It points at a
	// [controlknobs.Knobs.NeverGSOEqualTail] field so the value can be
	// toggled live via the control plane without requiring a socket rebind.
	// It is read once per write at the top of [linuxBatchingConn.WriteBatchTo].
	neverGSOEqualTail *atomic.Bool

	// readOpMu guards read operations that must perform accounting against
	// rxqOverflows in single-threaded fashion, and guards rxBatch.
	readOpMu     sync.Mutex
	writeOpMu    sync.Mutex // guards connectedTX for connected sockets
	rxqOverflows uint32     // kernel pumps a cumulative counter, which we track to push a clientmetric delta value
}

func (c *linuxBatchingConn) ReadFromUDPAddrPort(p []byte) (n int, addr netip.AddrPort, err error) {
	return 0, netip.AddrPort{}, errors.New("single packet reads are unsupported")
}

func (c *linuxBatchingConn) SetDeadline(t time.Time) error {
	return c.pc.SetDeadline(t)
}

func (c *linuxBatchingConn) SetReadDeadline(t time.Time) error {
	return c.pc.SetReadDeadline(t)
}

func (c *linuxBatchingConn) SetWriteDeadline(t time.Time) error {
	return c.pc.SetWriteDeadline(t)
}

const (
	// This was initially established for Linux, but may split out to
	// GOOS-specific values later. It originates as UDP_MAX_SEGMENTS in the
	// kernel's TX path, and UDP_GRO_CNT_MAX for RX.
	//
	// As long as we use one fragment per datagram, this also serves as a
	// limit for the number of fragments we can coalesce during scatter-gather writes.
	//
	// 64 is below the 1024 of IOV_MAX (Linux) or UIO_MAXIOV (BSD),
	// and the 256 of WSABUF_MAX_COUNT (Windows).
	//
	// (2026-04) If we begin shipping datagrams in more than one fragment,
	// an independent fragment count limit needs to be implemented.
	udpSegmentMaxDatagrams = 64
)

const (
	// Exceeding these values results in EMSGSIZE.
	maxIPv4PayloadLen = 1<<16 - 1 - 20 - 8
	maxIPv6PayloadLen = 1<<16 - 1 - 8
)

// neverGSOEqualTailSentinelPayload is appended to UDP GSO packet batches under
// certain conditions in order to workaround Linux kernel UDP GSO bugs. In the
// case of magicsock, 0x07 is handled as WireGuard, and wireguard-go silently
// drops the packet as it's less than [device.MinMessageSize].
var neverGSOEqualTailSentinelPayload = []byte{0x07}

// coalesceMessages iterates 'buffs', setting and coalescing them in 'msgs'
// where possible while maintaining datagram order.
//
// It aggregates message components as a list of buffers without copying,
// and expects to be used only on Linux with scatter-gather writes via sendmmsg(2).
//
// All msgs[i].Buffers len must be one. Will panic if there is not enough msgs
// to coalesce all buffs.
//
// All msgs have their Addr field set to addr.
//
// All msgs[i].Buffers[0] are preceded by a Geneve header (geneve) if geneve.VNI.IsSet().
//
// neverGSOEqualTail, when true, enables the sentinel-tail workaround. It is
// loaded by the caller and passed in so a single coalesceMessages call sees a
// consistent value even if the underlying control knob flips concurrently.
//
// TODO(illotum) explore MSG_ZEROCOPY for large writes (>10KB).
func (c *linuxBatchingConn) coalesceMessages(addr net.Addr, geneve packet.GeneveHeader, buffs [][]byte, msgs []ipv6.Message, offset int, neverGSOEqualTail bool) int {
	var (
		base                     = -1 // index of msg we are currently coalescing into
		gsoSize                  int  // segmentation size of msgs[base]
		dgramCnt                 int  // number of dgrams coalesced into msgs[base]
		endBatchDueToSmallerTail bool // tracking flag to start a new batch on next iteration of buffs
		coalescedLen             int  // bytes coalesced into msgs[base]
	)
	maxPayloadLen := maxIPv4PayloadLen
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		if ua.IP.To4() == nil {
			maxPayloadLen = maxIPv6PayloadLen
		}
	} else if c.isIPv6 {
		maxPayloadLen = maxIPv6PayloadLen
	}
	maxDatagramsPerGSOBatch := udpSegmentMaxDatagrams
	if neverGSOEqualTail {
		// If neverGSOEqualTail is set we might end up appending a sentinel 1-byte
		// payload, so we must leave space in our accounting.
		maxDatagramsPerGSOBatch -= 1
		maxPayloadLen -= len(neverGSOEqualTailSentinelPayload)
	}
	vniIsSet := geneve.VNI.IsSet()

	maybeAppendSentinelTail := func() {
		if !neverGSOEqualTail || endBatchDueToSmallerTail {
			// If neverGSOEqualTail is unset we should never append a sentinel
			// payload as we are running on an unaffected kernel. Or, if we
			// already have a smaller-than-GSO sized tail, there is no need, since
			// the kernel bug we are avoiding only triggers when all fragments
			// are equal in length.
			return
		}
		msgs[base].Buffers = append(msgs[base].Buffers, neverGSOEqualTailSentinelPayload)
	}

	for i, buff := range buffs {
		if vniIsSet {
			geneve.Encode(buff)
		} else {
			buff = buff[offset:]
		}
		if i > 0 {
			msgLen := len(buff)
			// okToCoalesceWithSentinel ensures we never coalesce if a sentinel
			// 1-byte payload might be required, but gsoSize (or more specifically
			// UDP payload length) is also 1. The whole point of appending a sentinel
			// 1-byte payload is to append a smaller-than-GSO tail.
			//
			// This is defensive as a 1-byte payload, at the time of writing
			// (2026-05-28), is unlikely to occur. The smallest WireGuard
			// message size is 32 bytes ([device.MinMessageSize]), and the
			// [disco.Message] header is 62 bytes.
			//
			// It's also overly conservative as it checks for msgLen == 1, but a
			// msgLen of 1 on the tail where gsoSize is greater would also be fine.
			okToCoalesceWithSentinel := !neverGSOEqualTail || msgLen > len(neverGSOEqualTailSentinelPayload)
			if msgLen+coalescedLen <= maxPayloadLen &&
				msgLen <= gsoSize &&
				dgramCnt < maxDatagramsPerGSOBatch &&
				!endBatchDueToSmallerTail &&
				okToCoalesceWithSentinel {
				// msgs[base].Buffers[0] is set to buff[i] when a new base is set.
				// This appends a struct iovec element in the underlying struct msghdr (scatter-gather).
				msgs[base].Buffers = append(msgs[base].Buffers, buff)
				dgramCnt++
				coalescedLen += msgLen
				if msgLen < gsoSize {
					// A smaller than gsoSize packet on the tail is legal, but
					// it must end the batch.
					endBatchDueToSmallerTail = true
				}
				if i == len(buffs)-1 {
					maybeAppendSentinelTail()
					setGSOSizeInControl(&msgs[base].OOB, uint16(gsoSize))
				}
				continue
			}
		}
		if dgramCnt > 1 {
			maybeAppendSentinelTail()
			setGSOSizeInControl(&msgs[base].OOB, uint16(gsoSize))
		}
		// Reset prior to incrementing base since we are preparing to start a
		// new potential batch.
		endBatchDueToSmallerTail = false
		base++
		gsoSize = len(buff)
		msgs[base].OOB = msgs[base].OOB[:0]
		msgs[base].Buffers[0] = buff
		msgs[base].Addr = addr
		dgramCnt = 1
		coalescedLen = len(buff)
	}
	return base + 1
}

// msgsBatch contains recyclable (via [linuxBatchingConn.msgsPool] elements
// used across [linuxBatchingConn.ReadBatch] & [linuxBatchingConn.WriteBatchTo].
type msgsBatch struct {
	msgs                []ipv6.Message
	writeBatchToUDPAddr *net.UDPAddr
}

func newMsgsBatch() *msgsBatch {
	ua := &net.UDPAddr{
		IP: make([]byte, 16),
	}
	msgs := make([]ipv6.Message, MaximumWriteBatchSize)
	for i := range msgs {
		msgs[i].Buffers = make([][]byte, 1)
		msgs[i].Addr = ua
		msgs[i].OOB = make([]byte, controlMessageSize)
	}
	return &msgsBatch{
		writeBatchToUDPAddr: ua,
		msgs:                msgs,
	}
}

func resetMsgsBatch(batch *msgsBatch, usedMsgs int) {
	// Clear references to previously used packet buffers, otherwise they
	// may never be GC'd.
	for i := range batch.msgs[:usedMsgs] {
		clear((batch.msgs)[i].Buffers)
		// Non-coalesced write paths access only batch.msgs[i].Buffers[0],
		// but we append more during [linuxBatchingConn.coalesceMessages].
		// Leave index zero accessible:
		batch.msgs[i] = ipv6.Message{Buffers: batch.msgs[i].Buffers[:1], OOB: batch.msgs[i].OOB[:0]}
	}
}

func (c *linuxBatchingConn) getMsgsBatch() *msgsBatch {
	batch := c.msgsPool.Get().(*msgsBatch)
	return batch
}

// putMsgsBatch resets each message in batch.msgs[:usedMsgs] for reuse, then
// returns batch to its [sync.Pool].
func (c *linuxBatchingConn) putMsgsBatch(batch *msgsBatch, usedMsgs int) {
	resetMsgsBatch(batch, usedMsgs)
	c.msgsPool.Put(batch)
}

// appendSentinelTailBatchSizeThreshold represents the minimum batch size
// required to enter [linuxBatchingConn.coalesceMessages] when
// [linuxBatchingConn.neverGSOEqualTail] is set. If the batch of packets is less
// than this value, and neverGSOEqualTail is set, we avoid UDP GSO altogether.
// Appending a sentinel packet, regardless of size, is still overhead on sender,
// middle network, and receiver.
//
// Coalescing (UDP GSO) greatly improves performance for sender (and receiver if
// they support UDP GRO), but there are diminishing returns if batches are small.
// We attempt to balance these diminishing returns against the introduction of
// dead-weight sentinel packets.
//
// The initial value of 8 is a power of 2, and in the worst case leads to 6%
// payload overhead if the batch is made up of minimum-sized WireGuard transport
// messages (empty payload keepalives). Worst case is unlikely.
//
// 8 * (20 bytes IPv4 header + 8 byte UDP header + 32 byte WG message) = 480 bytes
// sentinel tail is 20 byte IPv4 header + 8 byte UDP header + 1 byte payload = 29 bytes
// 29/480 = 0.060...
const appendSentinelTailBatchSizeThreshold = 8

func (c *linuxBatchingConn) WriteBatchTo(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, offset int) error {
	if len(buffs) == 0 {
		return nil
	}
	if c.connectedTX != nil && !addr.IsValid() && len(buffs) <= MaximumWriteBatchSize {
		return c.writeBatchConnected(buffs, geneve, offset)
	}
	var usedMsgs int
	batch := c.getMsgsBatch()
	defer func() {
		c.putMsgsBatch(batch, usedMsgs)
	}()
	var dstAddr net.Addr
	if addr.IsValid() {
		if addr.Addr().Is6() {
			as16 := addr.Addr().As16()
			copy(batch.writeBatchToUDPAddr.IP, as16[:])
			batch.writeBatchToUDPAddr.IP = batch.writeBatchToUDPAddr.IP[:16]
		} else {
			as4 := addr.Addr().As4()
			copy(batch.writeBatchToUDPAddr.IP, as4[:])
			batch.writeBatchToUDPAddr.IP = batch.writeBatchToUDPAddr.IP[:4]
		}
		batch.writeBatchToUDPAddr.Port = int(addr.Port())
		batch.writeBatchToUDPAddr.Zone = addr.Addr().Zone()
		dstAddr = batch.writeBatchToUDPAddr
	}
	// Load the control knob once per write so a single call sees a consistent
	// value even if the knob flips concurrently.
	neverGSOEqualTail := c.neverGSOEqualTail != nil && c.neverGSOEqualTail.Load()
	var (
		n       int
		retried bool
	)
retry:
	if c.txOffload.Load() && (!neverGSOEqualTail || len(buffs) >= appendSentinelTailBatchSizeThreshold) {
		n = c.coalesceMessages(dstAddr, geneve, buffs, batch.msgs, offset, neverGSOEqualTail)
	} else {
		mutableOffset := offset // don't mutate offset across retries
		vniIsSet := geneve.VNI.IsSet()
		if vniIsSet {
			mutableOffset -= packet.GeneveFixedHeaderLength
		}
		for i := range buffs {
			if vniIsSet {
				geneve.Encode(buffs[i])
			}
			batch.msgs[i].Buffers[0] = buffs[i][mutableOffset:]
			// Buffers length may be > 1 (scatter-gather) if we passed through
			// coalesceMessages during a first pass, and landed here as part of
			// goto retry.
			batch.msgs[i].Buffers = batch.msgs[i].Buffers[:1]
			batch.msgs[i].Addr = dstAddr
			batch.msgs[i].OOB = batch.msgs[i].OOB[:0]
		}
		n = len(buffs)
	}
	usedMsgs = max(usedMsgs, n)

	err := c.writeBatch(batch.msgs[:n])
	if err != nil && c.txOffload.Load() && neterror.ShouldDisableUDPGSO(err) {
		c.txOffload.Store(false)
		retried = true
		goto retry
	}
	if retried {
		return neterror.ErrUDPGSODisabled{OnLaddr: c.pc.LocalAddr().String(), RetryErr: err}
	}
	return err
}

func setIovec(iov *unix.Iovec, b []byte) {
	if len(b) > 0 {
		iov.Base = &b[0]
		iov.SetLen(len(b))
	} else {
		iov.Base = nil
		iov.SetLen(0)
	}
}

func (c *linuxBatchingConn) coalesceConnectedTX(tx *linuxConnectedTXBatch, geneve packet.GeneveHeader, buffs [][]byte, offset int, neverGSOEqualTail bool) (nMsgs, nIovs int) {
	var (
		base                     = -1
		baseStartIov             int
		iovIdx                   int
		gsoSize                  int
		dgramCnt                 int
		endBatchDueToSmallerTail bool
		coalescedLen             int
	)
	maxPayloadLen := maxIPv4PayloadLen
	if c.isIPv6 {
		maxPayloadLen = maxIPv6PayloadLen
	}
	maxDatagramsPerGSOBatch := udpSegmentMaxDatagrams
	if neverGSOEqualTail {
		maxDatagramsPerGSOBatch--
		maxPayloadLen -= len(neverGSOEqualTailSentinelPayload)
	}
	vniIsSet := geneve.VNI.IsSet()

	finalizeBase := func() {
		if base < 0 {
			return
		}
		if dgramCnt > 1 && neverGSOEqualTail && !endBatchDueToSmallerTail {
			setIovec(&tx.iovs[iovIdx], neverGSOEqualTailSentinelPayload)
			iovIdx++
		}
		m := &tx.mmsghdrs[base]
		m.Hdr.Name = nil
		m.Hdr.Namelen = 0
		m.Hdr.Iov = &tx.iovs[baseStartIov]
		m.Hdr.SetIovlen(iovIdx - baseStartIov)
		if dgramCnt > 1 {
			oob := tx.oob[base*controlMessageSize : (base+1)*controlMessageSize]
			hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
			hdr.Level = unix.SOL_UDP
			hdr.Type = unix.UDP_SEGMENT
			hdr.SetLen(unix.CmsgLen(2))
			binary.NativeEndian.PutUint16(oob[unix.SizeofCmsghdr:], uint16(gsoSize))
			m.Hdr.Control = &oob[0]
			m.Hdr.SetControllen(unix.CmsgSpace(2))
		} else {
			m.Hdr.Control = nil
			m.Hdr.SetControllen(0)
		}
		m.Hdr.Flags = 0
		m.Len = 0
	}

	for i, buff := range buffs {
		if vniIsSet {
			geneve.Encode(buff)
		} else {
			buff = buff[offset:]
		}
		if i > 0 {
			msgLen := len(buff)
			okToCoalesceWithSentinel := !neverGSOEqualTail || msgLen > len(neverGSOEqualTailSentinelPayload)
			if msgLen+coalescedLen <= maxPayloadLen &&
				msgLen <= gsoSize &&
				dgramCnt < maxDatagramsPerGSOBatch &&
				!endBatchDueToSmallerTail &&
				okToCoalesceWithSentinel {
				setIovec(&tx.iovs[iovIdx], buff)
				iovIdx++
				dgramCnt++
				coalescedLen += msgLen
				if msgLen < gsoSize {
					endBatchDueToSmallerTail = true
				}
				continue
			}
		}
		finalizeBase()
		endBatchDueToSmallerTail = false
		base++
		baseStartIov = iovIdx
		setIovec(&tx.iovs[iovIdx], buff)
		iovIdx++
		gsoSize = len(buff)
		dgramCnt = 1
		coalescedLen = len(buff)
	}
	finalizeBase()
	return base + 1, iovIdx
}

func (c *linuxBatchingConn) writeBatchConnected(buffs [][]byte, geneve packet.GeneveHeader, offset int) error {
	c.writeOpMu.Lock()
	tx := c.connectedTX
	var maxIovs int
	defer func() {
		for i := range maxIovs {
			tx.iovs[i].Base = nil
			tx.iovs[i].SetLen(0)
		}
		c.writeOpMu.Unlock()
	}()

	neverGSOEqualTail := c.neverGSOEqualTail != nil && c.neverGSOEqualTail.Load()
	var (
		nMsgs   int
		nIovs   int
		retried bool
	)
retry:
	if c.txOffload.Load() && (!neverGSOEqualTail || len(buffs) >= appendSentinelTailBatchSizeThreshold) {
		nMsgs, nIovs = c.coalesceConnectedTX(tx, geneve, buffs, offset, neverGSOEqualTail)
	} else {
		mutableOffset := offset
		vniIsSet := geneve.VNI.IsSet()
		if vniIsSet {
			mutableOffset -= packet.GeneveFixedHeaderLength
		}
		for i, buff := range buffs {
			if vniIsSet {
				geneve.Encode(buff)
			}
			setIovec(&tx.iovs[i], buff[mutableOffset:])
			m := &tx.mmsghdrs[i]
			m.Hdr.Name = nil
			m.Hdr.Namelen = 0
			m.Hdr.Iov = &tx.iovs[i]
			m.Hdr.SetIovlen(1)
			m.Hdr.Control = nil
			m.Hdr.SetControllen(0)
			m.Hdr.Flags = 0
			m.Len = 0
		}
		nMsgs = len(buffs)
		nIovs = len(buffs)
	}
	maxIovs = max(maxIovs, nIovs)

	var err error
	for head := 0; head < nMsgs; {
		tx.opHead = head
		tx.opCount = nMsgs - head
		tx.opN = 0
		tx.opErr = 0
		rcErr := c.rc.Write(tx.writeFn)
		if rcErr != nil {
			err = rcErr
			break
		}
		if tx.opErr != 0 {
			err = &net.OpError{
				Op:     "write",
				Net:    c.network,
				Source: c.pc.LocalAddr(),
				Addr:   c.pc.RemoteAddr(),
				Err:    tx.opErr,
			}
			break
		}
		if tx.opN <= 0 {
			err = &net.OpError{
				Op:     "write",
				Net:    c.network,
				Source: c.pc.LocalAddr(),
				Addr:   c.pc.RemoteAddr(),
				Err:    unix.EIO,
			}
			break
		}
		head += tx.opN
	}
	runtime.KeepAlive(buffs)
	runtime.KeepAlive(tx)

	if err != nil && c.txOffload.Load() && neterror.ShouldDisableUDPGSO(err) {
		c.txOffload.Store(false)
		retried = true
		goto retry
	}
	if retried {
		return neterror.ErrUDPGSODisabled{OnLaddr: c.pc.LocalAddr().String(), RetryErr: err}
	}
	return err
}

func (c *linuxBatchingConn) SyscallConn() (syscall.RawConn, error) {
	return c.pc.SyscallConn()
}

func (c *linuxBatchingConn) writeBatch(msgs []ipv6.Message) error {
	var head int
	for {
		n, err := c.xpc.WriteBatch(msgs[head:], 0)
		if err != nil || n == len(msgs[head:]) {
			// Returning the number of packets written would require
			// unraveling individual msg len and gso size during a coalesced
			// write. The top of the call stack disregards partial success,
			// so keep this simple for now.
			return err
		}
		head += n
	}
}

// getDataFromControl returns the data portion of the first control msg with
// matching cmsgLevel, matching cmsgType, and min data len of minDataLen, in
// control. If no matching cmsg is found or the len(control) < unix.SizeofCmsghdr,
// this function returns nil data. A non-nil error will be returned if
// len(control) > unix.SizeofCmsghdr but its contents cannot be parsed as a
// socket control message.
func getDataFromControl(control []byte, cmsgLevel, cmsgType int32, minDataLen int) ([]byte, error) {
	var (
		hdr  unix.Cmsghdr
		data []byte
		rem  = control
		err  error
	)

	for len(rem) > unix.SizeofCmsghdr {
		hdr, data, rem, err = unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			return nil, fmt.Errorf("error parsing socket control message: %w", err)
		}
		if hdr.Level == cmsgLevel && hdr.Type == cmsgType && len(data) >= minDataLen {
			return data, nil
		}
	}
	return nil, nil
}

// getRXQOverflowsFromControl returns the rxq overflows cumulative counter found
// in control. If no rxq counter is found or the len(control) < unix.SizeofCmsghdr,
// this function returns 0. A non-nil error will be returned if control is
// malformed.
func getRXQOverflowsFromControl(control []byte) (uint32, error) {
	data, err := getDataFromControl(control, unix.SOL_SOCKET, unix.SO_RXQ_OVFL, 4)
	if err != nil {
		return 0, err
	}
	if len(data) >= 4 {
		return binary.NativeEndian.Uint32(data), nil
	}
	return 0, nil
}

// handleRXQOverflowCounter handles any rx queue overflow counter contained in
// the tail of msgs.
func (c *linuxBatchingConn) handleRXQOverflowCounter(msgs []ipv6.Message, rxErr error) {
	if len(msgs) == 0 || rxErr != nil || c.rxqOverflowsMetric == nil {
		return
	}
	tailMsg := msgs[len(msgs)-1] // we only care about the latest value as it's a cumulative counter
	if tailMsg.NN == 0 {
		return
	}
	rxqOverflows, err := getRXQOverflowsFromControl(tailMsg.OOB[:tailMsg.NN])
	if err != nil {
		return
	}
	// The counter is always present once nonzero on the kernel side. Compare it
	// with our previous view, push the delta to the clientmetric, and update
	// our view.
	if rxqOverflows == c.rxqOverflows {
		return
	}
	delta := int64(rxqOverflows - c.rxqOverflows)
	c.rxqOverflowsMetric.Add(delta)
	c.rxqOverflows = rxqOverflows
}

const (
	// groEnabledSlotSize is the size to supply per recvmmsg() slot when GRO is
	// enabled. If we supply less than this, coalesced datagrams may be silently
	// truncated by the kernel.
	groEnabledSlotSize = 1<<16 - 1
	// groDisabledSlotSize is the size to supply per recvmmsg() slot when GRO is
	// disabled. It's ~twice the size of max Ethernet MTU, but smaller than
	// [ReadSlabMultiple]. Without GRO we might as well read more datagrams per
	// syscall, and it's reasonable to expect datagrams to be no larger than this
	// size.
	//
	// TODO: Reconsider divisor. Older kernels without UDP GRO support may
	// benefit from more slots per recvmmsg syscall. Run benchmarks to inform.
	groDisabledSlotSize = groEnabledSlotSize / 4
)

func (c *linuxBatchingConn) ReadBatch(slab []byte, packets []ReceivedPacket) (n int, err error) {
	if len(slab) < ReadSlabMultiple {
		return 0, fmt.Errorf("len(slab): %d < ReadSlabMultiple(%d)", len(slab), ReadSlabMultiple)
	}
	if len(packets) < MinimumReadBatchSize {
		return 0, fmt.Errorf("len(packets): %d < MinimumReadBatchSize(%d)", len(packets), MinimumReadBatchSize)
	}
	c.readOpMu.Lock()
	defer c.readOpMu.Unlock()
	if c.rxBatch != nil {
		return c.readBatchDirect(slab, packets)
	}
	batch := c.getMsgsBatch()
	recvmmsgSlotSize := groEnabledSlotSize
	maxMsgsPerRecvmmsgSlot := udpGROCountMax
	if !c.rxOffload {
		recvmmsgSlotSize = groDisabledSlotSize
		maxMsgsPerRecvmmsgSlot = 1
	}
	maxMsgCount := min(
		len(slab)/recvmmsgSlotSize,          // how many slots fit in slab
		len(packets)/maxMsgsPerRecvmmsgSlot, // how many datagrams fit in packets
		len(batch.msgs),                     // how many [ipv6.Message] we have
	)
	defer c.putMsgsBatch(batch, maxMsgCount)
	rem := slab
	for i := range maxMsgCount {
		end := recvmmsgSlotSize
		if len(rem) < recvmmsgSlotSize {
			end = len(rem)
		}
		batch.msgs[i].Buffers[0] = rem[:end]
		batch.msgs[i].OOB = batch.msgs[i].OOB[:cap(batch.msgs[i].OOB)]
		rem = rem[end:]
	}
	n, err = c.xpc.ReadBatch(batch.msgs[:maxMsgCount], 0)
	if err != nil {
		return 0, err
	}
	c.handleRXQOverflowCounter(batch.msgs[:n], err)
	return fillReceivedPackets(batch.msgs[:n], recvmmsgSlotSize, packets, c.rxOffload, c.connectedRemote)
}

func (c *linuxBatchingConn) readBatchDirect(slab []byte, packets []ReceivedPacket) (int, error) {
	rx := c.rxBatch
	recvmmsgSlotSize := groEnabledSlotSize
	maxMsgsPerRecvmmsgSlot := udpGROCountMax
	if !c.rxOffload {
		recvmmsgSlotSize = groDisabledSlotSize
		maxMsgsPerRecvmmsgSlot = 1
	}
	maxMsgCount := min(
		len(slab)/recvmmsgSlotSize,
		len(packets)/maxMsgsPerRecvmmsgSlot,
		len(rx.mmsghdrs),
	)
	if maxMsgCount == 0 {
		return 0, nil
	}

	needOOB := len(rx.oob) > 0
	withAddr := len(rx.addrs) > 0
	rem := slab
	for i := range maxMsgCount {
		end := min(len(rem), recvmmsgSlotSize)
		rx.iovs[i].Base = &rem[0]
		rx.iovs[i].SetLen(end)
		rem = rem[end:]

		m := &rx.mmsghdrs[i]
		if withAddr {
			m.Hdr.Name = (*byte)(unsafe.Pointer(&rx.addrs[i]))
			m.Hdr.Namelen = unix.SizeofSockaddrAny
		} else {
			m.Hdr.Name = nil
			m.Hdr.Namelen = 0
		}
		m.Hdr.Iov = &rx.iovs[i]
		m.Hdr.SetIovlen(1)
		if needOOB {
			m.Hdr.Control = &rx.oob[i*controlMessageSize]
			m.Hdr.SetControllen(controlMessageSize)
		} else {
			m.Hdr.Control = nil
			m.Hdr.SetControllen(0)
		}
		m.Hdr.Flags = 0
		m.Len = 0
	}
	defer func() {
		for i := range maxMsgCount {
			rx.iovs[i].Base = nil
			rx.iovs[i].SetLen(0)
		}
	}()

	rx.opCount = maxMsgCount
	rx.opN = 0
	rx.opErr = 0
	rcErr := c.rc.Read(rx.readFn)
	runtime.KeepAlive(slab)
	runtime.KeepAlive(rx)
	if rcErr != nil {
		return 0, rcErr
	}
	if rx.opErr != 0 {
		return 0, &net.OpError{
			Op:     "read",
			Net:    c.network,
			Source: c.pc.LocalAddr(),
			Err:    rx.opErr,
		}
	}
	n := rx.opN
	if n == 0 {
		return 0, nil
	}

	if c.rxqOverflowsMetric != nil && needOOB {
		tail := &rx.mmsghdrs[n-1]
		if clen := int(tail.Hdr.Controllen); clen > 0 {
			off := (n - 1) * controlMessageSize
			if rxqOverflows, err := getRXQOverflowsFromControl(rx.oob[off : off+clen]); err == nil && rxqOverflows != c.rxqOverflows {
				delta := int64(rxqOverflows - c.rxqOverflows)
				c.rxqOverflowsMetric.Add(delta)
				c.rxqOverflows = rxqOverflows
			}
		}
	}

	total := 0
	for i := range n {
		m := &rx.mmsghdrs[i]
		msgLen := int(m.Len)
		var (
			gsoSize    int
			start      int
			numToSplit = 1
		)
		if c.rxOffload && needOOB {
			if clen := int(m.Hdr.Controllen); clen > 0 {
				off := i * controlMessageSize
				var err error
				gsoSize, err = getGSOSizeFromControl(rx.oob[off : off+clen])
				if err != nil {
					return total, err
				}
				if gsoSize > 0 {
					numToSplit = (msgLen + gsoSize - 1) / gsoSize
				}
			}
		}
		src := c.connectedRemote
		if withAddr {
			src = parseRawSockaddr(&rx.addrs[i], m.Hdr.Namelen)
		}
		regionOffset := i * recvmmsgSlotSize
		for range numToSplit {
			if total >= len(packets) {
				return total, fmt.Errorf("%w: filling received packet metadata resulted in overflow", io.ErrShortBuffer)
			}
			end := msgLen
			if gsoSize > 0 && start+gsoSize < end {
				end = start + gsoSize
			}
			packets[total] = ReceivedPacket{
				Offset: regionOffset + start,
				Size:   end - start,
				Source: src,
			}
			total++
			start = end
		}
	}
	return total, nil
}

func fillReceivedPackets(msgs []ipv6.Message, slabOffset int, packets []ReceivedPacket, rxOffload bool, fallbackAddr netip.AddrPort) (n int, err error) {
	for i, msg := range msgs {
		var (
			gsoSize    int
			start      int
			numToSplit = 1
		)
		if rxOffload {
			gsoSize, err = getGSOSizeFromControl(msg.OOB[:msg.NN])
			if err != nil {
				return n, err
			}
			if gsoSize > 0 {
				numToSplit = (msg.N + gsoSize - 1) / gsoSize
			}
		}
		addrPort := fallbackAddr
		if ua, ok := msg.Addr.(*net.UDPAddr); ok && ua != nil {
			addrPort = ua.AddrPort()
		}
		regionOffset := i * slabOffset // region may contain multiple coalesced packets
		for j := 0; j < numToSplit; j++ {
			if n >= len(packets) {
				return n, fmt.Errorf("%w: filling received packet metadata resulted in overflow", io.ErrShortBuffer)
			}
			end := msg.N
			if gsoSize > 0 && start+gsoSize < end {
				end = start + gsoSize
			}
			packets[n] = ReceivedPacket{
				Offset: regionOffset + start,
				Size:   end - start,
				Source: addrPort,
			}
			n++
			start = end
		}
	}
	return n, nil
}

func (c *linuxBatchingConn) LocalAddr() net.Addr {
	return c.pc.LocalAddr().(*net.UDPAddr)
}

func (c *linuxBatchingConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return c.pc.WriteToUDPAddrPort(b, addr)
}

func (c *linuxBatchingConn) Close() error {
	return c.pc.Close()
}

// tryEnableRXQOverflowsCounter attempts to enable the SO_RXQ_OVFL socket option
// on pconn, and returns the result. SO_RXQ_OVFL was added in Linux v2.6.33.
func tryEnableRXQOverflowsCounter(pconn nettype.PacketConn) (enabled bool) {
	if c, ok := pconn.(*net.UDPConn); ok {
		rc, err := c.SyscallConn()
		if err != nil {
			return
		}
		rc.Control(func(fd uintptr) {
			enabled = syscall.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RXQ_OVFL, 1) == nil
		})
	}
	return enabled
}

// tryEnableUDPOffload attempts to enable the UDP_GRO socket option on pconn,
// and returns two booleans indicating TX and RX UDP offload support. If knobs
// is non-nil, UDP GSO and/or UDP GRO may be disabled via control-plane node
// attributes.
func tryEnableUDPOffload(pconn nettype.PacketConn, knobs *controlknobs.Knobs) (hasTX bool, hasRX bool) {
	disableGSO := envknob.Bool("TS_DEBUG_DISABLE_UDP_GSO") ||
		(knobs != nil && knobs.DisableUDPGSO.Load())
	disableGRO := envknob.Bool("TS_DEBUG_DISABLE_UDP_GRO") ||
		(knobs != nil && knobs.DisableUDPGRO.Load())
	if c, ok := pconn.(*net.UDPConn); ok {
		rc, err := c.SyscallConn()
		if err != nil {
			return
		}
		err = rc.Control(func(fd uintptr) {
			var errSyscall error
			if !disableGSO {
				_, errSyscall = syscall.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
				hasTX = errSyscall == nil
			}
			if !disableGRO {
				errSyscall = syscall.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1)
				hasRX = errSyscall == nil
			}
		})
		if err != nil {
			return false, false
		}
	}
	return hasTX, hasRX
}

// getGSOSizeFromControl returns the GSO size found in control associated with a
// cmsg type of UDP_GRO, which the kernel populates in the read direction. If no
// GSO size is found or the len(control) < unix.SizeofCmsghdr, this function
// returns 0. A non-nil error will be returned if control is malformed.
func getGSOSizeFromControl(control []byte) (int, error) {
	data, err := getDataFromControl(control, unix.SOL_UDP, unix.UDP_GRO, 2)
	if err != nil {
		return 0, err
	}
	if len(data) >= 2 {
		return int(binary.NativeEndian.Uint16(data)), nil
	}
	return 0, nil
}

// setGSOSizeInControl sets a socket control message in control containing
// gsoSize with an associated cmsg type of UDP_SEGMENT, which we are responsible
// for populating prior to writing towards the kernel. If len(control) < controlMessageSize
// control's len will be set to 0.
func setGSOSizeInControl(control *[]byte, gsoSize uint16) {
	*control = (*control)[:0]
	if cap(*control) < int(unsafe.Sizeof(unix.Cmsghdr{})) {
		return
	}
	if cap(*control) < controlMessageSize {
		return
	}
	*control = (*control)[:cap(*control)]
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&(*control)[0]))
	hdr.Level = unix.SOL_UDP
	hdr.Type = unix.UDP_SEGMENT
	hdr.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16((*control)[unix.SizeofCmsghdr:], gsoSize)
	*control = (*control)[:unix.CmsgSpace(2)]
}

var (
	rxqOverflowsMetricsMu     sync.Mutex
	rxqOverflowsMetricsByName map[string]*clientmetric.Metric
)

// getRXQOverflowsMetric returns a counter-based [*clientmetric.Metric] for the
// provided name in a thread-safe manner. Callers may pass the same metric name
// multiple times, which is common across rebinds of the underlying, associated
// [Conn].
func getRXQOverflowsMetric(name string) *clientmetric.Metric {
	if len(name) == 0 {
		return nil
	}
	rxqOverflowsMetricsMu.Lock()
	defer rxqOverflowsMetricsMu.Unlock()
	m, ok := rxqOverflowsMetricsByName[name]
	if ok {
		return m
	}
	if rxqOverflowsMetricsByName == nil {
		rxqOverflowsMetricsByName = make(map[string]*clientmetric.Metric)
	}
	m = clientmetric.NewCounter(name)
	rxqOverflowsMetricsByName[name] = m
	return m
}

// TryUpgradeToConn probes the capabilities of the OS and pconn, and upgrades
// pconn to a [Conn] if appropriate. If len(rxqOverflowsMetricName) is
// nonzero, then read ops will propagate the SO_RXQ_OVFL control message counter
// to a clientmetric with the supplied name. If knobs is non-nil, UDP GSO
// and/or UDP GRO may be disabled via control-plane node attributes.
func TryUpgradeToConn(pconn nettype.PacketConn, network string, rxqOverflowsMetricName string, knobs *controlknobs.Knobs) nettype.PacketConn {
	if runtime.GOOS != "linux" {
		// Exclude Android.
		return pconn
	}
	if network != "udp4" && network != "udp6" {
		return pconn
	}
	osVer := hostinfo.GetOSVersion()
	if strings.HasPrefix(osVer, "2.") {
		// recvmmsg/sendmmsg were added in 2.6.33, but we support down to
		// 2.6.32 for old NAS devices. See https://github.com/tailscale/tailscale/issues/6807.
		// As a cheap heuristic: if the Linux kernel starts with "2", just
		// consider it too old for mmsg. Nobody who cares about performance runs
		// such ancient kernels. UDP offload was added much later, so no
		// upgrades are available.
		return pconn
	}
	uc, ok := pconn.(*net.UDPConn)
	if !ok {
		return pconn
	}
	b := &linuxBatchingConn{
		pc:      uc,
		network: network,
		isIPv6:  network == "udp6",
		msgsPool: sync.Pool{
			New: func() any {
				return newMsgsBatch()
			},
		},
	}
	if ra, ok := uc.RemoteAddr().(*net.UDPAddr); ok && ra != nil {
		ap := ra.AddrPort()
		b.connectedRemote = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	switch network {
	case "udp4":
		b.xpc = ipv4.NewPacketConn(uc)
	case "udp6":
		b.xpc = ipv6.NewPacketConn(uc)
	default:
		panic("bogus network")
	}
	var txOffload bool
	txOffload, b.rxOffload = tryEnableUDPOffload(uc, knobs)
	b.txOffload.Store(txOffload)
	if knobs != nil {
		b.neverGSOEqualTail = &knobs.NeverGSOEqualTail
	}
	if len(rxqOverflowsMetricName) > 0 && tryEnableRXQOverflowsCounter(uc) {
		// Don't register the metric unless the socket option has been
		// successfully set, otherwise we will report a misleading zero value
		// counter on the wire. This is one reason why we prefer to handle
		// clientmetric instantiation internally, vs letting callers pass them
		// to TryUpgradeToConn.
		b.rxqOverflowsMetric = getRXQOverflowsMetric(rxqOverflowsMetricName)
	}
	if rc, err := uc.SyscallConn(); err == nil {
		b.rc = rc
		b.rxBatch = newLinuxRXBatch(b.rxOffload || b.rxqOverflowsMetric != nil, !b.connectedRemote.IsValid())
		if b.connectedRemote.IsValid() {
			b.connectedTX = newLinuxConnectedTXBatch()
		}
	}
	return b
}

var controlMessageSize = -1 // bomb if used for allocation before init

func init() {
	controlMessageSize =
		unix.CmsgSpace(2) + // UDP_GRO or UDP_SEGMENT gsoSize (uint16)
			unix.CmsgSpace(4) // SO_RXQ_OVFL counter (uint32)
}
