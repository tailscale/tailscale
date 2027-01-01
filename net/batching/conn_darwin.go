// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin

package batching

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"tailscale.com/control/controlknobs"
	"tailscale.com/net/packet"
	"tailscale.com/types/nettype"
)

var (
	// [darwinBatchingConn] implements [Conn].
	_ Conn = (*darwinBatchingConn)(nil)
)

// msghdrX matches XNU's struct msghdr_x on 64-bit Darwin (macOS & iOS).
type msghdrX struct {
	Name       *byte
	Namelen    uint32
	_          [4]byte
	Iov        *unix.Iovec
	Iovlen     int32
	_          [4]byte
	Control    *byte
	Controllen uint32
	Flags      int32
	Datalen    uintptr // size_t msg_datalen
}

// Compile-time layout assertions for 64-bit Darwin struct msghdr_x.
const (
	_ = uint(56 - unsafe.Sizeof(msghdrX{}))
	_ = uint(unsafe.Sizeof(msghdrX{}) - 56)
	_ = uint(48 - unsafe.Offsetof(msghdrX{}.Datalen))
	_ = uint(unsafe.Offsetof(msghdrX{}.Datalen) - 48)
)

//go:linkname syscall_syscall6 syscall.syscall6
func syscall_syscall6(fn, a1, a2, a3, a4, a5, a6 uintptr) (r1, r2 uintptr, err syscall.Errno)

var (
	libc_recvmsg_x_trampoline_addr uintptr
	libc_sendmsg_x_trampoline_addr uintptr
)

//go:cgo_import_dynamic libc_recvmsg_x recvmsg_x "/usr/lib/libSystem.B.dylib"
//go:cgo_import_dynamic libc_sendmsg_x sendmsg_x "/usr/lib/libSystem.B.dylib"

func recvmsgX(fd int, msgs []msghdrX, flags int) (int, syscall.Errno) {
	r1, _, errno := syscall_syscall6(
		libc_recvmsg_x_trampoline_addr,
		uintptr(fd),
		uintptr(unsafe.Pointer(&msgs[0])),
		uintptr(len(msgs)),
		uintptr(flags),
		0,
		0,
	)
	if errno != 0 {
		return 0, errno
	}
	return int(r1), 0
}

func sendmsgX(fd int, msgs []msghdrX, flags int) (int, syscall.Errno) {
	r1, _, errno := syscall_syscall6(
		libc_sendmsg_x_trampoline_addr,
		uintptr(fd),
		uintptr(unsafe.Pointer(&msgs[0])),
		uintptr(len(msgs)),
		uintptr(flags),
		0,
		0,
	)
	if errno != 0 {
		return 0, errno
	}
	return int(r1), 0
}

const (
	// darwinMaxBatchSize caps the per-syscall msghdr_x array on macOS.
	darwinMaxBatchSize = 64
	// iosMaxBatchSize uses a smaller per-syscall msghdr_x array to keep
	// steady-state pool memory bounded within the iOS NetworkExtension budget.
	iosMaxBatchSize = 32
	// darwinDefaultReadSlotSize is the default per-datagram buffer size for
	// recvmsg_x. Without UDP GRO, each slot holds a single datagram; 4096 bytes
	// accommodates standard and 4K MTU datagrams while allowing up to 32 packets
	// per 128 KiB slab (4x more than 16 KiB slots). If a larger datagram arrives
	// (MSG_TRUNC), the conn automatically widens its slot size to
	// darwinLargeReadSlotSize.
	darwinDefaultReadSlotSize = 4096
	// darwinLargeReadSlotSize matches Linux's non-GRO slot size (~16 KiB),
	// safely above macOS's default net.inet.udp.maxdgram (9216) and jumbo frames.
	darwinLargeReadSlotSize = (1<<16 - 1) / 4
)

var emptyPayloadByte byte

// darwinBatch holds recyclable per-call buffers for recvmsg_x / sendmsg_x.
// readFn and writeFn are bound once at pool creation so syscall.RawConn
// callbacks incur zero heap allocations on the hot path.
type darwinBatch struct {
	msgs    []msghdrX
	iovs    []unix.Iovec
	addrs4  []unix.RawSockaddrInet4 // non-nil only for unconnected udp4
	addrs6  []unix.RawSockaddrInet6 // non-nil only for unconnected udp6
	txAddr4 unix.RawSockaddrInet4
	txAddr6 unix.RawSockaddrInet6

	// Per-call state accessed by the pre-bound readFn / writeFn closures.
	opCount int
	opHead  int
	opN     int
	opErr   syscall.Errno
	readFn  func(fd uintptr) bool
	writeFn func(fd uintptr) bool
}

// darwinBatchingConn is a Darwin (macOS & iOS) UDP socket that provides
// batched I/O via libSystem's recvmsg_x and sendmsg_x.
type darwinBatchingConn struct {
	pc              *net.UDPConn
	rc              syscall.RawConn
	network         string
	isIPv6          bool
	connectedRemote netip.AddrPort // valid when pc is a connected UDP socket
	batchCap        int
	readSlotSize    atomic.Int32
	batchPool       sync.Pool
	readOpMu        sync.Mutex
	writeOpMu       sync.Mutex
	connectedRX     *darwinBatch // non-nil for connected sockets; guarded by readOpMu
	connectedTX     *darwinBatch // non-nil for connected sockets; guarded by writeOpMu
}

func newDarwinBatch(batchCap int, connected, isIPv6 bool) *darwinBatch {
	batch := &darwinBatch{
		msgs: make([]msghdrX, batchCap),
		iovs: make([]unix.Iovec, batchCap),
	}
	if !connected {
		if !isIPv6 {
			batch.addrs4 = make([]unix.RawSockaddrInet4, batchCap)
		} else {
			batch.addrs6 = make([]unix.RawSockaddrInet6, batchCap)
		}
	}
	batch.readFn = func(fd uintptr) bool {
		for {
			n, errno := recvmsgX(int(fd), batch.msgs[:batch.opCount], 0)
			if errno == unix.EINTR {
				continue
			}
			if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
				return false
			}
			batch.opN = n
			batch.opErr = errno
			return true
		}
	}
	batch.writeFn = func(fd uintptr) bool {
		for batch.opHead < batch.opCount {
			sent, errno := sendmsgX(int(fd), batch.msgs[batch.opHead:batch.opCount], 0)
			if errno == unix.EINTR {
				continue
			}
			if errno == unix.EAGAIN || errno == unix.EWOULDBLOCK {
				return false
			}
			if errno != 0 {
				batch.opErr = errno
				return true
			}
			if sent <= 0 {
				batch.opErr = unix.EIO
				return true
			}
			batch.opHead += sent
		}
		return true
	}
	return batch
}

func resetDarwinBatch(b *darwinBatch, used int) {
	for i := range used {
		b.iovs[i].Base = nil
		b.iovs[i].Len = 0
		b.msgs[i].Name = nil
		b.msgs[i].Namelen = 0
		b.msgs[i].Flags = 0
		b.msgs[i].Datalen = 0
	}
}

func (c *darwinBatchingConn) getBatch() *darwinBatch {
	return c.batchPool.Get().(*darwinBatch)
}

func (c *darwinBatchingConn) putBatch(b *darwinBatch, used int) {
	resetDarwinBatch(b, used)
	c.batchPool.Put(b)
}

func (c *darwinBatchingConn) ReadFromUDPAddrPort(p []byte) (int, netip.AddrPort, error) {
	return 0, netip.AddrPort{}, errors.New("single packet reads are unsupported")
}

func (c *darwinBatchingConn) SetDeadline(t time.Time) error {
	return c.pc.SetDeadline(t)
}

func (c *darwinBatchingConn) SetReadDeadline(t time.Time) error {
	return c.pc.SetReadDeadline(t)
}

func (c *darwinBatchingConn) SetWriteDeadline(t time.Time) error {
	return c.pc.SetWriteDeadline(t)
}

func (c *darwinBatchingConn) LocalAddr() net.Addr {
	return c.pc.LocalAddr().(*net.UDPAddr)
}

func (c *darwinBatchingConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return c.pc.WriteToUDPAddrPort(b, addr)
}

func (c *darwinBatchingConn) Close() error {
	return c.pc.Close()
}

func (c *darwinBatchingConn) SyscallConn() (syscall.RawConn, error) {
	return c.pc.SyscallConn()
}

func htons(p uint16) uint16 {
	return (p << 8) | (p >> 8)
}

func zoneToScopeID(zone string) uint32 {
	if zone == "" {
		return 0
	}
	if ifi, err := net.InterfaceByName(zone); err == nil {
		return uint32(ifi.Index)
	}
	if n, err := strconv.Atoi(zone); err == nil && n > 0 {
		return uint32(n)
	}
	return 0
}

func scopeIDToZone(id uint32) string {
	if id == 0 {
		return ""
	}
	if ifi, err := net.InterfaceByIndex(int(id)); err == nil {
		return ifi.Name
	}
	return strconv.FormatUint(uint64(id), 10)
}

func (c *darwinBatchingConn) ReadBatch(slab []byte, packets []ReceivedPacket) (int, error) {
	if len(slab) < ReadSlabMultiple {
		return 0, fmt.Errorf("len(slab): %d < ReadSlabMultiple(%d)", len(slab), ReadSlabMultiple)
	}
	if len(packets) < MinimumReadBatchSize {
		return 0, fmt.Errorf("len(packets): %d < MinimumReadBatchSize(%d)", len(packets), MinimumReadBatchSize)
	}

	slotSize := int(c.readSlotSize.Load())
	maxMsgCount := min(
		len(slab)/slotSize,
		len(packets),
		c.batchCap,
	)
	if maxMsgCount == 0 {
		return 0, nil
	}

	var b *darwinBatch
	if c.connectedRX != nil {
		c.readOpMu.Lock()
		b = c.connectedRX
		defer func() {
			resetDarwinBatch(b, maxMsgCount)
			c.readOpMu.Unlock()
		}()
	} else {
		b = c.getBatch()
		defer c.putBatch(b, maxMsgCount)
	}

	connected := c.connectedRemote.IsValid()
	for i := range maxMsgCount {
		slotStart := i * slotSize
		b.iovs[i].Base = &slab[slotStart]
		b.iovs[i].Len = uint64(slotSize)
		m := &b.msgs[i]
		m.Iov = &b.iovs[i]
		m.Iovlen = 1
		m.Control = nil
		m.Controllen = 0
		m.Flags = 0
		m.Datalen = 0
		if connected {
			m.Name = nil
			m.Namelen = 0
		} else if !c.isIPv6 {
			m.Name = (*byte)(unsafe.Pointer(&b.addrs4[i]))
			m.Namelen = unix.SizeofSockaddrInet4
		} else {
			m.Name = (*byte)(unsafe.Pointer(&b.addrs6[i]))
			m.Namelen = unix.SizeofSockaddrInet6
		}
	}

	b.opCount = maxMsgCount
	b.opN = 0
	b.opErr = 0
	rcErr := c.rc.Read(b.readFn)
	runtime.KeepAlive(slab)
	runtime.KeepAlive(b)
	if rcErr != nil {
		return 0, rcErr
	}
	if b.opErr != 0 {
		return 0, &net.OpError{
			Op:     "read",
			Net:    c.network,
			Source: c.pc.LocalAddr(),
			Err:    b.opErr,
		}
	}
	n := b.opN

	for i := range n {
		if (b.msgs[i].Flags&unix.MSG_TRUNC != 0 || int(b.msgs[i].Datalen) >= slotSize) && slotSize < darwinLargeReadSlotSize {
			c.readSlotSize.Store(darwinLargeReadSlotSize)
		}
		var src netip.AddrPort
		if connected {
			src = c.connectedRemote
		} else if !c.isIPv6 {
			sa := &b.addrs4[i]
			src = netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), htons(sa.Port))
		} else {
			sa := &b.addrs6[i]
			ip := netip.AddrFrom16(sa.Addr).Unmap()
			if sa.Scope_id != 0 && ip.Is6() {
				ip = ip.WithZone(scopeIDToZone(sa.Scope_id))
			}
			src = netip.AddrPortFrom(ip, htons(sa.Port))
		}
		pktSize := min(int(b.msgs[i].Datalen), slotSize)
		packets[i] = ReceivedPacket{
			Offset: i * slotSize,
			Size:   pktSize,
			Source: src,
		}
	}
	return n, nil
}

func (c *darwinBatchingConn) WriteBatchTo(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, offset int) error {
	if len(buffs) == 0 {
		return nil
	}

	used := min(len(buffs), c.batchCap)
	var b *darwinBatch
	if c.connectedTX != nil {
		c.writeOpMu.Lock()
		b = c.connectedTX
		defer func() {
			resetDarwinBatch(b, used)
			c.writeOpMu.Unlock()
		}()
	} else {
		b = c.getBatch()
		defer c.putBatch(b, used)
	}

	var (
		namePtr *byte
		nameLen uint32
	)
	if addr.IsValid() {
		if !c.isIPv6 {
			ip := addr.Addr().Unmap()
			if !ip.Is4() {
				return &net.OpError{
					Op:   "write",
					Net:  c.network,
					Addr: net.UDPAddrFromAddrPort(addr),
					Err:  unix.EAFNOSUPPORT,
				}
			}
			b.txAddr4 = unix.RawSockaddrInet4{
				Len:    unix.SizeofSockaddrInet4,
				Family: unix.AF_INET,
				Port:   htons(addr.Port()),
				Addr:   ip.As4(),
			}
			namePtr = (*byte)(unsafe.Pointer(&b.txAddr4))
			nameLen = unix.SizeofSockaddrInet4
		} else {
			ip := addr.Addr()
			b.txAddr6 = unix.RawSockaddrInet6{
				Len:      unix.SizeofSockaddrInet6,
				Family:   unix.AF_INET6,
				Port:     htons(addr.Port()),
				Addr:     ip.As16(),
				Scope_id: zoneToScopeID(ip.Zone()),
			}
			namePtr = (*byte)(unsafe.Pointer(&b.txAddr6))
			nameLen = unix.SizeofSockaddrInet6
		}
	}

	vniIsSet := geneve.VNI.IsSet()
	sliceOffset := offset
	if vniIsSet {
		sliceOffset -= packet.GeneveFixedHeaderLength
	}

	for start := 0; start < len(buffs); start += c.batchCap {
		end := min(start+c.batchCap, len(buffs))
		chunk := buffs[start:end]
		for i, buf := range chunk {
			if vniIsSet {
				geneve.Encode(buf)
			}
			payload := buf[sliceOffset:]
			if len(payload) > 0 {
				b.iovs[i].Base = &payload[0]
				b.iovs[i].Len = uint64(len(payload))
			} else {
				b.iovs[i].Base = &emptyPayloadByte
				b.iovs[i].Len = 0
			}
			m := &b.msgs[i]
			m.Name = namePtr
			m.Namelen = nameLen
			m.Iov = &b.iovs[i]
			m.Iovlen = 1
			m.Control = nil
			m.Controllen = 0
			m.Flags = 0
			m.Datalen = 0
		}

		b.opHead = 0
		b.opCount = len(chunk)
		b.opErr = 0
		rcErr := c.rc.Write(b.writeFn)
		runtime.KeepAlive(buffs)
		runtime.KeepAlive(b)
		if rcErr != nil {
			return rcErr
		}
		if b.opErr != 0 {
			var dst net.Addr
			if addr.IsValid() {
				dst = net.UDPAddrFromAddrPort(addr)
			} else if c.connectedRemote.IsValid() {
				dst = net.UDPAddrFromAddrPort(c.connectedRemote)
			}
			return &net.OpError{
				Op:     "write",
				Net:    c.network,
				Source: c.pc.LocalAddr(),
				Addr:   dst,
				Err:    b.opErr,
			}
		}
	}
	return nil
}

// TryUpgradeToConn upgrades pconn to a Darwin [Conn] backed by libSystem's
// recvmsg_x and sendmsg_x on macOS and iOS.
func TryUpgradeToConn(pconn nettype.PacketConn, network string, _ string, _ *controlknobs.Knobs) nettype.PacketConn {
	if network != "udp4" && network != "udp6" {
		return pconn
	}
	uc, ok := pconn.(*net.UDPConn)
	if !ok {
		return pconn
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return pconn
	}

	batchCap := darwinMaxBatchSize
	if runtime.GOOS == "ios" {
		batchCap = iosMaxBatchSize
	}

	var connectedRemote netip.AddrPort
	if ra, ok := uc.RemoteAddr().(*net.UDPAddr); ok && ra != nil {
		ap := ra.AddrPort()
		connectedRemote = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	isIPv6 := network == "udp6"
	connected := connectedRemote.IsValid()

	b := &darwinBatchingConn{
		pc:              uc,
		rc:              rc,
		network:         network,
		isIPv6:          isIPv6,
		connectedRemote: connectedRemote,
		batchCap:        batchCap,
		batchPool: sync.Pool{
			New: func() any {
				return newDarwinBatch(batchCap, connected, isIPv6)
			},
		},
	}
	if connected {
		b.connectedRX = newDarwinBatch(batchCap, true, isIPv6)
		b.connectedTX = newDarwinBatch(batchCap, true, isIPv6)
	}
	b.readSlotSize.Store(darwinDefaultReadSlotSize)
	return b
}
