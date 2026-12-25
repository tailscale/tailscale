// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package batching

import (
	"net"
	"net/netip"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	udpSendMsgSize        = windows.UDP_SEND_MSG_SIZE
	windowsMaxUDPPayload4 = 1<<16 - 1 - 20 - 8 // IPv4 and UDP headers
	windowsMaxUDPPayload6 = 1<<16 - 1 - 8      // UDP header
)

var windowsSegmentPayloads = sync.Pool{New: func() any { return new([windowsMaxUDPPayload6]byte) }}

// tryWriteSegmented sends at most one run of compatible datagrams at the start
// of buffs. It returns (0, nil) if there is no run of at least two datagrams.
// On error no datagrams from the run were sent; the caller decides whether to
// retry with ordinary UDP writes.
func tryWriteSegmented(c *net.UDPConn, buffs [][]byte, addr netip.AddrPort, offset int) (sent int, err error) {
	if len(buffs) < 2 || offset < 0 || offset >= len(buffs[0]) {
		return 0, nil
	}
	maxPayload := windowsMaxUDPPayload6
	if addr.Addr().Unmap().Is4() {
		maxPayload = windowsMaxUDPPayload4
	}

	segmentSize := len(buffs[0]) - offset
	payloadLen := segmentSize
	count := 1
	for count < len(buffs) {
		size := len(buffs[count]) - offset
		if size <= 0 || size > segmentSize || size > maxPayload-payloadLen {
			break
		}
		payloadLen += size
		count++
		if size < segmentSize {
			break // Only the last datagram may be shorter.
		}
	}
	if count == 1 {
		return 0, nil
	}

	// WriteMsgUDPAddrPort is the Go API that supplies both a destination and
	// per-message control data. It takes a single payload slice, and waits for
	// Windows overlapped I/O to finish before the scratch buffer can be reused.
	scratch := windowsSegmentPayloads.Get().(*[windowsMaxUDPPayload6]byte)
	defer windowsSegmentPayloads.Put(scratch)
	payload := scratch[:0:payloadLen]
	for _, b := range buffs[:count] {
		payload = append(payload, b[offset:]...)
	}

	// Follow WSA_CMSG_LEN(sizeof(DWORD)) for Header.Len and
	// WSA_CMSG_SPACE(sizeof(DWORD)) for the buffer length. Go gives the
	// struct the same trailing alignment as Winsock, on 32 and 64 bits.
	control := struct {
		Header windows.WSACMSGHDR
		Size   uint32
	}{Size: uint32(segmentSize)}
	control.Header = windows.WSACMSGHDR{
		Len:   unsafe.Offsetof(control.Size) + unsafe.Sizeof(control.Size),
		Level: windows.IPPROTO_UDP,
		Type:  udpSendMsgSize,
	}
	oob := unsafe.Slice((*byte)(unsafe.Pointer(&control)), unsafe.Sizeof(control))
	if _, _, err := c.WriteMsgUDPAddrPort(payload, oob, addr); err != nil {
		return 0, err
	}
	return count, nil
}
