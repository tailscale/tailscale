// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package pktinfo

import (
	"encoding/binary"
	"math/bits"
	"net"
	"net/netip"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wsaCmsgLenSize   = bits.UintSize / 8
	wsaCmsgHdrSize   = int(unsafe.Sizeof(windows.WSACMSGHDR{}))
	wsaCmsgHdrAlign  = int(unsafe.Alignof(windows.WSACMSGHDR{}))
	sizeofInPktinfo  = int(unsafe.Sizeof(windows.IN_PKTINFO{}))
	sizeofIn6Pktinfo = int(unsafe.Sizeof(windows.IN6_PKTINFO{}))
)

// Verify WSACMSGHDR layout: Len (uintptr), Level (int32), Type (int32).
var _ [0]struct{} = [wsaCmsgHdrSize - wsaCmsgLenSize - 8]struct{}{}

func wsaCmsgAlign(n int) int {
	return (n + wsaCmsgHdrAlign - 1) &^ (wsaCmsgHdrAlign - 1)
}

func wsaCmsgLen(dataLen int) int {
	return wsaCmsgHdrSize + dataLen
}

func wsaCmsgSpace(dataLen int) int {
	return wsaCmsgHdrSize + wsaCmsgAlign(dataLen)
}

func enable(pc *net.UDPConn) error {
	v6 := true
	if la, ok := pc.LocalAddr().(*net.UDPAddr); ok && la.IP.To4() != nil {
		v6 = false
	}
	rc, err := pc.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	err = rc.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if v6 {
			sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, 1)
			if sockErr != nil {
				return
			}
			v6Only, err := windows.GetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_V6ONLY)
			if err != nil || v6Only != 0 {
				return
			}
		}
		sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_PKTINFO, 1)
	})
	if err != nil {
		return err
	}
	return sockErr
}

func dst(oob []byte) netip.Addr {
	var v6 netip.Addr
	for rem := oob; len(rem) >= wsaCmsgHdrSize; {
		var cmsgLen int
		switch wsaCmsgLenSize {
		case 8:
			cmsgLen = int(binary.NativeEndian.Uint64(rem))
		case 4:
			cmsgLen = int(binary.NativeEndian.Uint32(rem))
		}
		if cmsgLen < wsaCmsgHdrSize || cmsgLen > len(rem) {
			break
		}
		level := int32(binary.NativeEndian.Uint32(rem[wsaCmsgLenSize:]))
		typ := int32(binary.NativeEndian.Uint32(rem[wsaCmsgLenSize+4:]))
		data := rem[wsaCmsgHdrSize:cmsgLen]
		switch {
		case level == windows.IPPROTO_IP && typ == windows.IP_PKTINFO:
			// IN_PKTINFO is ipi_addr ([4]byte) followed by ipi_ifindex (uint32).
			if len(data) >= sizeofInPktinfo {
				return netip.AddrFrom4([4]byte(data[:4]))
			}
		case level == windows.IPPROTO_IPV6 && typ == windows.IPV6_PKTINFO:
			// IN6_PKTINFO is ipi6_addr ([16]byte) followed by ipi6_ifindex (uint32).
			if len(data) >= sizeofIn6Pktinfo {
				v6 = netip.AddrFrom16([16]byte(data[:16])).Unmap()
			}
		}
		step := wsaCmsgAlign(cmsgLen)
		if step <= 0 || step >= len(rem) {
			break
		}
		rem = rem[step:]
	}
	return v6
}

func appendSrc(b []byte, src netip.Addr) []byte {
	var level, typ, dataLen int
	if src.Is4() {
		level, typ, dataLen = windows.IPPROTO_IP, windows.IP_PKTINFO, sizeofInPktinfo
	} else {
		level, typ, dataLen = windows.IPPROTO_IPV6, windows.IPV6_PKTINFO, sizeofIn6Pktinfo
	}
	space := wsaCmsgSpace(dataLen)
	start := len(b)
	b = slices.Grow(b, space)[:start+space]
	clear(b[start:])

	hdr := b[start:]
	switch wsaCmsgLenSize {
	case 8:
		binary.NativeEndian.PutUint64(hdr, uint64(wsaCmsgLen(dataLen)))
	case 4:
		binary.NativeEndian.PutUint32(hdr, uint32(wsaCmsgLen(dataLen)))
	}
	binary.NativeEndian.PutUint32(hdr[wsaCmsgLenSize:], uint32(level))
	binary.NativeEndian.PutUint32(hdr[wsaCmsgLenSize+4:], uint32(typ))

	data := hdr[wsaCmsgHdrSize:]
	if src.Is4() {
		// IN_PKTINFO is ipi_addr ([4]byte) followed by ipi_ifindex (uint32).
		a := src.As4()
		copy(data, a[:])
	} else {
		// IN6_PKTINFO is ipi6_addr ([16]byte) followed by ipi6_ifindex (uint32).
		a := src.As16()
		copy(data, a[:])
	}
	return b
}
