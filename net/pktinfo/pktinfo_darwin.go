// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package pktinfo

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"
)

// appendSrc assumes struct cmsghdr is three 32-bit fields: cmsg_len (socklen_t),
// cmsg_level (int), cmsg_type (int). Fail to compile otherwise.
var _ [0]struct{} = [unix.SizeofCmsghdr - 12]struct{}{}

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
		if v6 {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
			if sockErr != nil {
				return
			}
			v6Only, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY)
			if err != nil || v6Only != 0 {
				return
			}
		}
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVPKTINFO, 1)
	})
	if err != nil {
		return err
	}
	return sockErr
}

func dst(oob []byte) netip.Addr {
	var v6 netip.Addr
	for rem := oob; len(rem) >= unix.SizeofCmsghdr; {
		hdr, data, next, err := unix.ParseOneSocketControlMessage(rem)
		if err != nil {
			break
		}
		rem = next
		switch {
		case hdr.Level == unix.IPPROTO_IP && hdr.Type == unix.IP_PKTINFO:
			// struct in_pktinfo is ipi_ifindex, ipi_spec_dst, ipi_addr.
			// On Darwin (XNU), IP_RECVPKTINFO leaves ipi_spec_dst zero and
			// populates ipi_addr with the packet's destination IP; prefer
			// ipi_spec_dst if populated, otherwise fall back to ipi_addr.
			if len(data) >= unix.SizeofInet4Pktinfo {
				if spec := netip.AddrFrom4([4]byte(data[4:8])); !spec.IsUnspecified() {
					return spec
				}
				return netip.AddrFrom4([4]byte(data[8:12]))
			}
		case hdr.Level == unix.IPPROTO_IPV6 && hdr.Type == unix.IPV6_PKTINFO:
			// struct in6_pktinfo is ipi6_addr followed by ipi6_ifindex.
			if len(data) >= unix.SizeofInet6Pktinfo {
				v6 = netip.AddrFrom16([16]byte(data[:16])).Unmap()
			}
		}
	}
	return v6
}

func appendSrc(b []byte, src netip.Addr) []byte {
	var level, typ, dataLen int
	if src.Is4() {
		level, typ, dataLen = unix.IPPROTO_IP, unix.IP_PKTINFO, unix.SizeofInet4Pktinfo
	} else {
		level, typ, dataLen = unix.IPPROTO_IPV6, unix.IPV6_PKTINFO, unix.SizeofInet6Pktinfo
	}
	start := len(b)
	b = slices.Grow(b, unix.CmsgSpace(dataLen))[:start+unix.CmsgSpace(dataLen)]
	clear(b[start:])

	hdr := b[start:]
	binary.NativeEndian.PutUint32(hdr[0:], uint32(unix.CmsgLen(dataLen)))
	binary.NativeEndian.PutUint32(hdr[4:], uint32(level))
	binary.NativeEndian.PutUint32(hdr[8:], uint32(typ))

	data := hdr[unix.CmsgLen(0):]
	if src.Is4() {
		// struct in_pktinfo is ipi_ifindex, ipi_spec_dst, ipi_addr.
		a := src.As4()
		copy(data[4:], a[:])
	} else {
		// struct in6_pktinfo is ipi6_addr followed by ipi6_ifindex.
		a := src.As16()
		copy(data, a[:])
	}
	return b
}
