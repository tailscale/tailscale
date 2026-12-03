// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package packet

import (
	"encoding/binary"
	"net/netip"

	"tailscale.com/types/ipproto"
)

// TCPSeqAck returns the sequence and acknowledgment numbers of a TCP packet,
// and whether q is one with a complete TCP header.
func (q *Parsed) TCPSeqAck() (seq, ack uint32, ok bool) {
	if q.IPProto != ipproto.TCP || q.subofs+20 > len(q.b) {
		return 0, 0, false
	}
	h := q.b[q.subofs:]
	return binary.BigEndian.Uint32(h[4:8]), binary.BigEndian.Uint32(h[8:12]), true
}

// GenerateTCP returns a payload-free IPv4 or IPv6 TCP segment from src to dst
// with valid checksums. It returns nil when src and dst are
// not of the same address family.
func GenerateTCP(src, dst netip.AddrPort, seq, ack uint32, flags TCPFlag) []byte {
	sa, da := src.Addr(), dst.Addr()
	var pkt []byte
	switch {
	case sa.Is4() && da.Is4():
		pkt = make([]byte, 40)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:], 40)
		pkt[8] = 64
		pkt[9] = byte(ipproto.TCP)
		s, d := sa.As4(), da.As4()
		copy(pkt[12:16], s[:])
		copy(pkt[16:20], d[:])
		binary.BigEndian.PutUint16(pkt[10:], ^foldChecksum(sumChecksum(0, pkt[:20])))
	case sa.Is6() && da.Is6():
		pkt = make([]byte, 60)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:], 20)
		pkt[6] = byte(ipproto.TCP)
		pkt[7] = 64
		s, d := sa.As16(), da.As16()
		copy(pkt[8:24], s[:])
		copy(pkt[24:40], d[:])
	default:
		return nil
	}
	tcp := pkt[len(pkt)-20:]
	binary.BigEndian.PutUint16(tcp[0:], src.Port())
	binary.BigEndian.PutUint16(tcp[2:], dst.Port())
	binary.BigEndian.PutUint32(tcp[4:], seq)
	binary.BigEndian.PutUint32(tcp[8:], ack)
	tcp[12] = 5 << 4
	tcp[13] = byte(flags)
	sum := sumChecksum(sumChecksum(0, sa.AsSlice()), da.AsSlice()) + uint32(ipproto.TCP) + uint32(len(tcp))
	binary.BigEndian.PutUint16(tcp[16:], ^foldChecksum(sumChecksum(sum, tcp)))
	return pkt
}

func sumChecksum(s uint32, b []byte) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

func foldChecksum(s uint32) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}
