// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package checksum

import (
	"encoding/binary"

	"tailscale.com/types/ipproto"
)

// FinishV6Transport returns b with a valid TCP or UDP checksum, and whether
// it had to compute one.
//
// It applies only to an IPv6 packet whose TCP or UDP header directly follows
// the fixed IPv6 header and whose payload length matches len(b). Any other
// packet, and one whose checksum is already valid, is returned as is. When
// the checksum is not valid, FinishV6Transport returns a copy with the
// checksum computed; b itself is never modified.
//
// On macOS, packets the kernel sends to the node's own IPv6 address can
// reach the utun with the transport checksum left unfinished, because the
// kernel takes its checksum decision from the loopback route for the
// address. Packets reflected back into the OS must be finished first, or
// the OS drops them as having a bad checksum.
func FinishV6Transport(b []byte) (out []byte, fixed bool) {
	if len(b) < 40 || b[0]>>4 != 6 {
		return b, false
	}
	payloadLen := int(binary.BigEndian.Uint16(b[4:6]))
	if len(b) != 40+payloadLen {
		return b, false
	}
	var off, minLen int
	switch ipproto.Proto(b[6]) {
	case ipproto.TCP:
		off, minLen = offsetTCPChecksum, minTCPSize
	case ipproto.UDP:
		off, minLen = offsetUDPChecksum, minUDPSize
	default:
		return b, false
	}
	if payloadLen < minLen {
		return b, false
	}
	if v6TransportSum(b) == 0xffff {
		return b, false
	}
	out = make([]byte, len(b))
	copy(out, b)
	binary.BigEndian.PutUint16(out[40+off:], 0)
	sum := ^v6TransportSum(out)
	if sum == 0 && ipproto.Proto(b[6]) == ipproto.UDP {
		sum = 0xffff // RFC 8200 section 8.1: a computed zero is sent as all ones
	}
	binary.BigEndian.PutUint16(out[40+off:], sum)
	return out, true
}

// v6TransportSum is the folded one's complement sum of the IPv6 pseudo-header
// and the transport segment of b, checksum field included.
func v6TransportSum(b []byte) uint16 {
	var sum uint32
	add := func(p []byte) {
		for len(p) >= 2 {
			sum += uint32(binary.BigEndian.Uint16(p))
			p = p[2:]
		}
		if len(p) == 1 {
			sum += uint32(p[0]) << 8
		}
	}
	add(b[8:40]) // source and destination addresses
	sum += uint32(len(b) - 40)
	sum += uint32(b[6])
	add(b[40:])
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}
