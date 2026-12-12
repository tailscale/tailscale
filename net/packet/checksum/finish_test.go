// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package checksum

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	gchecksum "gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"tailscale.com/types/ipproto"
)

// ownV6 is the node's own address: a reflected packet goes from it to itself.
var ownV6 = netip.MustParseAddr("fd7a:115c:a1e0::1234:5678")

// v6Segment builds an IPv6 packet carrying a TCP or UDP segment with the
// given payload. The checksum field holds what the checksum() callback
// returns, given the correct checksum and the pseudo-header partial sum.
func v6Segment(proto ipproto.Proto, payload []byte, cksum func(good, partial uint16) uint16) []byte {
	var hdrLen, off int
	switch proto {
	case ipproto.TCP:
		hdrLen, off = 20, offsetTCPChecksum
	case ipproto.UDP:
		hdrLen, off = 8, offsetUDPChecksum
	}
	seg := make([]byte, hdrLen+len(payload))
	binary.BigEndian.PutUint16(seg[0:2], 50000)
	binary.BigEndian.PutUint16(seg[2:4], 8080)
	if proto == ipproto.TCP {
		seg[12] = 5 << 4 // data offset
		seg[13] = 0x02   // SYN
	} else {
		binary.BigEndian.PutUint16(seg[4:6], uint16(len(seg)))
	}
	copy(seg[hdrLen:], payload)

	src, dst := ownV6.As16(), ownV6.As16()
	partial := header.PseudoHeaderChecksum(tcpip.TransportProtocolNumber(proto),
		tcpip.AddrFrom16Slice(src[:]), tcpip.AddrFrom16Slice(dst[:]), uint16(len(seg)))
	good := ^gchecksum.Checksum(seg, partial)
	if proto == ipproto.UDP && good == 0 {
		good = 0xffff
	}
	binary.BigEndian.PutUint16(seg[off:], cksum(good, partial))

	b := make([]byte, 40+len(seg))
	b[0] = 6 << 4
	binary.BigEndian.PutUint16(b[4:6], uint16(len(seg)))
	b[6] = byte(proto)
	b[7] = 64
	copy(b[8:24], src[:])
	copy(b[24:40], dst[:])
	copy(b[40:], seg)
	return b
}

func good(g, _ uint16) uint16    { return g }
func partial(_, p uint16) uint16 { return p } // left for loopback offload
func zero(_, _ uint16) uint16    { return 0 }

func TestFinishV6Transport(t *testing.T) {
	for _, proto := range []ipproto.Proto{ipproto.TCP, ipproto.UDP} {
		for _, payload := range [][]byte{nil, []byte("hello"), bytes.Repeat([]byte{0xab}, 1001)} {
			want := v6Segment(proto, payload, good)

			got, fixed := FinishV6Transport(want)
			if fixed || &got[0] != &want[0] {
				t.Errorf("%v len %d: a valid checksum was changed", proto, len(payload))
			}

			for name, bad := range map[string]func(uint16, uint16) uint16{"partial": partial, "zero": zero} {
				in := v6Segment(proto, payload, bad)
				orig := bytes.Clone(in)
				got, fixed := FinishV6Transport(in)
				if !fixed || !bytes.Equal(got, want) {
					t.Errorf("%v len %d, %s checksum: got % x, want % x", proto, len(payload), name, got[40:60], want[40:60])
				}
				if !bytes.Equal(in, orig) {
					t.Errorf("%v len %d, %s checksum: the input was modified", proto, len(payload), name)
				}
			}
		}
	}
}

func TestFinishV6TransportLeavesOthersAlone(t *testing.T) {
	udp := v6Segment(ipproto.UDP, []byte("x"), partial)
	mutate := func(f func(b []byte) []byte) []byte { return f(bytes.Clone(udp)) }
	cases := map[string][]byte{
		"ipv4":           mutate(func(b []byte) []byte { b[0] = 4 << 4; return b }),
		"icmpv6":         mutate(func(b []byte) []byte { b[6] = byte(ipproto.ICMPv6); return b }),
		"fragment":       mutate(func(b []byte) []byte { b[6] = 44; return b }),
		"hop-by-hop":     mutate(func(b []byte) []byte { b[6] = 0; return b }),
		"short":          udp[:30],
		"length too big": mutate(func(b []byte) []byte { binary.BigEndian.PutUint16(b[4:6], 500); return b }),
		"truncated":      udp[:len(udp)-1],
		"udp too short":  mutate(func(b []byte) []byte { binary.BigEndian.PutUint16(b[4:6], 4); return b[:44] }),
	}
	for name, b := range cases {
		orig := bytes.Clone(b)
		got, fixed := FinishV6Transport(b)
		if fixed || !bytes.Equal(got, orig) {
			t.Errorf("%s: packet was changed", name)
		}
	}
}
