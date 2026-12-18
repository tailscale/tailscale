// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package packet

import (
	"net/netip"
	"testing"

	"tailscale.com/types/ipproto"
)

func TestGenerateTCP(t *testing.T) {
	for _, tc := range []struct{ src, dst string }{
		{"100.100.0.1:80", "100.64.0.9:40000"},
		{"[fd7a:115c:a1e0::3c2b:c47e]:80", "[fd7a:115c:a1e0::9]:40001"},
	} {
		src, dst := netip.MustParseAddrPort(tc.src), netip.MustParseAddrPort(tc.dst)
		b := GenerateTCP(src, dst, 0xdeadbeef, 0x01020304, TCPRst|TCPAck)
		var p Parsed
		p.Decode(b)
		if p.IPProto != ipproto.TCP || p.Src != src || p.Dst != dst || p.TCPFlags != TCPRst|TCPAck {
			t.Fatalf("%s: decoded %v %v -> %v flags %v", tc.src, p.IPProto, p.Src, p.Dst, p.TCPFlags)
		}
		seq, ack, ok := p.TCPSeqAck()
		if !ok || seq != 0xdeadbeef || ack != 0x01020304 {
			t.Errorf("%s: seq/ack = %#x/%#x %v", tc.src, seq, ack, ok)
		}
		tcp := b[p.subofs:]
		pseudo := sumChecksum(sumChecksum(0, src.Addr().AsSlice()), dst.Addr().AsSlice()) + uint32(ipproto.TCP) + uint32(len(tcp))
		if foldChecksum(sumChecksum(pseudo, tcp)) != 0xffff {
			t.Errorf("%s: bad TCP checksum", tc.src)
		}
		if src.Addr().Is4() && foldChecksum(sumChecksum(0, b[:20])) != 0xffff {
			t.Errorf("%s: bad IPv4 header checksum", tc.src)
		}
	}
	if GenerateTCP(netip.MustParseAddrPort("100.64.0.1:1"), netip.MustParseAddrPort("[::1]:1"), 0, 0, TCPRst) != nil {
		t.Error("mixed families must return nil")
	}
}
