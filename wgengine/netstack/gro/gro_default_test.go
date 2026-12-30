// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ios && !ts_omit_gro

package gro

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/tailscale/wireguard-go/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/net/packet"
	"tailscale.com/util/racebuild"
)

type captureDispatcher struct {
	pkts [][]byte
	pns  []tcpip.NetworkProtocolNumber
	vld  []bool
}

func (d *captureDispatcher) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	buf := pkt.ToBuffer()
	d.pkts = append(d.pkts, buf.Flatten())
	d.pns = append(d.pns, protocol)
	d.vld = append(d.vld, pkt.RXChecksumValidated)
}

func (d *captureDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

type noopDispatcher struct {
	count int
	bytes int
}

func (d *noopDispatcher) DeliverNetworkPacket(_ tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	d.count++
	d.bytes += pkt.Size()
}

func (d *noopDispatcher) DeliverLinkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {}

type tcp4Opts struct {
	srcIP, dstIP     string
	srcPort, dstPort uint16
	seq, ack         uint32
	win              uint16
	flags            header.TCPFlags
	ttl              uint8
	tos              uint8
	ipID             uint16
	df               bool
	tcpOpts          []byte
	payload          []byte
}

func buildTCP4(o tcp4Opts) []byte {
	if o.srcIP == "" {
		o.srcIP = "192.0.2.1"
	}
	if o.dstIP == "" {
		o.dstIP = "192.0.2.2"
	}
	if o.srcPort == 0 {
		o.srcPort = 12345
	}
	if o.dstPort == 0 {
		o.dstPort = 443
	}
	if o.win == 0 {
		o.win = 32768
	}
	if o.ttl == 0 {
		o.ttl = 64
	}
	tcpHdrLen := 20 + len(o.tcpOpts)
	totalLen := 20 + tcpHdrLen + len(o.payload)
	pkt := make([]byte, totalLen)
	ip := header.IPv4(pkt)
	var ipFlags uint8
	if o.df {
		ipFlags = header.IPv4FlagDontFragment
	}
	ip.Encode(&header.IPv4Fields{
		TOS:         o.tos,
		TotalLength: uint16(totalLen),
		ID:          o.ipID,
		Flags:       ipFlags,
		TTL:         o.ttl,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFromSlice(netip.MustParseAddr(o.srcIP).AsSlice()),
		DstAddr:     tcpip.AddrFromSlice(netip.MustParseAddr(o.dstIP).AsSlice()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	tcp := header.TCP(pkt[20:])
	tcp.Encode(&header.TCPFields{
		SrcPort:    o.srcPort,
		DstPort:    o.dstPort,
		SeqNum:     o.seq,
		AckNum:     o.ack,
		DataOffset: uint8(tcpHdrLen),
		Flags:      o.flags,
		WindowSize: o.win,
	})
	copy(pkt[40:], o.tcpOpts)
	copy(pkt[20+tcpHdrLen:], o.payload)
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(tcpHdrLen+len(o.payload)))
	tcp.SetChecksum(^tcp.CalculateChecksum(tun.Checksum(o.payload, pseudo)))
	return pkt
}

type tcp6Opts struct {
	srcIP, dstIP     string
	srcPort, dstPort uint16
	seq, ack         uint32
	win              uint16
	flags            header.TCPFlags
	hopLimit         uint8
	tc               uint8
	flowLabel        uint32
	tcpOpts          []byte
	payload          []byte
}

func buildTCP6(o tcp6Opts) []byte {
	if o.srcIP == "" {
		o.srcIP = "2001:db8::1"
	}
	if o.dstIP == "" {
		o.dstIP = "2001:db8::2"
	}
	if o.srcPort == 0 {
		o.srcPort = 12345
	}
	if o.dstPort == 0 {
		o.dstPort = 443
	}
	if o.win == 0 {
		o.win = 32768
	}
	if o.hopLimit == 0 {
		o.hopLimit = 64
	}
	tcpHdrLen := 20 + len(o.tcpOpts)
	payloadLen := tcpHdrLen + len(o.payload)
	pkt := make([]byte, 40+payloadLen)
	ip := header.IPv6(pkt)
	ip.Encode(&header.IPv6Fields{
		TrafficClass:      o.tc,
		FlowLabel:         o.flowLabel,
		PayloadLength:     uint16(payloadLen),
		TransportProtocol: header.TCPProtocolNumber,
		HopLimit:          o.hopLimit,
		SrcAddr:           tcpip.AddrFromSlice(netip.MustParseAddr(o.srcIP).AsSlice()),
		DstAddr:           tcpip.AddrFromSlice(netip.MustParseAddr(o.dstIP).AsSlice()),
	})
	tcp := header.TCP(pkt[40:])
	tcp.Encode(&header.TCPFields{
		SrcPort:    o.srcPort,
		DstPort:    o.dstPort,
		SeqNum:     o.seq,
		AckNum:     o.ack,
		DataOffset: uint8(tcpHdrLen),
		Flags:      o.flags,
		WindowSize: o.win,
	})
	copy(pkt[60:], o.tcpOpts)
	copy(pkt[40+tcpHdrLen:], o.payload)
	pseudo := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), uint16(payloadLen))
	tcp.SetChecksum(^tcp.CalculateChecksum(tun.Checksum(o.payload, pseudo)))
	return pkt
}

func makePayload(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}

func runGRO(pkts [][]byte) *captureDispatcher {
	var disp captureDispatcher
	g := NewGRO()
	g.SetDispatcher(&disp)
	var p packet.Parsed
	for _, raw := range pkts {
		p.Decode(raw)
		g.Enqueue(&p)
	}
	g.Flush()
	return &disp
}

func TestGRO_IPv4Coalesce(t *testing.T) {
	for _, tc := range []struct {
		name      string
		df        bool
		fixedIPID bool
	}{
		{"incrementing_id", true, false},
		{"fixed_df_id", true, true},
		{"no_df_incrementing_id", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var pkts [][]byte
			var wantPayload []byte
			seq := uint32(1000)
			for i := range 10 {
				pl := makePayload(byte(i+1), 1200)
				wantPayload = append(wantPayload, pl...)
				id := uint16(100 + i)
				if tc.fixedIPID {
					id = 0
				}
				pkts = append(pkts, buildTCP4(tcp4Opts{
					seq:     seq,
					ack:     500,
					flags:   header.TCPFlagAck,
					df:      tc.df,
					ipID:    id,
					payload: pl,
				}))
				seq += uint32(len(pl))
			}

			disp := runGRO(pkts)
			if len(disp.pkts) != 1 {
				t.Fatalf("got %d packets, want 1 coalesced packet", len(disp.pkts))
			}
			got := disp.pkts[0]
			if !disp.vld[0] {
				t.Fatal("expected RXChecksumValidated == true")
			}
			if disp.pns[0] != header.IPv4ProtocolNumber {
				t.Fatalf("protocol = %v, want IPv4", disp.pns[0])
			}
			ip := header.IPv4(got)
			if int(ip.TotalLength()) != len(got) {
				t.Fatalf("IPv4 TotalLength = %d, len = %d", ip.TotalLength(), len(got))
			}
			if !ip.IsChecksumValid() {
				t.Fatal("coalesced IPv4 header checksum invalid")
			}
			tcp := header.TCP(got[20:])
			if tcp.SequenceNumber() != 1000 {
				t.Fatalf("seq = %d, want 1000", tcp.SequenceNumber())
			}
			if !bytes.Equal(got[40:], wantPayload) {
				t.Fatal("coalesced payload mismatch")
			}
		})
	}
}

func TestGRO_IPv6Coalesce(t *testing.T) {
	var pkts [][]byte
	var wantPayload []byte
	seq := uint32(2000)
	for i := range 8 {
		pl := makePayload(byte(i+10), 1200)
		wantPayload = append(wantPayload, pl...)
		pkts = append(pkts, buildTCP6(tcp6Opts{
			seq:       seq,
			ack:       777,
			flags:     header.TCPFlagAck,
			tc:        0x08,
			flowLabel: 0x12345,
			payload:   pl,
		}))
		seq += uint32(len(pl))
	}

	disp := runGRO(pkts)
	if len(disp.pkts) != 1 {
		t.Fatalf("got %d packets, want 1 coalesced packet", len(disp.pkts))
	}
	got := disp.pkts[0]
	if disp.pns[0] != header.IPv6ProtocolNumber || !disp.vld[0] {
		t.Fatalf("pn=%v vld=%v", disp.pns[0], disp.vld[0])
	}
	ip := header.IPv6(got)
	if int(ip.PayloadLength()) != len(got)-40 {
		t.Fatalf("IPv6 PayloadLength = %d, want %d", ip.PayloadLength(), len(got)-40)
	}
	if !bytes.Equal(got[60:], wantPayload) {
		t.Fatal("coalesced IPv6 payload mismatch")
	}
}

func TestGRO_PSHAndControlFlushTriggers(t *testing.T) {
	// PSH on tail coalesces into the preceding run and immediately flushes.
	p1 := buildTCP4(tcp4Opts{seq: 100, ack: 1, flags: header.TCPFlagAck, df: true, payload: makePayload(1, 500)})
	p2 := buildTCP4(tcp4Opts{seq: 600, ack: 1, flags: header.TCPFlagAck | header.TCPFlagPsh, df: true, payload: makePayload(2, 500)})
	p3 := buildTCP4(tcp4Opts{seq: 1100, ack: 1, flags: header.TCPFlagAck, df: true, payload: makePayload(3, 500)})
	disp := runGRO([][]byte{p1, p2, p3})
	if len(disp.pkts) != 2 {
		t.Fatalf("PSH tail: got %d packets, want 2", len(disp.pkts))
	}
	if len(disp.pkts[0]) != 40+1000 {
		t.Fatalf("pkt[0] len = %d, want 1040", len(disp.pkts[0]))
	}
	if header.TCP(disp.pkts[0][20:]).Flags()&header.TCPFlagPsh == 0 {
		t.Fatal("expected PSH flag propagated onto coalesced segment")
	}
	if len(disp.pkts[1]) != 40+500 {
		t.Fatalf("pkt[1] len = %d, want 540", len(disp.pkts[1]))
	}

	// Control flags (SYN, FIN, RST, URG, CWR, ECE) and pure ACK must flush
	// preceding data first and never coalesce.
	for _, tc := range []struct {
		name    string
		flags   header.TCPFlags
		payload []byte
	}{
		{"FIN", header.TCPFlagAck | header.TCPFlagFin, makePayload(9, 100)},
		{"RST", header.TCPFlagAck | header.TCPFlagRst, nil},
		{"SYN", header.TCPFlagSyn, nil},
		{"URG", header.TCPFlagAck | header.TCPFlagUrg, makePayload(9, 100)},
		{"CWR", header.TCPFlagAck | header.TCPFlagCwr, makePayload(9, 100)},
		{"ECE", header.TCPFlagAck | header.TCPFlagEce, makePayload(9, 100)},
		{"pure_ACK", header.TCPFlagAck, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d1 := buildTCP4(tcp4Opts{seq: 100, ack: 1, flags: header.TCPFlagAck, df: true, payload: makePayload(1, 500)})
			d2 := buildTCP4(tcp4Opts{seq: 600, ack: 1, flags: tc.flags, df: true, payload: tc.payload})
			disp := runGRO([][]byte{d1, d2})
			if len(disp.pkts) != 2 {
				t.Fatalf("%s: got %d packets, want 2", tc.name, len(disp.pkts))
			}
			if header.TCP(disp.pkts[0][20:]).SequenceNumber() != 100 {
				t.Fatalf("%s: wrong delivery order", tc.name)
			}
			if header.TCP(disp.pkts[1][20:]).Flags() != tc.flags {
				t.Fatalf("%s: second packet flags = %v, want %v", tc.name, header.TCP(disp.pkts[1][20:]).Flags(), tc.flags)
			}
		})
	}
}

func TestGRO_MismatchesAndGaps(t *testing.T) {
	base := tcp4Opts{seq: 100, ack: 50, win: 16000, ttl: 64, tos: 0, df: true, ipID: 10, flags: header.TCPFlagAck, payload: makePayload(1, 500)}

	cases := []struct {
		name string
		mod  func(o *tcp4Opts)
	}{
		{"seq_gap", func(o *tcp4Opts) { o.seq = 700 }},
		{"out_of_order", func(o *tcp4Opts) { o.seq = 50 }},
		{"ack_change", func(o *tcp4Opts) { o.ack = 51 }},
		{"window_change", func(o *tcp4Opts) { o.win = 16001 }},
		{"ttl_mismatch", func(o *tcp4Opts) { o.ttl = 63 }},
		{"ecn_tos_mismatch", func(o *tcp4Opts) { o.tos = 0x03 }},
		{"df_mismatch", func(o *tcp4Opts) { o.df = false; o.ipID = 11 }},
		{"ipid_jump", func(o *tcp4Opts) { o.ipID = 15 }},
		{"tcp_opt_mismatch", func(o *tcp4Opts) { o.tcpOpts = []byte{1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2} }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			second := base
			second.seq = base.seq + uint32(len(base.payload))
			second.ipID = base.ipID + 1
			tc.mod(&second)

			disp := runGRO([][]byte{buildTCP4(base), buildTCP4(second)})
			if len(disp.pkts) != 2 {
				t.Fatalf("%s: got %d packets, want 2 (must not coalesce)", tc.name, len(disp.pkts))
			}
		})
	}

	// Matching TCP options MUST coalesce.
	t.Run("matching_tcp_opts_coalesce", func(t *testing.T) {
		opts := []byte{1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2}
		o1 := base
		o1.tcpOpts = opts
		o2 := base
		o2.seq = base.seq + uint32(len(base.payload))
		o2.ipID = base.ipID + 1
		o2.tcpOpts = opts
		disp := runGRO([][]byte{buildTCP4(o1), buildTCP4(o2)})
		if len(disp.pkts) != 1 {
			t.Fatalf("matching TCP opts: got %d packets, want 1", len(disp.pkts))
		}
		if len(disp.pkts[0]) != 40+len(opts)+1000 {
			t.Fatalf("matching TCP opts len = %d, want %d", len(disp.pkts[0]), 40+len(opts)+1000)
		}
	})
}

func TestGRO_MaxSizeFlush(t *testing.T) {
	// 60 x 1400B = 84000B > 65535B; must split into 2 coalesced packets each <= 65535B.
	var pkts [][]byte
	var wantPayload []byte
	seq := uint32(1)
	for i := range 60 {
		pl := makePayload(byte(i), 1400)
		wantPayload = append(wantPayload, pl...)
		pkts = append(pkts, buildTCP4(tcp4Opts{
			seq:     seq,
			ack:     1,
			flags:   header.TCPFlagAck,
			df:      true,
			ipID:    uint16(i),
			payload: pl,
		}))
		seq += uint32(len(pl))
	}
	disp := runGRO(pkts)
	if len(disp.pkts) != 2 {
		t.Fatalf("got %d packets, want 2", len(disp.pkts))
	}
	var gotPayload []byte
	for i, pkt := range disp.pkts {
		if len(pkt) > groMaxPacketSize {
			t.Fatalf("pkt[%d] len %d > %d", i, len(pkt), groMaxPacketSize)
		}
		ip := header.IPv4(pkt)
		if !ip.IsChecksumValid() {
			t.Fatalf("pkt[%d] invalid IPv4 checksum", i)
		}
		if int(ip.TotalLength()) != len(pkt) {
			t.Fatalf("pkt[%d] TotalLength %d != len %d", i, ip.TotalLength(), len(pkt))
		}
		gotPayload = append(gotPayload, pkt[40:]...)
	}
	if !bytes.Equal(gotPayload, wantPayload) {
		t.Fatal("reconstructed payload mismatch across max-size split")
	}
}

func TestGRO_NonTCPPassthroughAndBadChecksumDrop(t *testing.T) {
	// Valid UDP packet passes through untouched; corrupted TCP packet is dropped
	// without disturbing an active coalescing flow.
	udp := make([]byte, 20+8+50)
	ip := header.IPv4(udp)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(udp)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFromSlice(netip.MustParseAddr("192.0.2.1").AsSlice()),
		DstAddr:     tcpip.AddrFromSlice(netip.MustParseAddr("192.0.2.2").AsSlice()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	uh := header.UDP(udp[20:])
	uh.Encode(&header.UDPFields{SrcPort: 1000, DstPort: 2000, Length: 58})
	pseudo := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddress(), ip.DestinationAddress(), 58)
	uh.SetChecksum(^uh.CalculateChecksum(pseudo))

	t1 := buildTCP4(tcp4Opts{seq: 100, ack: 1, flags: header.TCPFlagAck, df: true, ipID: 1, payload: makePayload(1, 500)})
	bad := buildTCP4(tcp4Opts{seq: 600, ack: 1, flags: header.TCPFlagAck, df: true, ipID: 2, payload: makePayload(9, 500)})
	bad[len(bad)-1] ^= 0xFF // corrupt payload so TCP checksum fails
	t2 := buildTCP4(tcp4Opts{seq: 600, ack: 1, flags: header.TCPFlagAck, df: true, ipID: 2, payload: makePayload(2, 500)})

	disp := runGRO([][]byte{t1, udp, bad, t2})
	if len(disp.pkts) != 2 {
		t.Fatalf("got %d packets, want 2 (1 UDP passthrough + 1 coalesced TCP)", len(disp.pkts))
	}
	if !bytes.Equal(disp.pkts[0], udp) {
		t.Fatal("first delivered packet should be UDP passthrough")
	}
	if len(disp.pkts[1]) != 40+1000 {
		t.Fatalf("second delivered packet len = %d, want 1040 (coalesced t1+t2)", len(disp.pkts[1]))
	}
}

func TestGRO_MultiFlowInterleaved(t *testing.T) {
	var pkts [][]byte
	const flows = 20 // exceeds maxGROFlows (16) to exercise FIFO eviction
	for seg := range 3 {
		for f := range flows {
			pkts = append(pkts, buildTCP4(tcp4Opts{
				srcPort: uint16(10000 + f),
				dstPort: 443,
				seq:     uint32(1000 + seg*500),
				ack:     1,
				flags:   header.TCPFlagAck,
				df:      true,
				ipID:    uint16(seg),
				payload: makePayload(byte(f+seg), 500),
			}))
		}
	}
	disp := runGRO(pkts)
	totalBytes := 0
	for _, pkt := range disp.pkts {
		totalBytes += len(pkt) - 40
	}
	if totalBytes != flows*3*500 {
		t.Fatalf("total payload bytes = %d, want %d", totalBytes, flows*3*500)
	}
}

func TestGRO_CoalesceAllocs(t *testing.T) {
	if racebuild.On {
		t.Skip("sync.Pool randomly drops entries under -race")
	}
	const nSegs = 40
	pkts := make([][]byte, nSegs)
	parsed := make([]packet.Parsed, nSegs)
	seq := uint32(1000)
	for i := range nSegs {
		pl := makePayload(byte(i), 1200)
		pkts[i] = buildTCP4(tcp4Opts{
			seq:     seq,
			ack:     1,
			flags:   header.TCPFlagAck,
			df:      true,
			ipID:    uint16(i),
			payload: pl,
		})
		parsed[i].Decode(pkts[i])
		seq += uint32(len(pl))
	}

	var disp noopDispatcher
	// Warm pools (groPool, groBufPool, gVisor PacketBuffer/View/chunk pools).
	for range 8 {
		g := NewGRO()
		g.SetDispatcher(&disp)
		for i := range parsed {
			g.Enqueue(&parsed[i])
		}
		g.Flush()
	}

	disp = noopDispatcher{}
	allocs := testing.AllocsPerRun(50, func() {
		g := NewGRO()
		g.SetDispatcher(&disp)
		for i := range parsed {
			g.Enqueue(&parsed[i])
		}
		g.Flush()
	})
	if disp.count != 51 { // 1 warmup + 50 measured, 1 coalesced pkt per batch
		t.Fatalf("delivered %d packets, want 51 (1 per 40-segment batch)", disp.count)
	}
	if allocs != 0 {
		t.Fatalf("40-segment GRO batch allocs = %v, want 0", allocs)
	}
	t.Logf("40-segment (48 KiB) GRO batch allocs/run = %v (1 PacketBuffer delivered per 40 segments)", allocs)
}

func BenchmarkGRO_40Segments(b *testing.B) {
	const nSegs = 40
	parsed := make([]packet.Parsed, nSegs)
	seq := uint32(1000)
	totalBytes := 0
	for i := range nSegs {
		pl := makePayload(byte(i), 1200)
		raw := buildTCP4(tcp4Opts{
			seq:     seq,
			ack:     1,
			flags:   header.TCPFlagAck,
			df:      true,
			ipID:    uint16(i),
			payload: pl,
		})
		parsed[i].Decode(raw)
		seq += uint32(len(pl))
		totalBytes += len(raw)
	}
	// Verify big-endian IPv4 length sanity once.
	_ = binary.BigEndian.Uint16(parsed[0].Buffer()[2:4])

	var disp noopDispatcher
	b.ReportAllocs()
	b.SetBytes(int64(totalBytes))
	for b.Loop() {
		g := NewGRO()
		g.SetDispatcher(&disp)
		for i := range parsed {
			g.Enqueue(&parsed[i])
		}
		g.Flush()
	}
}
