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
	"tailscale.com/net/packet"
)

func TestGROAdversarial(t *testing.T) {
	t.Run("non_ip_and_truncated_rejected", func(t *testing.T) {
		badInputs := [][]byte{
			nil,
			{},
			{0x00},
			{0x45, 0x00, 0x00, 0x14}, // truncated IPv4
			{0x60, 0x00, 0x00, 0x00}, // truncated IPv6
			{0x55, 0x00, 0x00, 0x28, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8}, // version 5
		}
		for i, raw := range badInputs {
			var p packet.Parsed
			p.Decode(raw)
			if pb := RXChecksumOffload(&p); pb != nil {
				pb.DecRef()
				t.Fatalf("case %d: RXChecksumOffload accepted malformed packet (len=%d)", i, len(raw))
			}
		}
		disp := runGRO(badInputs)
		if len(disp.pkts) != 0 {
			t.Fatalf("GRO delivered %d malformed packets, want 0", len(disp.pkts))
		}
	})

	t.Run("ipv6_fragments_pass_checksum_and_do_not_coalesce", func(t *testing.T) {
		full := buildTCP6(tcp6Opts{
			seq:     1000,
			ack:     1,
			flags:   header.TCPFlagAck,
			payload: makePayload(0x11, 200),
		})
		// Split full[40:] (220 bytes: 20B TCP hdr + 200B payload) into two IPv6 fragments:
		// frag1: 120 bytes (multiple of 8), M=1, offset=0
		// frag2: 100 bytes, M=0, offset=120
		makeFrag6 := func(fragPayload []byte, fragOff uint16, more bool) []byte {
			pkt := make([]byte, 40+8+len(fragPayload))
			copy(pkt[:40], full[:40])
			binary.BigEndian.PutUint16(pkt[4:6], uint16(8+len(fragPayload)))
			pkt[6] = 44 // Next Header: Fragment
			pkt[40] = uint8(header.TCPProtocolNumber)
			pkt[41] = 0
			offFlags := fragOff & 0xFFF8
			if more {
				offFlags |= 1
			}
			binary.BigEndian.PutUint16(pkt[42:44], offFlags)
			binary.BigEndian.PutUint32(pkt[44:48], 0x12345678)
			copy(pkt[48:], fragPayload)
			return pkt
		}
		frag1 := makeFrag6(full[40:160], 0, true)
		frag2 := makeFrag6(full[160:], 120, false)

		for name, frag := range map[string][]byte{"first": frag1, "second": frag2} {
			var p packet.Parsed
			p.Decode(frag)
			origProto := p.IPProto
			pb := RXChecksumOffload(&p)
			if pb == nil {
				t.Fatalf("IPv6 %s fragment was wrongly dropped by RXChecksumOffload", name)
			}
			pb.DecRef()
			if p.IPProto != origProto {
				t.Fatalf("RXChecksumOffload mutated p.IPProto from %v to %v", origProto, p.IPProto)
			}
		}

		disp := runGRO([][]byte{frag1, frag2})
		if len(disp.pkts) != 2 {
			t.Fatalf("got %d delivered packets for IPv6 fragments, want 2", len(disp.pkts))
		}
	})

	t.Run("ipv4_options_not_coalesced", func(t *testing.T) {
		makeOptTCP4 := func(seq uint32, id uint16) []byte {
			payload := makePayload(0x22, 100)
			pkt := make([]byte, 24+20+len(payload))
			pkt[0] = 0x46 // IPv4, IHL=6 (24 bytes)
			binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
			binary.BigEndian.PutUint16(pkt[4:6], id)
			pkt[8] = 64
			pkt[9] = uint8(header.TCPProtocolNumber)
			copy(pkt[12:16], netip.MustParseAddr("192.0.2.1").AsSlice())
			copy(pkt[16:20], netip.MustParseAddr("192.0.2.2").AsSlice())
			// 4 bytes of NOP options at pkt[20:24]
			pkt[20], pkt[21], pkt[22], pkt[23] = 1, 1, 1, 1
			binary.BigEndian.PutUint16(pkt[10:12], ^tun.Checksum(pkt[:24], 0))

			tcp := header.TCP(pkt[24:])
			tcp.Encode(&header.TCPFields{
				SrcPort:    12345,
				DstPort:    443,
				SeqNum:     seq,
				AckNum:     1,
				DataOffset: 20,
				Flags:      header.TCPFlagAck,
				WindowSize: 32768,
			})
			copy(pkt[44:], payload)
			pseudo := tun.PseudoHeaderChecksum(uint8(header.TCPProtocolNumber), pkt[12:16], pkt[16:20], uint16(20+len(payload)))
			tcp.SetChecksum(^tun.Checksum(pkt[24:], pseudo))
			return pkt
		}
		disp := runGRO([][]byte{makeOptTCP4(1000, 1), makeOptTCP4(1100, 2)})
		if len(disp.pkts) != 2 {
			t.Fatalf("got %d packets for IPv4-with-options, want 2 (no coalescing)", len(disp.pkts))
		}
	})

	t.Run("tcp_seq_uint32_wraparound", func(t *testing.T) {
		p1 := makePayload(0x01, 1000)
		p2 := makePayload(0x02, 1000)
		p3 := makePayload(0x03, 500)
		startSeq := uint32(0xFFFF_FE00)
		disp := runGRO([][]byte{
			buildTCP4(tcp4Opts{seq: startSeq, ack: 7, flags: header.TCPFlagAck, ipID: 10, payload: p1}),
			buildTCP4(tcp4Opts{seq: startSeq + 1000, ack: 7, flags: header.TCPFlagAck, ipID: 11, payload: p2}),
			buildTCP4(tcp4Opts{seq: startSeq + 2000, ack: 7, flags: header.TCPFlagAck, ipID: 12, payload: p3}),
		})
		if len(disp.pkts) != 1 {
			t.Fatalf("wraparound segments produced %d packets, want 1", len(disp.pkts))
		}
		gotPayload := disp.pkts[0][40:]
		want := bytes.Join([][]byte{p1, p2, p3}, nil)
		if !bytes.Equal(gotPayload, want) {
			t.Fatalf("coalesced wraparound payload mismatch: got %d bytes, want %d", len(gotPayload), len(want))
		}
	})

	t.Run("ipv4_id_wraparound_and_df_rules_and_evil_bit", func(t *testing.T) {
		p1 := makePayload(0x10, 500)
		p2 := makePayload(0x20, 500)

		// IP ID 0xFFFF -> 0x0000 must coalesce.
		disp := runGRO([][]byte{
			buildTCP4(tcp4Opts{seq: 100, ack: 1, flags: header.TCPFlagAck, ipID: 0xFFFF, payload: p1}),
			buildTCP4(tcp4Opts{seq: 600, ack: 1, flags: header.TCPFlagAck, ipID: 0x0000, payload: p2}),
		})
		if len(disp.pkts) != 1 {
			t.Fatalf("IPv4 ID wraparound produced %d packets, want 1", len(disp.pkts))
		}

		// Fixed IP ID with DF=1 must coalesce.
		disp = runGRO([][]byte{
			buildTCP4(tcp4Opts{seq: 100, ack: 1, flags: header.TCPFlagAck, df: true, ipID: 0, payload: p1}),
			buildTCP4(tcp4Opts{seq: 600, ack: 1, flags: header.TCPFlagAck, df: true, ipID: 0, payload: p2}),
		})
		if len(disp.pkts) != 1 {
			t.Fatalf("fixed IP ID with DF=1 produced %d packets, want 1", len(disp.pkts))
		}

		// Fixed IP ID with DF=0 must NOT coalesce.
		disp = runGRO([][]byte{
			buildTCP4(tcp4Opts{seq: 100, ack: 1, flags: header.TCPFlagAck, df: false, ipID: 42, payload: p1}),
			buildTCP4(tcp4Opts{seq: 600, ack: 1, flags: header.TCPFlagAck, df: false, ipID: 42, payload: p2}),
		})
		if len(disp.pkts) != 2 {
			t.Fatalf("fixed IP ID with DF=0 produced %d packets, want 2", len(disp.pkts))
		}

		// IPv4 reserved/evil bit (0x8000) must NOT coalesce.
		evil := buildTCP4(tcp4Opts{seq: 600, ack: 1, flags: header.TCPFlagAck, df: true, ipID: 1, payload: p2})
		evil[6] |= 0x80
		evil[10], evil[11] = 0, 0
		binary.BigEndian.PutUint16(evil[10:12], ^tun.Checksum(evil[:20], 0))
		disp = runGRO([][]byte{
			buildTCP4(tcp4Opts{seq: 100, ack: 1, flags: header.TCPFlagAck, df: true, ipID: 0, payload: p1}),
			evil,
		})
		if len(disp.pkts) != 2 {
			t.Fatalf("IPv4 reserved flag bit produced %d packets, want 2", len(disp.pkts))
		}
	})

	t.Run("tcp_flags_and_options_mismatch", func(t *testing.T) {
		p1 := makePayload(0x31, 400)
		p2 := makePayload(0x32, 400)

		disallowed := []header.TCPFlags{
			header.TCPFlagAck | header.TCPFlagFin,
			header.TCPFlagAck | header.TCPFlagSyn,
			header.TCPFlagAck | header.TCPFlagRst,
			header.TCPFlagAck | header.TCPFlagUrg,
			header.TCPFlagAck | header.TCPFlagEce,
			header.TCPFlagAck | header.TCPFlagCwr,
			0, // no ACK
		}
		for _, fl := range disallowed {
			disp := runGRO([][]byte{
				buildTCP4(tcp4Opts{seq: 100, ack: 1, flags: header.TCPFlagAck, ipID: 1, payload: p1}),
				buildTCP4(tcp4Opts{seq: 500, ack: 1, flags: fl, ipID: 2, payload: p2}),
			})
			if len(disp.pkts) != 2 {
				t.Fatalf("flags 0x%02x coalesced: got %d packets, want 2", uint8(fl), len(disp.pkts))
			}
		}

		// Differing TCP Timestamp options must not coalesce.
		ts1 := []byte{1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 1}
		ts2 := []byte{1, 1, 8, 10, 0, 0, 0, 2, 0, 0, 0, 1}
		disp := runGRO([][]byte{
			buildTCP4(tcp4Opts{seq: 100, ack: 1, flags: header.TCPFlagAck, ipID: 1, tcpOpts: ts1, payload: p1}),
			buildTCP4(tcp4Opts{seq: 500, ack: 1, flags: header.TCPFlagAck, ipID: 2, tcpOpts: ts2, payload: p2}),
		})
		if len(disp.pkts) != 2 {
			t.Fatalf("differing TCP timestamps coalesced: got %d packets, want 2", len(disp.pkts))
		}

		// Identical TCP Timestamp options must coalesce.
		disp = runGRO([][]byte{
			buildTCP4(tcp4Opts{seq: 100, ack: 1, flags: header.TCPFlagAck, ipID: 1, tcpOpts: ts1, payload: p1}),
			buildTCP4(tcp4Opts{seq: 500, ack: 1, flags: header.TCPFlagAck, ipID: 2, tcpOpts: ts1, payload: p2}),
		})
		if len(disp.pkts) != 1 {
			t.Fatalf("matching TCP timestamps produced %d packets, want 1", len(disp.pkts))
		}
	})

	t.Run("65535_boundary_and_trailing_padding", func(t *testing.T) {
		// IPv4: 20 IP + 20 TCP + 32747 + 32748 = 65535 exact boundary.
		// Using gsoSize=1460: 44 * 1460 + 40 = 64280 <= 65535; 45 * 1460 + 40 = 65740 > 65535.
		var segs [][]byte
		seq := uint32(1)
		for i := range 46 {
			segs = append(segs, buildTCP4(tcp4Opts{
				seq:     seq,
				ack:     1,
				flags:   header.TCPFlagAck,
				ipID:    uint16(i + 1),
				payload: makePayload(byte(i), 1460),
			}))
			seq += 1460
		}
		disp := runGRO(segs)
		if len(disp.pkts) != 2 {
			t.Fatalf("46x1460B segments produced %d packets, want 2", len(disp.pkts))
		}
		for i, pkt := range disp.pkts {
			if len(pkt) > groMaxPacketSize {
				t.Fatalf("pkt[%d] len=%d exceeds %d", i, len(pkt), groMaxPacketSize)
			}
			if ^tun.Checksum(pkt[:20], 0) != 0 {
				t.Fatalf("pkt[%d] has invalid IPv4 header checksum", i)
			}
		}

		// IPv4 packet with trailing Ethernet padding bytes must validate cleanly.
		padded := append(buildTCP4(tcp4Opts{seq: 1, ack: 1, flags: header.TCPFlagAck, payload: makePayload(0x55, 10)}), 0x00, 0x00, 0x00, 0x00)
		var p packet.Parsed
		p.Decode(padded)
		pb := RXChecksumOffload(&p)
		if pb == nil {
			t.Fatal("IPv4 packet with trailing padding failed RXChecksumOffload")
		}
		pb.DecRef()
	})
}

func FuzzGRO(f *testing.F) {
	f.Add(buildTCP4(tcp4Opts{seq: 1, ack: 1, flags: header.TCPFlagAck, ipID: 1, payload: makePayload(1, 64)}),
		buildTCP4(tcp4Opts{seq: 65, ack: 1, flags: header.TCPFlagAck | header.TCPFlagPsh, ipID: 2, payload: makePayload(2, 64)}))
	f.Add(buildTCP6(tcp6Opts{seq: 1, ack: 1, flags: header.TCPFlagAck, payload: makePayload(3, 64)}),
		buildTCP6(tcp6Opts{seq: 65, ack: 1, flags: header.TCPFlagAck, payload: makePayload(4, 32)}))
	f.Add([]byte{0x45, 0, 0, 20}, []byte{0x60, 0, 0, 0})

	f.Fuzz(func(t *testing.T, a, b []byte) {
		var disp captureDispatcher
		g := NewGRO()
		g.SetDispatcher(&disp)
		var p packet.Parsed
		for _, raw := range [][]byte{a, b} {
			p.Decode(raw)
			if pb := RXChecksumOffload(&p); pb != nil {
				pb.DecRef()
			}
			p.Decode(raw)
			g.Enqueue(&p)
		}
		g.Flush()
		for _, out := range disp.pkts {
			if len(out) == 0 {
				t.Fatal("GRO delivered empty packet")
			}
		}
		_ = tcpip.NetworkProtocolNumber(0)
	})
}
