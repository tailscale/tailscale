// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package gro

import (
	"bytes"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"tailscale.com/net/packet"
	"tailscale.com/util/racebuild"
)

func Test_RXChecksumOffload(t *testing.T) {
	payloadLen := 100

	tcpFields := &header.TCPFields{
		SrcPort:    1,
		DstPort:    1,
		SeqNum:     1,
		AckNum:     1,
		DataOffset: 20,
		Flags:      header.TCPFlagAck | header.TCPFlagPsh,
		WindowSize: 3000,
	}
	tcp4 := make([]byte, 20+20+payloadLen)
	ipv4H := header.IPv4(tcp4)
	ipv4H.Encode(&header.IPv4Fields{
		SrcAddr:     tcpip.AddrFromSlice(netip.MustParseAddr("192.0.2.1").AsSlice()),
		DstAddr:     tcpip.AddrFromSlice(netip.MustParseAddr("192.0.2.2").AsSlice()),
		Protocol:    uint8(header.TCPProtocolNumber),
		TTL:         64,
		TotalLength: uint16(len(tcp4)),
	})
	ipv4H.SetChecksum(^ipv4H.CalculateChecksum())
	tcpH := header.TCP(tcp4[20:])
	tcpH.Encode(tcpFields)
	pseudoCsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ipv4H.SourceAddress(), ipv4H.DestinationAddress(), uint16(20+payloadLen))
	tcpH.SetChecksum(^tcpH.CalculateChecksum(pseudoCsum))

	tcp6ExtHeader := make([]byte, 40+8+20+payloadLen)
	ipv6H := header.IPv6(tcp6ExtHeader)
	ipv6H.Encode(&header.IPv6Fields{
		SrcAddr:           tcpip.AddrFromSlice(netip.MustParseAddr("2001:db8::1").AsSlice()),
		DstAddr:           tcpip.AddrFromSlice(netip.MustParseAddr("2001:db8::2").AsSlice()),
		TransportProtocol: 60, // really next header; destination options ext header
		HopLimit:          64,
		PayloadLength:     uint16(8 + 20 + payloadLen),
	})
	tcp6ExtHeader[40] = uint8(header.TCPProtocolNumber) // next header
	tcp6ExtHeader[41] = 0                               // length of ext header in 8-octet units, exclusive of first 8 octets.
	// 42-47 options and padding
	tcpH = header.TCP(tcp6ExtHeader[48:])
	tcpH.Encode(tcpFields)
	pseudoCsum = header.PseudoHeaderChecksum(header.TCPProtocolNumber, ipv6H.SourceAddress(), ipv6H.DestinationAddress(), uint16(20+payloadLen))
	tcpH.SetChecksum(^tcpH.CalculateChecksum(pseudoCsum))

	tcp4InvalidCsum := make([]byte, len(tcp4))
	copy(tcp4InvalidCsum, tcp4)
	at := 20 + 16
	tcp4InvalidCsum[at] = ^tcp4InvalidCsum[at]

	tcp4FirstFragment := make([]byte, 20+20+60)
	copy(tcp4FirstFragment, tcp4[:len(tcp4FirstFragment)])
	ipv4H = header.IPv4(tcp4FirstFragment)
	ipv4H.SetTotalLength(uint16(len(tcp4FirstFragment)))
	ipv4H.SetFlagsFragmentOffset(header.IPv4FlagMoreFragments, 0)
	ipv4H.SetChecksum(0)
	ipv4H.SetChecksum(^ipv4H.CalculateChecksum())

	tcp4SecondFragment := make([]byte, 20+40)
	copy(tcp4SecondFragment, tcp4[:20])
	copy(tcp4SecondFragment[20:], tcp4[20+80:])
	ipv4H = header.IPv4(tcp4SecondFragment)
	ipv4H.SetTotalLength(uint16(len(tcp4SecondFragment)))
	ipv4H.SetFlagsFragmentOffset(0, 80)
	ipv4H.SetChecksum(0)
	ipv4H.SetChecksum(^ipv4H.CalculateChecksum())

	tcp6ExtHeaderInvalidCsum := make([]byte, len(tcp6ExtHeader))
	copy(tcp6ExtHeaderInvalidCsum, tcp6ExtHeader)
	at = 40 + 8 + 16
	tcp6ExtHeaderInvalidCsum[at] = ^tcp6ExtHeaderInvalidCsum[at]

	udpFields := &header.UDPFields{
		SrcPort: 1234,
		DstPort: 5678,
		Length:  uint16(header.UDPMinimumSize + payloadLen),
	}
	udp4 := make([]byte, 20+8+payloadLen)
	ipv4H = header.IPv4(udp4)
	ipv4H.Encode(&header.IPv4Fields{
		SrcAddr:     tcpip.AddrFromSlice(netip.MustParseAddr("192.0.2.1").AsSlice()),
		DstAddr:     tcpip.AddrFromSlice(netip.MustParseAddr("192.0.2.2").AsSlice()),
		Protocol:    uint8(header.UDPProtocolNumber),
		TTL:         64,
		TotalLength: uint16(len(udp4)),
	})
	ipv4H.SetChecksum(^ipv4H.CalculateChecksum())
	udpH := header.UDP(udp4[20:])
	udpH.Encode(udpFields)
	pseudoCsum = header.PseudoHeaderChecksum(header.UDPProtocolNumber, ipv4H.SourceAddress(), ipv4H.DestinationAddress(), uint16(8+payloadLen))
	udpH.SetChecksum(^udpH.CalculateChecksum(pseudoCsum))

	tcp6 := make([]byte, 40+20+payloadLen)
	ipv6H = header.IPv6(tcp6)
	ipv6H.Encode(&header.IPv6Fields{
		SrcAddr:           tcpip.AddrFromSlice(netip.MustParseAddr("2001:db8::1").AsSlice()),
		DstAddr:           tcpip.AddrFromSlice(netip.MustParseAddr("2001:db8::2").AsSlice()),
		TransportProtocol: header.TCPProtocolNumber,
		HopLimit:          64,
		PayloadLength:     uint16(20 + payloadLen),
	})
	tcpH = header.TCP(tcp6[40:])
	tcpH.Encode(tcpFields)
	pseudoCsum = header.PseudoHeaderChecksum(header.TCPProtocolNumber, ipv6H.SourceAddress(), ipv6H.DestinationAddress(), uint16(20+payloadLen))
	tcpH.SetChecksum(^tcpH.CalculateChecksum(pseudoCsum))

	udp6 := make([]byte, 40+8+payloadLen)
	ipv6H = header.IPv6(udp6)
	ipv6H.Encode(&header.IPv6Fields{
		SrcAddr:           tcpip.AddrFromSlice(netip.MustParseAddr("2001:db8::1").AsSlice()),
		DstAddr:           tcpip.AddrFromSlice(netip.MustParseAddr("2001:db8::2").AsSlice()),
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		PayloadLength:     uint16(8 + payloadLen),
	})
	udpH = header.UDP(udp6[40:])
	udpH.Encode(udpFields)
	pseudoCsum = header.PseudoHeaderChecksum(header.UDPProtocolNumber, ipv6H.SourceAddress(), ipv6H.DestinationAddress(), uint16(8+payloadLen))
	udpH.SetChecksum(^udpH.CalculateChecksum(pseudoCsum))

	tests := []struct {
		name   string
		input  []byte
		wantPB bool
	}{
		{
			"tcp4 packet valid csum",
			tcp4,
			true,
		},
		{
			"udp4 packet valid csum",
			udp4,
			true,
		},
		{
			"tcp6 packet valid csum",
			tcp6,
			true,
		},
		{
			"udp6 packet valid csum",
			udp6,
			true,
		},
		{
			"tcp6 with ext header valid csum",
			tcp6ExtHeader,
			true,
		},
		{
			"tcp4 packet invalid csum",
			tcp4InvalidCsum,
			false,
		},
		{
			"tcp4 first fragment skips L4 csum",
			tcp4FirstFragment,
			true,
		},
		{
			"tcp4 second fragment skips L4 csum",
			tcp4SecondFragment,
			true,
		},
		{
			"tcp6 with ext header invalid csum",
			tcp6ExtHeaderInvalidCsum,
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := bytes.Clone(tt.input)
			p := &packet.Parsed{}
			p.Decode(in)
			got := RXChecksumOffload(p)
			if tt.wantPB != (got != nil) {
				t.Fatalf("wantPB = %v != (got != nil): %v", tt.wantPB, got != nil)
			}
			if tt.wantPB {
				defer got.DecRef()
				// Mutating input after RXChecksumOffload must not affect got,
				// confirming gVisor's buffer.MakeWithData copies into its own chunk.
				clear(in)
				gotBuf := got.ToBuffer()
				if !bytes.Equal(tt.input, gotBuf.Flatten()) {
					t.Fatal("output packet unequal to input")
				}
			}
		})
	}
}

func makeTCPv4Packet(payloadLen int) []byte {
	tcp4 := make([]byte, 20+20+payloadLen)
	ipv4H := header.IPv4(tcp4)
	ipv4H.Encode(&header.IPv4Fields{
		SrcAddr:     tcpip.AddrFromSlice(netip.MustParseAddr("192.0.2.1").AsSlice()),
		DstAddr:     tcpip.AddrFromSlice(netip.MustParseAddr("192.0.2.2").AsSlice()),
		Protocol:    uint8(header.TCPProtocolNumber),
		TTL:         64,
		TotalLength: uint16(len(tcp4)),
	})
	ipv4H.SetChecksum(^ipv4H.CalculateChecksum())
	tcpH := header.TCP(tcp4[20:])
	tcpH.Encode(&header.TCPFields{
		SrcPort:    1,
		DstPort:    1,
		SeqNum:     1,
		AckNum:     1,
		DataOffset: 20,
		Flags:      header.TCPFlagAck | header.TCPFlagPsh,
		WindowSize: 3000,
	})
	pseudoCsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ipv4H.SourceAddress(), ipv4H.DestinationAddress(), uint16(20+payloadLen))
	tcpH.SetChecksum(^tcpH.CalculateChecksum(pseudoCsum))
	return tcp4
}

func makeTCPv6Packet(payloadLen int) []byte {
	tcp6 := make([]byte, 40+20+payloadLen)
	ipv6H := header.IPv6(tcp6)
	ipv6H.Encode(&header.IPv6Fields{
		SrcAddr:           tcpip.AddrFromSlice(netip.MustParseAddr("2001:db8::1").AsSlice()),
		DstAddr:           tcpip.AddrFromSlice(netip.MustParseAddr("2001:db8::2").AsSlice()),
		TransportProtocol: header.TCPProtocolNumber,
		HopLimit:          64,
		PayloadLength:     uint16(20 + payloadLen),
	})
	tcpH := header.TCP(tcp6[40:])
	tcpH.Encode(&header.TCPFields{
		SrcPort:    1,
		DstPort:    1,
		SeqNum:     1,
		AckNum:     1,
		DataOffset: 20,
		Flags:      header.TCPFlagAck | header.TCPFlagPsh,
		WindowSize: 3000,
	})
	pseudoCsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ipv6H.SourceAddress(), ipv6H.DestinationAddress(), uint16(20+payloadLen))
	tcpH.SetChecksum(^tcpH.CalculateChecksum(pseudoCsum))
	return tcp6
}

func Test_RXChecksumOffload_Allocs(t *testing.T) {
	if racebuild.On {
		t.Skip("gVisor sync.Pool randomly drops entries under -race")
	}
	for _, tc := range []struct {
		name string
		pkt  []byte
	}{
		{"tcp4", makeTCPv4Packet(1400)},
		{"tcp6", makeTCPv6Packet(1400)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p packet.Parsed
			p.Decode(tc.pkt)
			// Warm gVisor's PacketBuffer/View/chunk pools.
			for range 16 {
				pb := RXChecksumOffload(&p)
				if pb == nil {
					t.Fatal("RXChecksumOffload returned nil")
				}
				pb.DecRef()
			}
			allocs := testing.AllocsPerRun(100, func() {
				pb := RXChecksumOffload(&p)
				pb.DecRef()
			})
			if allocs != 0 {
				t.Fatalf("RXChecksumOffload(%s) allocs = %v, want 0", tc.name, allocs)
			}
		})
	}
}

func BenchmarkRXChecksumOffload(b *testing.B) {
	for _, tc := range []struct {
		name string
		pkt  []byte
	}{
		{"tcp4_1400", makeTCPv4Packet(1400)},
		{"tcp6_1400", makeTCPv6Packet(1400)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var p packet.Parsed
			p.Decode(tc.pkt)
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.pkt)))
			for b.Loop() {
				pb := RXChecksumOffload(&p)
				pb.DecRef()
			}
		})
	}
}
