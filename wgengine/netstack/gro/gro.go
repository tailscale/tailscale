// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_netstack

// Package gro implements GRO for the receive (write) path into gVisor.
package gro

import (
	"github.com/tailscale/wireguard-go/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/header/parse"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
)

// validateChecksums validates IPv4, TCP, and UDP header checksums in p,
// returning its gVisor network protocol number and true if valid.
func validateChecksums(p *packet.Parsed) (pn tcpip.NetworkProtocolNumber, ok bool) {
	var (
		csumStart int
		fragment  bool
	)
	buf := p.Buffer()
	ipProto := p.IPProto

	switch p.IPVersion {
	case 4:
		if len(buf) < header.IPv4MinimumSize {
			return 0, false
		}
		csumStart = int((buf[0] & 0x0F) * 4)
		if csumStart < header.IPv4MinimumSize || csumStart > header.IPv4MaximumHeaderSize || len(buf) < csumStart {
			return 0, false
		}
		totalLen := int(header.IPv4(buf).TotalLength())
		if totalLen < csumStart || totalLen > len(buf) {
			return 0, false
		}
		buf = buf[:totalLen]
		if ^tun.Checksum(buf[:csumStart], 0) != 0 {
			return 0, false
		}
		// Non-first fragments (FragmentOffset != 0) and first fragments
		// (More() == true) cannot have their L4 checksums validated before
		// reassembly.
		ip4 := header.IPv4(buf)
		fragment = ip4.More() || ip4.FragmentOffset() != 0
		pn = header.IPv4ProtocolNumber
	case 6:
		if len(buf) < header.IPv6FixedHeaderSize {
			return 0, false
		}
		ipPayloadLen := int(header.IPv6(buf).PayloadLength())
		if ipPayloadLen > 0 || buf[6] != 0 {
			totalLen := header.IPv6FixedHeaderSize + ipPayloadLen
			if totalLen > len(buf) {
				return 0, false
			}
			buf = buf[:totalLen]
		}
		csumStart = header.IPv6FixedHeaderSize
		pn = header.IPv6ProtocolNumber
		if buf[6] != uint8(ipproto.ICMPv6) && buf[6] != uint8(ipproto.TCP) && buf[6] != uint8(ipproto.UDP) {
			// buf could have extension headers before a UDP or TCP header, but
			// packet.Parsed.IPProto will be set to the ext header type, so we
			// have to look deeper. We are still responsible for validating the
			// L4 checksum in this case. So, make use of gVisor's existing
			// extension header parsing via parse.IPv6() in order to unpack the
			// L4 csumStart index. This is not particularly efficient as we have
			// to allocate a short-lived stack.PacketBuffer that cannot be
			// re-used. parse.IPv6() "consumes" the IPv6 headers, so we can't
			// inject this stack.PacketBuffer into the stack at a later point.
			packetBuf := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(buf),
			})
			defer packetBuf.DecRef()
			transportProto, _, fragOffset, fragMore, ok := parse.IPv6(packetBuf)
			if !ok {
				return 0, false
			}
			if fragOffset != 0 || fragMore {
				fragment = true
			} else if transportProto == header.TCPProtocolNumber || transportProto == header.UDPProtocolNumber {
				csumLen := packetBuf.Data().Size()
				if len(buf) < csumLen {
					return 0, false
				}
				csumStart = len(buf) - csumLen
				ipProto = ipproto.Proto(transportProto)
			}
		}
	default:
		return 0, false
	}

	if !fragment && (ipProto == ipproto.TCP || ipProto == ipproto.UDP) {
		var srcIP, dstIP []byte
		switch p.IPVersion {
		case 4:
			if len(buf) >= header.IPv4MinimumSize {
				srcIP = buf[12:16]
				dstIP = buf[16:20]
			}
		case 6:
			if len(buf) >= header.IPv6FixedHeaderSize {
				srcIP = buf[8:24]
				dstIP = buf[24:40]
			}
		}
		if srcIP == nil {
			srcIP = p.Src.Addr().AsSlice()
			dstIP = p.Dst.Addr().AsSlice()
		}
		lenForPseudo := len(buf) - csumStart
		if lenForPseudo < 0 || lenForPseudo > 0xFFFF {
			return 0, false
		}
		csum := tun.PseudoHeaderChecksum(
			uint8(ipProto),
			srcIP,
			dstIP,
			uint16(lenForPseudo))
		csum = tun.Checksum(buf[csumStart:], csum)
		if ^csum != 0 {
			return 0, false
		}
	}
	return pn, true
}

func newValidatedPacketBuffer(buf []byte, pn tcpip.NetworkProtocolNumber) *stack.PacketBuffer {
	packetBuf := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(buf),
	})
	packetBuf.NetworkProtocolNumber = pn
	// Setting this is not technically required. gVisor overrides where
	// stack.CapabilityRXChecksumOffload is advertised from Capabilities().
	// https://github.com/google/gvisor/blob/64c016c92987cc04dfd4c7b091ddd21bdad875f8/pkg/tcpip/stack/nic.go#L763
	// This is also why we offload for all packets since we cannot signal this
	// per-packet.
	packetBuf.RXChecksumValidated = true
	return packetBuf
}

// RXChecksumOffload validates IPv4, TCP, and UDP header checksums in p,
// returning an equivalent *stack.PacketBuffer if they are valid, otherwise nil.
// The set of headers validated covers where gVisor would perform validation if
// !stack.PacketBuffer.RXChecksumValidated, i.e. it satisfies
// stack.CapabilityRXChecksumOffload. Other protocols with checksum fields,
// e.g. ICMP{v6}, are still validated by gVisor regardless of rx checksum
// offloading capabilities. IPv4 fragments cannot have their L4 checksums
// validated before reassembly, so only their IPv4 header checksum is validated
// here.
func RXChecksumOffload(p *packet.Parsed) *stack.PacketBuffer {
	pn, ok := validateChecksums(p)
	if !ok {
		return nil
	}
	return newValidatedPacketBuffer(p.Buffer(), pn)
}
