// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ios && !ts_omit_gro

package gro

import (
	"bytes"
	"encoding/binary"
	"sync"

	"github.com/tailscale/wireguard-go/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
)

const (
	// groMaxPacketSize is the maximum coalesced IP packet size (matching IPv4's
	// uint16 TotalLength limit and gVisor's GRO maximum).
	groMaxPacketSize = 65535

	// maxGROFlows bounds concurrent coalescing flows within a single batch.
	maxGROFlows = 16

	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagPSH = 0x08
	tcpFlagACK = 0x10
	tcpFlagURG = 0x20
	tcpFlagECE = 0x40
	tcpFlagCWR = 0x80

	tcpFlagsDisallow = tcpFlagFIN | tcpFlagSYN | tcpFlagRST | tcpFlagURG | tcpFlagECE | tcpFlagCWR
)

type ipIDMode uint8

const (
	ipIDUndetermined ipIDMode = iota
	ipIDIncrementing
	ipIDFixed
)

var (
	groPool = sync.Pool{
		New: func() any {
			return &GRO{}
		},
	}
	groBufPool = sync.Pool{
		New: func() any {
			return new([groMaxPacketSize]byte)
		},
	}
)

type groFlowKey struct {
	ipVersion uint8
	srcAddr   [16]byte
	dstAddr   [16]byte
	srcPort   uint16
	dstPort   uint16
}

type groFlow struct {
	key       groFlowKey
	pn        tcpip.NetworkProtocolNumber
	buf       *[groMaxPacketSize]byte
	n         int    // total bytes currently in buf (IP hdr + TCP hdr + coalesced payload)
	ipHdrLen  int    // 20 for IPv4, 40 for IPv6
	tcpHdrLen int    // >= 20
	gsoSize   int    // payload size of first segment in this coalesced run
	segCount  int    // number of coalesced segments
	nextSeq   uint32 // expected next TCP sequence number
	ackNum    uint32
	window    uint16

	// IP header invariants that must match across all coalesced segments.
	tosOrTCFlow uint32 // IPv4 TOS byte, or IPv6 Traffic Class + Flow Label (28 bits)
	ttlOrHop    uint8  // IPv4 TTL or IPv6 Hop Limit
	df          bool   // IPv4 DF flag
	lastIPID    uint16 // IPv4 Identification of last coalesced segment
	idMode      ipIDMode
}

// GRO coalesces incoming TCP packets on raw byte slices before allocating
// gVisor PacketBuffers, delivering one contiguous PacketBuffer per coalesced
// segment on flush. It is NOT thread-safe.
type GRO struct {
	dispatcher stack.NetworkDispatcher
	flows      [maxGROFlows]groFlow
	numFlows   int
}

// NewGRO returns a new instance of *GRO from a sync.Pool. It can be returned to
// the pool with GRO.Flush().
func NewGRO() *GRO {
	return groPool.Get().(*GRO)
}

// SetDispatcher sets the underlying stack.NetworkDispatcher where packets are
// delivered.
func (g *GRO) SetDispatcher(d stack.NetworkDispatcher) {
	g.dispatcher = d
}

// Enqueue enqueues the provided packet for GRO. It may immediately deliver
// it to the underlying stack.NetworkDispatcher depending on its contents. To
// explicitly flush previously enqueued packets see Flush().
func (g *GRO) Enqueue(p *packet.Parsed) {
	if g.dispatcher == nil {
		return
	}
	pn, ok := validateChecksums(p)
	if !ok {
		return
	}

	rawBuf := p.Buffer()
	if p.IPProto != ipproto.TCP || (p.IPVersion != 4 && p.IPVersion != 6) {
		g.deliverRaw(rawBuf, pn)
		return
	}

	var (
		key         groFlowKey
		ipHdrLen    int
		pktBuf      []byte
		tosOrTCFlow uint32
		ttlOrHop    uint8
		df          bool
		ipID        uint16
	)
	key.ipVersion = p.IPVersion

	if p.IPVersion == 4 {
		if len(rawBuf) < header.IPv4MinimumSize+header.TCPMinimumSize {
			g.deliverRaw(rawBuf, pn)
			return
		}
		ihl := int(rawBuf[0]&0x0F) * 4
		totalLen := int(binary.BigEndian.Uint16(rawBuf[2:4]))
		fragFlags := binary.BigEndian.Uint16(rawBuf[6:8])
		// Reject IP options, fragments, reserved flag bit, or malformed lengths from coalescing.
		if ihl != header.IPv4MinimumSize ||
			(fragFlags&0xBFFF) != 0 ||
			rawBuf[9] != uint8(ipproto.TCP) ||
			totalLen < header.IPv4MinimumSize+header.TCPMinimumSize ||
			totalLen > len(rawBuf) {
			g.flushAll()
			g.deliverRaw(rawBuf, pn)
			return
		}
		ipHdrLen = header.IPv4MinimumSize
		pktBuf = rawBuf[:totalLen]
		copy(key.srcAddr[:4], pktBuf[12:16])
		copy(key.dstAddr[:4], pktBuf[16:20])
		tosOrTCFlow = uint32(pktBuf[1])
		ttlOrHop = pktBuf[8]
		df = (fragFlags & 0x4000) != 0
		ipID = binary.BigEndian.Uint16(pktBuf[4:6])
	} else {
		if len(rawBuf) < header.IPv6FixedHeaderSize+header.TCPMinimumSize {
			g.deliverRaw(rawBuf, pn)
			return
		}
		// Require TCP directly after the fixed IPv6 header (no extension headers).
		if rawBuf[6] != uint8(ipproto.TCP) {
			g.flushAll()
			g.deliverRaw(rawBuf, pn)
			return
		}
		ipPayloadLen := int(binary.BigEndian.Uint16(rawBuf[4:6]))
		totalLen := header.IPv6FixedHeaderSize + ipPayloadLen
		if ipPayloadLen < header.TCPMinimumSize || totalLen > len(rawBuf) {
			g.deliverRaw(rawBuf, pn)
			return
		}
		ipHdrLen = header.IPv6FixedHeaderSize
		pktBuf = rawBuf[:totalLen]
		copy(key.srcAddr[:], pktBuf[8:24])
		copy(key.dstAddr[:], pktBuf[24:40])
		tosOrTCFlow = binary.BigEndian.Uint32(pktBuf[0:4]) & 0x0FFFFFFF
		ttlOrHop = pktBuf[7]
	}

	tcpBuf := pktBuf[ipHdrLen:]
	tcpHdrLen := int(tcpBuf[12]>>4) * 4
	if tcpHdrLen < header.TCPMinimumSize || tcpHdrLen > len(tcpBuf) {
		g.flushAll()
		g.deliverRaw(rawBuf, pn)
		return
	}

	key.srcPort = binary.BigEndian.Uint16(tcpBuf[0:2])
	key.dstPort = binary.BigEndian.Uint16(tcpBuf[2:4])
	seqNum := binary.BigEndian.Uint32(tcpBuf[4:8])
	ackNum := binary.BigEndian.Uint32(tcpBuf[8:12])
	reserved := tcpBuf[12] & 0x0F
	flags := tcpBuf[13]
	window := binary.BigEndian.Uint16(tcpBuf[14:16])
	payloadLen := len(tcpBuf) - tcpHdrLen
	tcpOpts := tcpBuf[header.TCPMinimumSize:tcpHdrLen]

	flowIdx := g.findFlow(key)

	// Pure ACKs, control/ECN/URG/reserved-bit segments, and oversized packets
	// are never coalesced; flush any existing flow for this 4-tuple first to
	// preserve ordering, then deliver immediately.
	coalesceable := reserved == 0 &&
		(flags&tcpFlagsDisallow) == 0 &&
		(flags&tcpFlagACK) != 0 &&
		payloadLen > 0 &&
		len(pktBuf) <= groMaxPacketSize

	if !coalesceable {
		if flowIdx >= 0 {
			g.flushFlowAt(flowIdx)
		}
		g.deliverRaw(rawBuf, pn)
		return
	}

	if flowIdx >= 0 {
		f := &g.flows[flowIdx]
		if g.canCoalesce(f, tosOrTCFlow, ttlOrHop, df, ipID, seqNum, ackNum, window, tcpHdrLen, tcpOpts, payloadLen) {
			copy(f.buf[f.n:], tcpBuf[tcpHdrLen:])
			f.n += payloadLen
			f.nextSeq += uint32(payloadLen)
			f.segCount++
			if f.key.ipVersion == 4 {
				if f.idMode == ipIDUndetermined {
					if df && ipID == f.lastIPID {
						f.idMode = ipIDFixed
					} else {
						f.idMode = ipIDIncrementing
						f.lastIPID = ipID
					}
				} else if f.idMode == ipIDIncrementing {
					f.lastIPID = ipID
				}
			}
			hasPSH := (flags & tcpFlagPSH) != 0
			if hasPSH {
				f.buf[f.ipHdrLen+13] |= tcpFlagPSH
			}
			if hasPSH || payloadLen < f.gsoSize || f.n+f.gsoSize > groMaxPacketSize {
				g.flushFlowAt(flowIdx)
			}
			return
		}
		// Mismatch (seq gap, out-of-order, window/ack/header/option change, or
		// max-size exceeded): flush the existing flow first to maintain order.
		g.flushFlowAt(flowIdx)
	}

	// No existing flow for this 4-tuple. If PSH is set or a second segment of
	// the same size wouldn't fit anyway, deliver immediately without borrowing
	// a 64 KiB coalescing buffer.
	if (flags&tcpFlagPSH) != 0 || len(pktBuf)+payloadLen > groMaxPacketSize {
		g.deliverRaw(pktBuf, pn)
		return
	}

	// Buffer this clean ACK-only data segment to coalesce subsequent segments.
	if g.numFlows == len(g.flows) {
		g.flushFlowAt(0)
	}
	buf := groBufPool.Get().(*[groMaxPacketSize]byte)
	copy(buf[:], pktBuf)
	g.flows[g.numFlows] = groFlow{
		key:         key,
		pn:          pn,
		buf:         buf,
		n:           len(pktBuf),
		ipHdrLen:    ipHdrLen,
		tcpHdrLen:   tcpHdrLen,
		gsoSize:     payloadLen,
		segCount:    1,
		nextSeq:     seqNum + uint32(payloadLen),
		ackNum:      ackNum,
		window:      window,
		tosOrTCFlow: tosOrTCFlow,
		ttlOrHop:    ttlOrHop,
		df:          df,
		lastIPID:    ipID,
	}
	g.numFlows++
}

func (g *GRO) findFlow(key groFlowKey) int {
	for i := range g.numFlows {
		if g.flows[i].key == key {
			return i
		}
	}
	return -1
}

func (g *GRO) canCoalesce(
	f *groFlow,
	tosOrTCFlow uint32,
	ttlOrHop uint8,
	df bool,
	ipID uint16,
	seqNum, ackNum uint32,
	window uint16,
	tcpHdrLen int,
	tcpOpts []byte,
	payloadLen int,
) bool {
	if seqNum != f.nextSeq ||
		ackNum != f.ackNum ||
		window != f.window ||
		tosOrTCFlow != f.tosOrTCFlow ||
		ttlOrHop != f.ttlOrHop ||
		tcpHdrLen != f.tcpHdrLen ||
		payloadLen > f.gsoSize ||
		f.n+payloadLen > groMaxPacketSize {
		return false
	}
	if f.key.ipVersion == 4 {
		if df != f.df {
			return false
		}
		switch f.idMode {
		case ipIDUndetermined:
			if ipID != f.lastIPID+1 && !(df && ipID == f.lastIPID) {
				return false
			}
		case ipIDIncrementing:
			if ipID != f.lastIPID+1 {
				return false
			}
		case ipIDFixed:
			if !df || ipID != f.lastIPID {
				return false
			}
		}
	}
	if tcpHdrLen > header.TCPMinimumSize {
		if !bytes.Equal(tcpOpts, f.buf[f.ipHdrLen+header.TCPMinimumSize:f.ipHdrLen+f.tcpHdrLen]) {
			return false
		}
	}
	return true
}

func (g *GRO) deliverFlow(f *groFlow) {
	pktSlice := f.buf[:f.n]
	if f.segCount > 1 {
		if f.key.ipVersion == 4 {
			binary.BigEndian.PutUint16(pktSlice[2:4], uint16(f.n))
			pktSlice[10] = 0
			pktSlice[11] = 0
			binary.BigEndian.PutUint16(pktSlice[10:12], ^tun.Checksum(pktSlice[:header.IPv4MinimumSize], 0))
		} else {
			binary.BigEndian.PutUint16(pktSlice[4:6], uint16(f.n-header.IPv6FixedHeaderSize))
		}
	}
	g.deliverRaw(pktSlice, f.pn)
	groBufPool.Put(f.buf)
	*f = groFlow{}
}

func (g *GRO) flushFlowAt(idx int) {
	g.deliverFlow(&g.flows[idx])
	copy(g.flows[idx:g.numFlows-1], g.flows[idx+1:g.numFlows])
	g.numFlows--
	g.flows[g.numFlows] = groFlow{}
}

func (g *GRO) flushAll() {
	for i := range g.numFlows {
		g.deliverFlow(&g.flows[i])
	}
	g.numFlows = 0
}

func (g *GRO) deliverRaw(buf []byte, pn tcpip.NetworkProtocolNumber) {
	pkt := newValidatedPacketBuffer(buf, pn)
	g.dispatcher.DeliverNetworkPacket(pn, pkt)
	pkt.DecRef()
}

// Flush flushes previously enqueued packets to the underlying
// stack.NetworkDispatcher, and returns GRO to a pool for later re-use. Callers
// MUST NOT use GRO once it has been Flush()'d.
func (g *GRO) Flush() {
	if g.dispatcher != nil {
		for i := range g.numFlows {
			g.deliverFlow(&g.flows[i])
		}
	} else {
		for i := range g.numFlows {
			groBufPool.Put(g.flows[i].buf)
			g.flows[i] = groFlow{}
		}
	}
	g.numFlows = 0
	g.dispatcher = nil
	groPool.Put(g)
}
