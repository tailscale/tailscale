// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package rioconn

import (
	"bytes"
	"net/netip"
	"slices"
	"testing"

	"tailscale.com/net/batching"
	"tailscale.com/net/packet"
)

func TestCoalescePackets(t *testing.T) {
	geneve := packet.GeneveHeader{
		Protocol: packet.GeneveProtocolWireGuard,
	}
	geneve.VNI.Set(7)

	tests := []struct {
		name                string
		buffs               [][]byte
		offset              int
		geneve              packet.GeneveHeader
		dst                 []byte
		maxCoalescedPackets int
		maxCoalescedBytes   int
		wantBytes           []byte
		wantPackets         int
		wantPacketSize      int
		wantErr             bool
	}{
		{
			name:           "no-packets",
			buffs:          nil,
			geneve:         packet.GeneveHeader{},
			dst:            make([]byte, 100),
			wantBytes:      nil,
			wantPackets:    0,
			wantPacketSize: 0,
		},
		{
			name: "single-packet",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
			},
			geneve: packet.GeneveHeader{},
			dst:    make([]byte, 100),
			wantBytes: []byte{
				0x01, 0x02, 0x03,
			},
			wantPackets:    1,
			wantPacketSize: 3,
		},
		{
			name: "single-packet/zero-length",
			buffs: [][]byte{
				{},
			},
			geneve:         packet.GeneveHeader{},
			dst:            make([]byte, 100),
			wantBytes:      []byte{},
			wantPackets:    1,
			wantPacketSize: 0,
		},
		{
			name: "single-packet/with-offset",
			buffs: [][]byte{
				{
					0x00, 0x00,
					0x01, 0x02, 0x03,
				},
			},
			offset: 2,
			dst:    make([]byte, 100),
			wantBytes: []byte{
				0x01, 0x02, 0x03,
			},
			wantPackets:    1,
			wantPacketSize: 3,
		},
		{
			name: "single-packet/with-geneve",
			buffs: [][]byte{
				{
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Geneve header space
					0x01, 0x02, 0x03,
				},
			},
			offset: 8,
			geneve: geneve,
			dst:    make([]byte, 100),
			wantBytes: []byte{
				0x00, 0x00, 0x7a, 0x12, 0x00, 0x00, 0x07, 0x00, // Geneve header
				0x01, 0x02, 0x03,
			},
			wantPackets:    1,
			wantPacketSize: 11, // 8 bytes Geneve header + 3 bytes packet
		},
		{
			name: "single-packet/exact-fit",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
			},
			dst:            make([]byte, 3),
			wantBytes:      []byte{0x01, 0x02, 0x03},
			wantPackets:    1,
			wantPacketSize: 3,
		},
		{
			name: "single-packet/too-large-for-dst",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
			},
			dst:     make([]byte, 2),
			wantErr: true,
		},
		{
			name: "single-packet/with-geneve/too-large-for-dst",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
			},
			geneve:  geneve,
			dst:     make([]byte, 10), // smaller than 8 bytes Geneve header + 3 bytes packet
			wantErr: true,
		},
		{
			name: "multiple-packets/coalesce-all",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
				{0x04, 0x05, 0x06},
				{0x07, 0x08, 0x09},
			},
			dst: make([]byte, 100),
			wantBytes: []byte{
				0x01, 0x02, 0x03,
				0x04, 0x05, 0x06,
				0x07, 0x08, 0x09,
			},
			wantPackets:    3,
			wantPacketSize: 3,
		},
		{
			name: "multiple-packets/coalesce-all/with-offset",
			buffs: [][]byte{
				{0x00, 0x00, 0x01, 0x02, 0x03},
				{0x00, 0x00, 0x04, 0x05, 0x06},
				{0x00, 0x00, 0x07, 0x08, 0x09},
			},
			offset: 2,
			dst:    make([]byte, 100),
			wantBytes: []byte{
				0x01, 0x02, 0x03,
				0x04, 0x05, 0x06,
				0x07, 0x08, 0x09,
			},
			wantPackets:    3,
			wantPacketSize: 3,
		},
		{
			name: "multiple-packets/smaller-packet-ends-batch",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
				{0x04, 0x05, 0x06},
				{0x07, 0x08},       // will be coalesced, but ends the batch
				{0x09, 0x0a, 0x0b}, // will not be coalesced in this batch
			},
			dst: make([]byte, 100),
			wantBytes: []byte{
				0x01, 0x02, 0x03,
				0x04, 0x05, 0x06,
				0x07, 0x08,
			},
			wantPackets:    3,
			wantPacketSize: 3,
		},
		{
			name: "multiple-packets/larger-packet-ends-batch",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
				{0x04, 0x05, 0x06},
				{0x07, 0x08, 0x09, 0x0a}, // will not be coalesced in this batch

			},
			dst: make([]byte, 100),
			wantBytes: []byte{
				0x01, 0x02, 0x03,
				0x04, 0x05, 0x06,
			},
			wantPackets:    2,
			wantPacketSize: 3,
		},
		{
			name: "multiple-packets/partial-fit",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
				{0x04, 0x05, 0x06},
				{0x07, 0x08, 0x09}, // could be coalesced, but won't fit

			},
			dst: make([]byte, 7), // can only fit the first two packets
			wantBytes: []byte{
				0x01, 0x02, 0x03,
				0x04, 0x05, 0x06,
			},
			wantPackets:    2,
			wantPacketSize: 3,
			wantErr:        false, // partial fit is not an error
		},
		{
			name: "multiple-packets/exact-fit",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
				{0x04, 0x05, 0x06},
				{0x07, 0x08, 0x09},
			},
			dst: make([]byte, 9), // can exactly fit all three packets
			wantBytes: []byte{
				0x01, 0x02, 0x03,
				0x04, 0x05, 0x06,
				0x07, 0x08, 0x09,
			},
			wantPackets:    3,
			wantPacketSize: 3,
		},
		{
			name: "multiple-packets/with-geneve",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
				{0x04, 0x05, 0x06},
				{0x07, 0x08, 0x09},
				{0x0a, 0x0b}, // ends the batch
				{0x0c, 0x0d, 0x0e},
			},
			geneve: geneve,
			dst:    make([]byte, 100),
			wantBytes: []byte{
				0x00, 0x00, 0x7a, 0x12, 0x00, 0x00, 0x07, 0x00, // Geneve header for first packet
				0x01, 0x02, 0x03,
				0x00, 0x00, 0x7a, 0x12, 0x00, 0x00, 0x07, 0x00, // Geneve header for second packet
				0x04, 0x05, 0x06,
				0x00, 0x00, 0x7a, 0x12, 0x00, 0x00, 0x07, 0x00, // Geneve header for third packet
				0x07, 0x08, 0x09,
				0x00, 0x00, 0x7a, 0x12, 0x00, 0x00, 0x07, 0x00, // Geneve header for fourth packet
				0x0a, 0x0b,
			},
			wantPackets:    4,
			wantPacketSize: 11, // 8 bytes Geneve header + 3 bytes packet
			wantErr:        false,
		},
		{
			name: "multiple-packets/all-zero-length",
			buffs: [][]byte{
				{},
				{},
				{},
			},
			dst:            make([]byte, 100),
			wantBytes:      []byte{},
			wantPackets:    1, // zero-length packets cannot be coalesced
			wantPacketSize: 0,
		},
		{
			name: "multiple-packets/all-zero-length/with-geneve",
			buffs: [][]byte{
				{},
				{},
				{},
			},
			geneve: geneve,
			dst:    make([]byte, 100),
			wantBytes: []byte{
				0x00, 0x00, 0x7a, 0x12, 0x00, 0x00, 0x07, 0x00, // Geneve header for first packet
				0x00, 0x00, 0x7a, 0x12, 0x00, 0x00, 0x07, 0x00, // Geneve header for second packet
				0x00, 0x00, 0x7a, 0x12, 0x00, 0x00, 0x07, 0x00, // Geneve header for third packet
			},
			wantPackets:    3,
			wantPacketSize: 8, // Geneve header size, since the packets are zero-length
		},
		{
			name: "multiple-packets/zero-length-packet-ends-batch",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
				{0x04, 0x05, 0x06},
				{}, // cannot be coalesced, ends the batch

			},
			dst: make([]byte, 100),
			wantBytes: []byte{
				0x01, 0x02, 0x03,
				0x04, 0x05, 0x06,
			},
			wantPackets:    2,
			wantPacketSize: 3,
		},
		{
			name: "invalid-geneve-header",
			buffs: [][]byte{
				{0x01, 0x02, 0x03},
			},
			geneve: packet.GeneveHeader{
				Version: 0xFF,
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allocs := testing.AllocsPerRun(1000, func() {
				gotPackets, gotBytes, gotPacketSize, err := coalescePackets(
					tt.dst, tt.geneve, tt.buffs, tt.offset,
					tt.maxCoalescedPackets,
					tt.maxCoalescedBytes,
				)
				if (err != nil) != tt.wantErr {
					t.Fatalf("error: got %v; want error: %v", err, tt.wantErr)
				}
				if gotPackets != tt.wantPackets {
					t.Errorf("packets: got %d; want %d", gotPackets, tt.wantPackets)
				}
				if gotBytes := tt.dst[:gotBytes]; !bytes.Equal(gotBytes, tt.wantBytes) {
					t.Errorf("bytes: got %v; want %v", gotBytes, tt.wantBytes)
				}
				if gotPacketSize != tt.wantPacketSize {
					t.Errorf("packet size: got %d; want %d", gotPacketSize, tt.wantPacketSize)
				}
			})
			// Coalescing packets should not cause any allocations,
			// except for when it returns an error.
			if !tt.wantErr && allocs != 0 {
				t.Errorf("unexpected allocations: got %f; want 0", allocs)
			}
		})
	}
}

func TestSplitCoalescedPackets(t *testing.T) {
	source := netip.MustParseAddrPort("192.0.2.0:50000")

	tests := []struct {
		name        string
		src         []byte
		packetSize  int
		slabSize    int
		slabOffset  int
		numPackets  int
		wantPackets []batching.ReceivedPacket
		wantBytes   int
	}{
		{
			name:       "single-packet/zero-length",
			src:        []byte{}, // zero-length src is treated as a single zero-length packet
			slabSize:   10,
			numPackets: 2,
			wantPackets: []batching.ReceivedPacket{
				{Offset: 0, Size: 0, Source: source},
			},
			wantBytes: 0,
		},
		{
			name:       "single-packet/no-packet-size",
			src:        []byte{0x01, 0x02, 0x03},
			slabSize:   10,
			numPackets: 2,
			wantPackets: []batching.ReceivedPacket{
				{Offset: 0, Size: 3, Source: source},
			},
			wantBytes: 3,
		},
		{
			name:       "single-packet/with-packet-size",
			src:        []byte{0x01, 0x02, 0x03},
			packetSize: 3,
			slabSize:   10,
			numPackets: 2,
			wantPackets: []batching.ReceivedPacket{
				{Offset: 0, Size: 3, Source: source},
			},
			wantBytes: 3,
		},
		{
			name:       "single-packet/slab-offset",
			src:        []byte{0x01, 0x02, 0x03},
			slabSize:   10,
			slabOffset: 7,
			numPackets: 2,
			wantPackets: []batching.ReceivedPacket{
				{Offset: 7, Size: 3, Source: source},
			},
			wantBytes: 3,
		},
		{
			name:       "single-packet/too-large-for-slab",
			src:        []byte{0x01, 0x02, 0x03},
			slabSize:   2,
			numPackets: 2,
			wantPackets: []batching.ReceivedPacket{
				{Offset: 0, Size: 0, Source: source}, // no bytes copied, but the packet is still counted
			},
			wantBytes: 3, // and all bytes are still counted as read from src
		},
		{
			name:        "single-packet/no-space-in-slab",
			src:         []byte{0x01, 0x02, 0x03},
			slabSize:    10,
			slabOffset:  8, // only two bytes left
			numPackets:  2,
			wantPackets: nil, // the packet is left for the next read
			wantBytes:   0,
		},
		{
			name:        "single-packet/no-packets",
			src:         []byte{0x01, 0x02, 0x03},
			slabSize:    10,
			numPackets:  0, // no packet descriptors to fill
			wantPackets: nil,
			wantBytes:   0,
		},
		{
			name: "multiple-packets/equal-packet-size",
			src: []byte{
				0x01, 0x02, 0x03, // first packet
				0x04, 0x05, 0x06, // second packet
			},
			packetSize: 3,
			slabSize:   10,
			numPackets: 3,
			wantPackets: []batching.ReceivedPacket{
				{Offset: 0, Size: 3, Source: source},
				{Offset: 3, Size: 3, Source: source},
			},
			wantBytes: 6,
		},
		{
			name: "multiple-packets/last-packet-smaller",
			src: []byte{
				0x01, 0x02, 0x03, // first packet
				0x04, 0x05, 0x06, // second packet
				0x07, 0x08, // third packet, smaller than packetSize, ends the batch
			},
			packetSize: 3,
			slabSize:   10,
			numPackets: 4,
			wantPackets: []batching.ReceivedPacket{
				{Offset: 0, Size: 3, Source: source},
				{Offset: 3, Size: 3, Source: source},
				{Offset: 6, Size: 2, Source: source},
			},
			wantBytes: 8,
		},
		{
			name: "multiple-packets/partial-fit/packets",
			src: []byte{
				0x01, 0x02, 0x03, // first packet
				0x04, 0x05, 0x06, // second packet
				0x07, 0x08, // third packet, smaller than packetSize, ends the batch
			},
			packetSize: 3,
			slabSize:   10,
			numPackets: 2, // can only describe the first two packets
			wantPackets: []batching.ReceivedPacket{
				{Offset: 0, Size: 3, Source: source},
				{Offset: 3, Size: 3, Source: source},
			},
			wantBytes: 6, // only the first two packets' bytes are counted as read from src
		},
		{
			name: "multiple-packets/partial-fit/slab",
			src: []byte{
				0x01, 0x02, 0x03, // first packet
				0x04, 0x05, 0x06, // second packet
				0x07, 0x08, // third packet, smaller than packetSize, ends the batch
			},
			packetSize: 3,
			slabSize:   10,
			slabOffset: 3, // can only fit the first two packets
			numPackets: 4,
			wantPackets: []batching.ReceivedPacket{
				{Offset: 3, Size: 3, Source: source},
				{Offset: 6, Size: 3, Source: source},
			},
			wantBytes: 6, // only the first two packets' bytes are counted as read from src
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			slab := make([]byte, tt.slabSize)
			packets := make([]batching.ReceivedPacket, tt.numPackets)
			allocs := testing.AllocsPerRun(1000, func() {
				n, bytes := splitCoalescedPackets(source, tt.src, tt.packetSize, slab, tt.slabOffset, packets)
				if bytes != tt.wantBytes {
					t.Errorf("bytes: got %d; want %d", bytes, tt.wantBytes)
				}
				if !slices.Equal(packets[:n], tt.wantPackets) {
					t.Errorf("packets: got %v; want %v", packets[:n], tt.wantPackets)
				}
			})
			// Splitting packets should not cause any allocations.
			if allocs != 0 {
				t.Errorf("unexpected allocations: got %f; want 0", allocs)
			}
			// The copied packets must match src, in order.
			var got []byte
			for _, pkt := range packets[:len(tt.wantPackets)] {
				got = append(got, slab[pkt.Offset:pkt.Offset+pkt.Size]...)
			}
			if want := tt.src[:len(got)]; !bytes.Equal(got, want) {
				t.Errorf("slab: got %v; want %v", got, want)
			}
		})
	}
}
