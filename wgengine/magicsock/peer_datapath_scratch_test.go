// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	core "github.com/tailscale/wireguard-go/peer"
	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/net/packet"
)

// Exercise descriptor reuse across full vectors from distinct slabs. Reader
// leases and all borrowed descriptor views must be released after each turn.
func TestPeerDatapathScratchSlabs(t *testing.T) {
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})
	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(64, a.ip, b.ip, 9999)})
	receiveDatapathPacket(t, b, 64, 9999)
	control := core.Packet{Buffer: make([]byte, packet.GeneveFixedHeaderLength+core.MessageInitiationSize), Offset: packet.GeneveFixedHeaderLength}
	const slabCount = 2
	const packetCount = slabCount * datapathBatchSize
	batches := make([]*datapathBuffer, slabCount)
	for k := range batches {
		buf := newDatapathBuffer(nil)
		buf.n = datapathBatchSize
		for i := range buf.n {
			at := tun.ReadPacketSpacing + i*(64+tun.ReadPacketSpacing)
			data := datapathTestPacket(64, a.ip, b.ip, uint64(k*datapathBatchSize+i))
			copy(buf.slab[at:], data)
			buf.tunPackets[i] = tun.ReadPacket{Offset: at, Size: len(data)}
		}
		batches[k] = buf
	}
	if err := a.peer.call(func() error {
		resume, err := a.peer.pauseLanes()
		if err != nil {
			return err
		}
		defer resume()
		for _, buf := range batches {
			a.peer.outbound(buf, control)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i := range packetCount {
		receiveDatapathPacket(t, b, 64, uint64(i))
	}

	// Encrypt without socket dispatch, then process both ingress slabs on the
	// owner. This validates replay/source policy and scratch lifetime reuse.
	if err := a.peer.call(func() error {
		resume, err := a.peer.pauseLanes()
		if err != nil {
			return err
		}
		defer resume()
		p := a.peer.peers[b.key.Public()]
		for k, buf := range batches {
			packets := make([]core.Packet, datapathBatchSize)
			for i := range packets {
				at := i * 128
				data := datapathTestPacket(64, a.ip, b.ip, uint64(packetCount+k*datapathBatchSize+i))
				copy(buf.slab[at+24:], data)
				packets[i] = core.Packet{Buffer: buf.slab[at : at+119], Offset: 24, Size: 64}
			}
			r, err := p.p.Send(time.Now(), packets)
			p.update = r.Update
			if err != nil {
				return err
			}
			for i, v := range packets[:r.N] {
				buf.wirePackets[i] = conn.ReceivedPacket{Offset: i*128 + v.Offset, Size: v.Size}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := b.peer.call(func() error {
		resume, err := b.peer.pauseLanes()
		if err != nil {
			return err
		}
		defer resume()
		for _, buf := range batches {
			b.peer.inbound(buf, control)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i := range packetCount {
		receiveDatapathPacket(t, b, 64, uint64(packetCount+i))
	}
	for _, l := range []*PeerDatapath{a.peer, b.peer} {
		if err := l.call(func() error {
			resume, err := l.pauseLanes()
			if err != nil {
				return err
			}
			defer resume()
			if len(l.txScratch.groups) != 0 || len(l.txScratch.entries) != 0 || len(l.rxScratch.writes) != 0 {
				t.Error("executor retained completed descriptors")
			}
			for _, view := range l.wireScratch {
				if view != nil {
					t.Error("executor retained a wire slab")
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}
