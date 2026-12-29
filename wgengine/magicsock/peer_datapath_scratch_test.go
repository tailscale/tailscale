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
	const slabCount = 2
	const packetCount = slabCount * datapathBatchSize

	// Enqueue two full slabs through the per-peer TX worker path.
	pA := a.peer.dir.lookupKey(b.key.Public())
	if pA == nil {
		t.Fatal("expected active peer on sender")
	}
	for k := range slabCount {
		buf := a.peer.d.getTXSlab()
		buf.n = datapathBatchSize
		for i := range buf.n {
			at := tun.ReadPacketSpacing + i*(64+tun.ReadPacketSpacing)
			data := datapathTestPacket(64, a.ip, b.ip, uint64(k*datapathBatchSize+i))
			copy(buf.slab[at:], data)
			buf.tunPackets[i] = tun.ReadPacket{Offset: at, Size: len(data)}
		}
		if !pA.enqueueTX(a.peer, txWorkItem{kind: txWorkSlab, slab: buf}) {
			t.Fatalf("enqueueTX slab %d failed", k)
		}
	}
	for i := range packetCount {
		receiveDatapathPacket(t, b, 64, uint64(i))
	}

	// Encrypt without socket dispatch, then process both ingress slabs via
	// inboundBatch. This validates replay/source policy and rxScratch reuse.
	batches := make([]*datapathBuffer, slabCount)
	doneCh := make(chan *datapathBuffer, slabCount)
	for k := range batches {
		buf := newDatapathBuffer(doneCh)
		buf.n = datapathBatchSize
		batches[k] = buf
	}
	if err := a.peer.call(func() error {
		p := a.peer.peers[b.key.Public()]
		for k, buf := range batches {
			packets := make([]core.Packet, datapathBatchSize)
			for i := range packets {
				at := i * 128
				data := datapathTestPacket(64, a.ip, b.ip, uint64(packetCount+k*datapathBatchSize+i))
				copy(buf.slab[at+24:], data)
				packets[i] = core.Packet{Buffer: buf.slab[at : at+119], Offset: 24, Size: 64}
			}
			r, err := p.tr.Send(time.Now(), packets)
			if err != nil {
				return err
			}
			if _, err := p.p.ApplyTransport(time.Now(), r.Activity); err != nil {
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
	for _, buf := range batches {
		b.peer.rxEvents <- laneEvent{kind: eventWork, work: buf}
	}
	for range slabCount {
		<-doneCh
	}
	for i := range packetCount {
		receiveDatapathPacket(t, b, 64, uint64(packetCount+i))
	}
	a.peer.Close()
	b.peer.Close()
	for _, l := range []*PeerDatapath{a.peer, b.peer} {
		if len(l.rxScratch.writes) != 0 || len(l.rxScratch.incoming) != 0 || len(l.rxScratch.packets) != 0 {
			t.Error("rxScratch retained completed descriptors")
		}
	}
}
