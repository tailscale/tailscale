// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"context"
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

func TestUnifiedSlabPoolAndTXQueueBudget(t *testing.T) {
	// Drain any previously cached slabs so reuse assertions are deterministic.
	for {
		select {
		case <-globalDatapathSlabPool.free:
		default:
			goto drained
		}
	}
drained:
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &peerIO{
		ctx:         ctx,
		cancel:      cancel,
		txSmallFree: make(chan *txSmallBuffer, txSmallFreelistCap()),
	}
	l := &PeerDatapath{d: d}

	// 1. Unified slab pool shifts backing slabs cleanly between TX and RX.
	txBuf := d.getTXSlab()
	txBacking := &txBuf.slab[0]
	d.putTXSlab(txBuf)
	rxJob := d.getRXJob()
	if &rxJob.slab[0] != txBacking {
		t.Fatal("expected getRXJob to reuse slab returned by putTXSlab")
	}
	d.putRXJob(rxJob)
	txBuf2 := d.getTXSlab()
	if &txBuf2.slab[0] != txBacking {
		t.Fatal("expected getTXSlab to reuse slab returned by putRXJob")
	}
	d.putTXSlab(txBuf2)

	// 1b. Two separate peerIO instances share the same process-wide bounded slab pool.
	d2 := &peerIO{
		ctx:         ctx,
		cancel:      cancel,
		txSmallFree: make(chan *txSmallBuffer, txSmallFreelistCap()),
	}
	if got, want := cap(globalDatapathSlabPool.free), slabFreelistCap(); got != want {
		t.Fatalf("globalDatapathSlabPool.free cap = %d, want %d", got, want)
	}
	rxFromD2 := d2.getRXJob()
	if &rxFromD2.slab[0] != txBacking {
		t.Fatal("expected second peerIO instance to reuse slab from shared globalDatapathSlabPool")
	}
	d2.putRXJob(rxFromD2)

	// 2. tryCompactToSmall packs small multi-packet reads into txSmallBuffer.
	src := d.getTXSlab()
	defer d.putTXSlab(src)
	metas := make([]tun.ReadPacket, 4)
	for i := range metas {
		off := tun.ReadPacketSpacing + i*256
		src.slab[off] = byte(i + 1)
		metas[i] = tun.ReadPacket{Offset: off, Size: 100}
	}
	sb := d.tryCompactToSmall(src.slab, metas)
	if sb == nil {
		t.Fatal("expected 4x100B batch to compact into txSmallBuffer")
	}
	if sb.n != 4 {
		t.Fatalf("sb.n = %d, want 4", sb.n)
	}
	for i := range 4 {
		if sb.packets[i].Size != 100 || sb.packets[i].Bytes()[0] != byte(i+1) {
			t.Fatalf("packet %d mismatch", i)
		}
	}
	d.putTXSmall(sb)

	// Exceeding txSmallBufSize returns nil (caller keeps zero-copy slab path).
	bigMetas := make([]tun.ReadPacket, 4)
	for i := range bigMetas {
		bigMetas[i] = tun.ReadPacket{Offset: tun.ReadPacketSpacing + i*1500, Size: 1400}
	}
	if sb := d.tryCompactToSmall(src.slab, bigMetas); sb != nil {
		d.putTXSmall(sb)
		t.Fatal("expected 4x1400B batch to exceed txSmallBufSize")
	}

	// 3. Per-peer txQueue bounds pinned slabs and queued packets cleanly.
	p := &livePeer{
		handle:  &PeerHandle{ep: &endpoint{c: &Conn{}}},
		txQueue: make(chan txWorkItem, peerTXQueueDepth),
		stopCh:  make(chan struct{}),
	}
	p.txRunning.Store(true) // prevent spawning a background txWorker

	maxSlabs := int(peerTXMaxSlabs())
	for i := range maxSlabs {
		b := d.getTXSlab()
		b.n = 10
		if !p.enqueueTX(l, txWorkItem{kind: txWorkSlab, slab: b}) {
			t.Fatalf("slab %d unexpectedly rejected", i)
		}
	}
	// Next slab must be rejected by the per-peer slab cap.
	extra := d.getTXSlab()
	extra.n = 10
	if p.enqueueTX(l, txWorkItem{kind: txWorkSlab, slab: extra}) {
		t.Fatal("expected slab beyond peerTXMaxSlabs to be rejected")
	}
	if got := p.txQueuedSlabs.Load(); got != int32(maxSlabs) {
		t.Fatalf("txQueuedSlabs = %d, want %d", got, maxSlabs)
	}
	if got := p.txQueuedPackets.Load(); got != int32(maxSlabs*10) {
		t.Fatalf("txQueuedPackets = %d, want %d", got, maxSlabs*10)
	}
	p.drainTXQueueOnExit(l)
	if got := p.txQueuedSlabs.Load(); got != 0 {
		t.Fatalf("txQueuedSlabs after drain = %d, want 0", got)
	}
	if got := p.txQueuedPackets.Load(); got != 0 {
		t.Fatalf("txQueuedPackets after drain = %d, want 0", got)
	}

	// Verify packet cap independently via multi-packet items.
	maxPkts := int(peerTXMaxPackets())
	const batchPkts = 128
	for i := 0; i < maxPkts; i += batchPkts {
		n := min(batchPkts, maxPkts-i)
		if !p.enqueueTX(l, txWorkItem{kind: txWorkOwned, packets: make([]core.Packet, n)}) {
			t.Fatalf("batch at %d unexpectedly rejected", i)
		}
	}
	overSB := d.getTXSmall()
	overSB.n = 1
	if p.enqueueTX(l, txWorkItem{kind: txWorkSmall, small: overSB}) {
		t.Fatal("expected item beyond peerTXMaxPackets to be rejected")
	}
	if got := p.txQueuedPackets.Load(); got != int32(maxPkts) {
		t.Fatalf("txQueuedPackets = %d, want %d", got, maxPkts)
	}
	p.drainTXQueueOnExit(l)
	if got := p.txQueuedPackets.Load(); got != 0 {
		t.Fatalf("txQueuedPackets after drain = %d, want 0", got)
	}
}
