// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"slices"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	core "github.com/tailscale/wireguard-go/peer"
	"tailscale.com/net/packet"
	"tailscale.com/types/key"
)

type liveReceipt struct {
	peer     *livePeer
	activity core.TransportActivity
}

type liveActivation struct {
	key     key.NodePublic
	packets []core.Packet
}

type laneEventKind uint8

const (
	eventWork laneEventKind = iota // seed-socket reader batch (*datapathBuffer)
)

type laneEvent struct {
	kind laneEventKind
	work *datapathBuffer
}

// receiptChunk carries up to 8 owned activity receipts in one queue element,
// amortizing the handoff chansend and potential control-owner wake to once per
// turn instead of once per crypto vector.
type receiptChunk struct {
	n    int
	recs [8]liveReceipt
}

func (r *receiptChunk) add(l *PeerDatapath, p *livePeer, a core.TransportActivity) bool {
	if !a.Valid() {
		return true
	}
	r.recs[r.n] = liveReceipt{p, a}
	r.n++
	if r.n < len(r.recs) {
		return true
	}
	return r.flush(l)
}

func (r *receiptChunk) flush(l *PeerDatapath) bool {
	if r.n == 0 {
		return true
	}
	chunk := *r
	r.n = 0
	select {
	case l.receipts <- chunk:
		return true
	case <-l.d.ctx.Done():
		return false
	}
}

func (c *receiptChunk) apply(f func(liveReceipt)) {
	for i := range c.n {
		f(c.recs[i])
	}
	clear(c.recs[:c.n])
	c.n = 0
}

func (l *PeerDatapath) applyReceipts(first receiptChunk) {
	peers := l.receiptPeers[:0]
	defer func() { clear(peers); l.receiptPeers = peers[:0] }()
	add := func(r liveReceipt) {
		if r.peer.retired.Load() {
			return
		}
		if len(r.peer.activities) == 0 {
			peers = append(peers, r.peer)
		}
		r.peer.activities = append(r.peer.activities, r.activity)
	}
	first.apply(add)
collect:
	for range 32 {
		select {
		case r := <-l.receipts:
			r.apply(add)
		default:
			break collect
		}
	}
	now := time.Now()
	for _, p := range peers {
		r, err := p.p.ApplyTransportBatch(now, p.activities)
		p.update = r.Update
		clear(p.activities)
		p.activities = p.activities[:0]
		if err != nil {
			l.d.fail(err)
			return
		}
		l.established(p, now)
	}
}

func (l *PeerDatapath) notifyReady(p *livePeer) {
	p.readyQueued.Store(true)
	p.wakeTX(l)
}

func (l *PeerDatapath) requestSession(p *livePeer) {
	if !p.wantsSession.CompareAndSwap(false, true) {
		return
	}
	select {
	case l.sessionWake <- struct{}{}:
	default:
	}
}

func (l *PeerDatapath) queuePlain(p *livePeer, packets []core.Packet) {
	for _, v := range packets {
		if len(p.pending) >= 128 || p.pendingBytes+v.Size > 256<<10 {
			l.d.dropPending(1)
			continue
		}
		p.pending = append(p.pending, v)
		p.pendingBytes += v.Size
	}
	l.requestSession(p)
}

func copyLivePlain(packets []core.Packet) []core.Packet {
	owned := make([]core.Packet, len(packets))
	for i, v := range packets {
		b := make([]byte, v.Offset+v.Size+31)
		copy(b, v.Buffer[:v.Offset+v.Size])
		owned[i] = core.Packet{Buffer: b, Offset: v.Offset, Size: v.Size}
	}
	return owned
}

// rxLoop processes inbound batches from the shared seed socket(s) and DERP.
// Steady-state direct UDP traffic for active peers with connected sockets
// bypasses rxLoop completely via each peer's dedicated connRXLoop goroutine.
func (l *PeerDatapath) rxLoop() {
	defer close(l.rxDone)
	var receipts receiptChunk
	for {
		var ev laneEvent
		select {
		case ev = <-l.rxEvents:
		case <-l.d.ctx.Done():
			receipts.flush(l)
			return
		}
		if ev.kind != eventWork {
			continue
		}
		var ready [datapathLaneBatch]*datapathBuffer
		ready[0] = ev.work
		n := 1
		for n < len(ready) {
			select {
			case next := <-l.rxEvents:
				if next.kind != eventWork {
					continue
				}
				ready[n] = next.work
				n++
			default:
				goto rxFlush
			}
		}
	rxFlush:
		var stagePackets uint64
		for _, job := range ready[:n] {
			stagePackets += uint64(job.n)
		}
		start := time.Now()
		l.inboundBatch(ready[:n], &receipts)
		for _, job := range ready[:n] {
			l.d.release(job)
		}
		clear(ready[:])
		l.stats.recordTurn(stageRX, stagePackets, time.Since(start))
		if !receipts.flush(l) {
			return
		}
	}
}

// receiveControl hands a handshake or cookie message from the seed rxLoop to
// the control owner, cloning payload bytes so no borrowed slab is retained.
func (l *PeerDatapath) receiveControl(wire core.Packet, ep conn.Endpoint, receipts *receiptChunk) bool {
	data := slices.Clone(wire.Bytes())
	cmd := liveCommand{done: make(chan error, 1), apply: func() error {
		out := core.Packet{Buffer: make([]byte, packet.GeneveFixedHeaderLength+core.MessageHybridInitiationSize), Offset: packet.GeneveFixedHeaderLength}
		l.control(core.Packet{Buffer: data, Size: len(data)}, ep, out)
		return nil
	}}
	select {
	case l.commands <- cmd:
	case <-l.d.ctx.Done():
		return false
	}
	select {
	case <-cmd.done:
		return true
	case <-l.d.ctx.Done():
		return false
	}
}
