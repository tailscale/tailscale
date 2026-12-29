// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"io"
	"slices"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	core "github.com/tailscale/wireguard-go/peer"
	"tailscale.com/net/packet"
	"tailscale.com/types/key"
)

type liveDirectory struct {
	byKey  map[key.NodePublic]*livePeer
	byCore map[*core.Peer]*livePeer
}
type livePause struct {
	ack    chan struct{}
	resume chan struct{}
}
type liveReceipt struct {
	peer     *livePeer
	activity core.TransportActivity
}
type liveActivation struct {
	key     key.NodePublic
	packets []core.Packet
}
type liveColdReady struct {
	peer    *livePeer
	packets []core.Packet
}

// laneEventKind tags one queued lane event. Kinds match the design recorded in
// docs/peerguard-design.md ("Lane event loops").
type laneEventKind uint8

const (
	eventWork  laneEventKind = iota // reader batch (*datapathBuffer)
	eventWake                       // flush pending plaintext (TX)
	eventCold                       // owned packets for a newly activated peer (TX)
	eventPause                      // barrier park request
)

// laneEvent is one element of a lane event channel. Fixed fields; the hot-path
// kind (eventWork) uses only the work word so the channel copy stays a
// 3-word typedmemmove. No interface boxing anywhere on the hot path.
type laneEvent struct {
	kind  laneEventKind
	work  *datapathBuffer
	cold  liveColdReady
	pause livePause
}

// receiptChunk carries up to 8 owned activity receipts in one queue element,
// amortizing the handoff chansend and the potential control-owner wake to once
// per executor turn instead of once per crypto vector. Order within a direction
// is preserved. Chunks are values: the receipt queue holds them by value and
// the owner clears references after applying, so retired key state cannot
// accumulate in the queue.
type receiptChunk struct {
	n    int
	recs [8]liveReceipt
}

// add stores one receipt slot on a per-lane accumulator. A full accumulator
// hands off immediately; receipts are never dropped and never block transport
// work (the bounded receipt queue holds receipts, not packet storage).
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

// flush hands accumulated receipts to the control owner. It must never run on
// the control owner itself: the pause drains in pauseLanes/sendPause empty this
// queue while waiting for park acknowledgements, so handoff never blocks there.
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

// apply calls f for each committed receipt slot, then clears the references so
// no peer or transport state is retained by a consumed chunk.
func (c *receiptChunk) apply(f func(liveReceipt)) {
	for i := range c.n {
		f(c.recs[i])
	}
	clear(c.recs[:c.n])
	c.n = 0
}

// The control owner publishes only cold topology changes. A configured peer is
// not included until authorized traffic activates its crypto state.
func (l *PeerDatapath) publishDirectory() {
	d := &liveDirectory{byKey: make(map[key.NodePublic]*livePeer, len(l.peers)), byCore: make(map[*core.Peer]*livePeer, len(l.peers))}
	for k, p := range l.peers {
		d.byKey[k], d.byCore[p.p] = p, p
	}
	l.directory.Store(d)
	l.directoryDirty = false
}

func (l *PeerDatapath) park(p livePause) bool {
	p.ack <- struct{}{}
	select {
	case <-p.resume:
		return true
	case <-l.d.ctx.Done():
		return false
	}
}

// Quiesce crypto AND synchronous writes before changing authorization/lifetime.
// Receipt delivery is reliable and bounded: drain it while waiting so a lane
// cannot be stuck handing off activity ahead of its pause acknowledgement.
func (l *PeerDatapath) pauseLanes() (func(), error) {
	ack, resume := make(chan struct{}, 2), make(chan struct{})
	p := livePause{ack, resume}
	for _, lane := range []chan laneEvent{l.txEvents, l.rxEvents} {
		select {
		case lane <- laneEvent{kind: eventPause, pause: p}:
		case <-l.d.ctx.Done():
			close(resume)
			return nil, io.EOF
		}
	}
	for n := 0; n < 2; {
		select {
		case <-ack:
			n++
		case r := <-l.receipts:
			l.applyReceipts(r)
		case <-l.d.ctx.Done():
			close(resume)
			return nil, io.EOF
		}
	}
	for {
		select {
		case r := <-l.receipts:
			l.applyReceipts(r)
		default:
			return func() {
				if l.directoryDirty {
					l.publishDirectory()
				}
				close(resume)
			}, nil
		}
	}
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
	l.d.nbsend(l.txEvents, laneEvent{kind: eventWake})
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
func (l *PeerDatapath) sendPriority(p *livePeer, receipts *receiptChunk) {
	if !p.sendReady.Load() {
		return
	}
	if v := p.priorityPacket.Swap(nil); v != nil {
		l.send(p, []core.Packet{*v}, receipts)
	}
}
func (l *PeerDatapath) flushPending(p *livePeer, receipts *receiptChunk) {
	if p.retired.Load() || p.handle.IsRetired() {
		p.pending = nil
		p.pendingBytes = 0
		return
	}
	if !p.sendReady.Load() {
		return
	}
	l.sendPriority(p, receipts)
	if len(p.pending) == 0 {
		return
	}
	n := l.send(p, p.pending, receipts)
	clear(p.pending[:n])
	p.pending = p.pending[n:]
	p.pendingBytes = 0
	for _, v := range p.pending {
		p.pendingBytes += v.Size
	}
	if len(p.pending) == 0 {
		p.pending = nil
	}
}
func (l *PeerDatapath) txLoop() {
	defer close(l.txDone)
	var receipts receiptChunk
	var stagePackets uint64
	for {
		var ev laneEvent
		select {
		case ev = <-l.txEvents:
		case <-l.d.ctx.Done():
			receipts.flush(l)
			return
		}
		switch ev.kind {
		case eventPause:
			// One receipt handoff per turn, not per crypto vector. Park is
			// ordered behind already-admitted work; park latency is bounded
			// by the event queue depth ahead of it (sub-milliseconds).
			if !receipts.flush(l) || !l.park(ev.pause) {
				return
			}
		case eventWake:
			l.stats.record(stageTX, 0)
			var flushReceipts receiptChunk
			for _, p := range l.directory.Load().byKey {
				if p.readyQueued.Swap(false) {
					l.flushPending(p, &flushReceipts)
				}
			}
			if !flushReceipts.flush(l) {
				return
			}
		case eventCold:
			if ev.cold.peer.retired.Load() {
				continue
			}
			l.queuePlain(ev.cold.peer, ev.cold.packets)
			var coldReceipts receiptChunk
			l.flushPending(ev.cold.peer, &coldReceipts)
			if !coldReceipts.flush(l) {
				return
			}
			l.stats.record(stageTX, uint64(len(ev.cold.packets)))
		case eventWork:
			// Batch currently-ready reader batches. No fixed coalescing delay is
			// applied: measured multi-flow TCP loads respond to ingress queue
			// depth, not to added executor latency, and any fixed delay sets a
			// per-exchange latency floor that amplifies spurious RACK
			// retransmissions under ACK-clocked loads. See peerguard-performance
			// notes in the topic workspace before changing this.
			var ready [datapathLaneBatch]*datapathBuffer
			ready[0] = ev.work
			n := 1
			for n < len(ready) {
				select {
				case ev := <-l.txEvents:
					if ev.kind == eventPause {
						if !receipts.flush(l) || !l.park(ev.pause) {
							return
						}
						continue
					}
					if ev.kind != eventWork {
						continue
					}
					ready[n] = ev.work
					n++
				default:
					goto txFlush
				}
			}
		txFlush:
			for _, job := range ready[:n] {
				stagePackets += uint64(job.n)
			}
			start := time.Now()
			l.outboundBatch(ready[:n], &receipts)
			for _, job := range ready[:n] {
				l.d.release(job)
			}
			clear(ready[:])
			l.stats.recordTurn(stageTX, stagePackets, time.Since(start))
			stagePackets = 0
			if !receipts.flush(l) {
				return
			}
		}
	}
}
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
		switch ev.kind {
		case eventPause:
			if !receipts.flush(l) || !l.park(ev.pause) {
				return
			}
		case eventWork:
			// Batch only currently-ready reader batches. RX coalescing is
			// deliberately NOT applied: delayed inbound delivery amplifies
			// ACK-clocking latency and spurious RACK retransmits under
			// many-flow loads; the measured slow mode is entered through
			// the TX side and does not require an RX-side wait to escape it.
			var ready [datapathLaneBatch]*datapathBuffer
			ready[0] = ev.work
			n := 1
			for n < len(ready) {
				select {
				case ev := <-l.rxEvents:
					if ev.kind == eventPause {
						if !receipts.flush(l) || !l.park(ev.pause) {
							return
						}
						continue
					}
					if ev.kind != eventWork {
						continue
					}
					ready[n] = ev.work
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
}

// Controls are rare, owned handoffs. The payload is cloned so the command
// holds no borrowed reader slab. The command goes directly to the control
// owner's command channel (never the lane event queue: the lane itself is
// blocked here waiting for completion, so queueing through its own FIFO would
// self-deadlock). While waiting, the lane still services a configuration
// barrier: an eventPause arriving now is parked and acknowledged so the
// owner's pauseLanes can complete. Other events received while waiting are
// stashed in order and processed inline before returning, so no admitted
// work is ever dropped; the turn simply extends, bounded by queue depth.
func (l *PeerDatapath) receiveControl(wire core.Packet, ep conn.Endpoint, receipts *receiptChunk) bool {
	data := slices.Clone(wire.Bytes())
	cmd := liveCommand{done: make(chan error, 1), apply: func() error {
		out := core.Packet{Buffer: make([]byte, packet.GeneveFixedHeaderLength+core.MessageHybridInitiationSize), Offset: packet.GeneveFixedHeaderLength}
		l.control(core.Packet{Buffer: data, Size: len(data)}, ep, out)
		return nil
	}}
	var stash []laneEvent
	defer func() {
		// Events received while waiting were admitted; process them inline
		// before returning so no reader batch is ever dropped. The turn
		// extends, bounded by the event queue depth. On shutdown the
		// accumulator can no longer hand off; release storage and leave.
		for _, ev := range stash {
			if ev.kind == eventWork {
				l.inboundBatch([]*datapathBuffer{ev.work}, receipts)
				l.d.release(ev.work)
			}
		}
	}()
	for {
		select {
		case l.commands <- cmd:
		case ev := <-l.rxEvents:
			if ev.kind == eventPause {
				if !l.park(ev.pause) {
					return false
				}
				continue
			}
			stash = append(stash, ev)
		case <-l.d.ctx.Done():
			return false
		}
		break
	}
	for {
		select {
		case <-cmd.done:
			return true
		case ev := <-l.rxEvents:
			if ev.kind == eventPause {
				if !l.park(ev.pause) {
					return false
				}
				continue
			}
			stash = append(stash, ev)
		case <-l.d.ctx.Done():
			return false
		}
	}
}
