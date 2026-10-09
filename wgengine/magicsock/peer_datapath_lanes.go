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
	for _, lane := range []chan livePause{l.txPause, l.rxPause} {
		select {
		case lane <- p:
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
func (l *PeerDatapath) receipt(p *livePeer, a core.TransportActivity) bool {
	if !a.Valid() {
		return true
	}
	select {
	case l.receipts <- liveReceipt{p, a}:
		return true
	case <-l.d.ctx.Done():
		return false
	}
}
func (l *PeerDatapath) applyReceipts(first liveReceipt) {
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
	add(first)
collect:
	for range 31 {
		select {
		case r := <-l.receipts:
			add(r)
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
	select {
	case l.txWake <- struct{}{}:
	default:
	}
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
func (l *PeerDatapath) sendPriority(p *livePeer) {
	if !p.sendReady.Load() {
		return
	}
	if v := p.priorityPacket.Swap(nil); v != nil {
		l.send(p, []core.Packet{*v})
	}
}
func (l *PeerDatapath) flushPending(p *livePeer) {
	if p.retired.Load() || p.handle.IsRetired() {
		p.pending = nil
		p.pendingBytes = 0
		return
	}
	if !p.sendReady.Load() {
		return
	}
	l.sendPriority(p)
	if len(p.pending) == 0 {
		return
	}
	n := l.send(p, p.pending)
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
	for {
		// Control barriers are preferred over new packet work, but never interrupt
		// an in-flight vector or borrowed synchronous write.
		select {
		case p := <-l.txPause:
			if !l.park(p) {
				return
			}
			continue
		default:
		}
		select {
		case <-l.d.ctx.Done():
			return
		case p := <-l.txPause:
			if !l.park(p) {
				return
			}
		case <-l.txWake:
			for _, p := range l.directory.Load().byKey {
				if p.readyQueued.Swap(false) {
					l.flushPending(p)
				}
			}
		case ready := <-l.coldReady:
			if ready.peer.retired.Load() {
				continue
			}
			l.queuePlain(ready.peer, ready.packets)
			l.flushPending(ready.peer)
		case b := <-l.d.txJobs:
			// Batch currently-ready reader batches. No fixed coalescing delay is
			// applied: measured multi-flow TCP loads respond to ingress queue
			// depth, not to added executor latency, and any fixed delay sets a
			// per-exchange latency floor that amplifies spurious RACK
			// retransmissions under ACK-clocked loads. See peerguard-performance
			// notes in the topic workspace before changing this.
			var ready [datapathLaneBatch]*datapathBuffer
			ready[0] = b
			n := 1
			for n < len(ready) {
				select {
				case ready[n] = <-l.d.txJobs:
					n++
				default:
					goto txFlush
				}
			}
		txFlush:
			l.outboundBatch(ready[:n])
			for _, job := range ready[:n] {
				l.d.release(job)
			}
			clear(ready[:])
		}
	}
}
func (l *PeerDatapath) rxLoop() {
	defer close(l.rxDone)
	for {
		select {
		case p := <-l.rxPause:
			if !l.park(p) {
				return
			}
			continue
		default:
		}
		select {
		case <-l.d.ctx.Done():
			return
		case p := <-l.rxPause:
			if !l.park(p) {
				return
			}
		case b := <-l.d.rxJobs:
			// Batch only currently-ready reader batches. RX coalescing is
			// deliberately NOT applied: delayed inbound delivery amplifies
			// ACK-clocking latency and spurious RACK retransmits under
			// many-flow loads; the measured slow mode is entered through
			// the TX side and does not require an RX-side wait to escape it.
			var ready [datapathLaneBatch]*datapathBuffer
			ready[0] = b
			n := 1
			for n < len(ready) {
				select {
				case ready[n] = <-l.d.rxJobs:
					n++
				default:
					goto rxFlush
				}
			}
		rxFlush:
			l.inboundBatch(ready[:n])
			for _, job := range ready[:n] {
				l.d.release(job)
			}
			clear(ready[:])
		}
	}
}

// Controls are rare, owned handoffs. Waiting for their application preserves
// receive control/data ordering. The waiting lane can still acknowledge a
// configuration barrier, and does not hold borrowed input in the command.
func (l *PeerDatapath) receiveControl(wire core.Packet, ep conn.Endpoint) bool {
	data := slices.Clone(wire.Bytes())
	done := make(chan error, 1)
	cmd := liveCommand{done: done, apply: func() error {
		out := core.Packet{Buffer: make([]byte, packet.GeneveFixedHeaderLength+core.MessageInitiationSize), Offset: packet.GeneveFixedHeaderLength}
		l.control(core.Packet{Buffer: data, Size: len(data)}, ep, out)
		return nil
	}}
	for {
		select {
		case l.commands <- cmd:
			goto wait
		case pause := <-l.rxPause:
			if !l.park(pause) {
				return false
			}
		case <-l.d.ctx.Done():
			return false
		}
	}
wait:
	for {
		select {
		case <-done:
			return true
		case pause := <-l.rxPause:
			if !l.park(pause) {
				return false
			}
		case <-l.d.ctx.Done():
			return false
		}
	}
}
