// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	core "github.com/tailscale/wireguard-go/peer"
	"go4.org/mem"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/types/key"
)

// PeerDatapathStatus is an owned snapshot, never a reference to mutable crypto state.
type PeerDatapathStatus struct {
	Key               key.NodePublic
	TxBytes, RxBytes  uint64
	LastHandshake     time.Time
	HandshakeAttempts uint32
}

// PeerDatapathSessionState is the session lifecycle phase for the engine bridge.
type PeerDatapathSessionState uint8

const (
	PeerStateNone PeerDatapathSessionState = iota
	PeerStateHandshake
	PeerStateEstablished
	PeerStateExpired
)

// PeerDatapathState describes confirmed session state for the engine bridge.
type PeerDatapathState struct {
	State  PeerDatapathSessionState
	Hybrid bool
}

// PeerDatapath is the single peer-backed engine implementation. Shared TX and
// RX executors use independent transport lanes and borrowed I/O slabs; each
// executor turn combines up to datapathLaneBatch currently-ready reader
// batches into wider crypto vectors. A shared control owner handles handshakes,
// scheduling, topology and reliable activity reconciliation. Configuration
// barriers park both directions past crypto and synchronous writes before
// changing policy or retiring a lifetime.
//
// Only authorized traffic activates crypto; configured peers own no worker or
// packet queue. No execution resource is allocated per configured peer. Reader
// and ready-batch storage is node-wide and bounded. Bind/endpoint locks and
// destination callbacks remain migration seams; maintenance scans active cores.
// Admission/load budgets and native-TUN/many-peer scaling remain experimental.
type PeerDatapath struct {
	d                  *peerIO // I/O, cancellation, bounded slab pools and transport bridge only.
	commands           chan liveCommand
	wait               chan struct{}
	identity           core.LocalIdentity
	epoch              uint64
	peers              map[key.NodePublic]*livePeer
	byCore             map[*core.Peer]*livePeer
	config             func(key.NodePublic) (PeerDatapathPeerConfig, bool)
	destination        atomic.Pointer[func(netip.Addr) (key.NodePublic, bool)]
	state              func(key.NodePublic, PeerDatapathState)
	priority           func(key.NodePublic) []byte
	txScratch          liveTXScratch // TX-only; independent of configured peers.
	rxScratch          liveRXScratch
	wireScratch        [][]byte // TX-only.
	directory          atomic.Pointer[liveDirectory]
	directoryDirty     bool
	txEvents, rxEvents chan laneEvent
	txDone, rxDone     chan struct{}
	receipts           chan receiptChunk
	receiptPeers       []*livePeer // Control-owner scratch.
	activation         chan liveActivation
	sessionWake        chan struct{}
	stats              liveStageStats
}

type livePeer struct {
	p                                             *core.Peer
	handle                                        *PeerHandle
	allowed                                       []netip.Prefix
	update                                        core.Update
	pending                                       []core.Packet
	pendingBytes                                  int
	initiateAt                                    time.Time
	lastReady                                     time.Time
	state                                         PeerDatapathState
	status                                        PeerDatapathStatus
	persistent                                    time.Duration
	hybrid                                        bool
	tr                                            *core.Transport
	retired, sendReady, wantsSession, readyQueued atomic.Bool
	priorityPacket                                atomic.Pointer[core.Packet]
	txBytes, rxBytes                              atomic.Uint64
	activities                                    []core.TransportActivity
}

type liveCommand struct {
	apply func() error
	done  chan error
}

// NewPeerDatapath opens Bind and starts shared I/O. It accepts an unset local
// identity at engine startup; SetPrivateKey enables protocol work afterwards.
// On success it exclusively owns wrapped and Bind, but not Conn.
func NewPeerDatapath(c *Conn, wrapped *tstun.Wrapper) (*PeerDatapath, error) {
	if c == nil || wrapped == nil {
		return nil, errors.New("magicsock: invalid live peer datapath configuration")
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &PeerDatapath{commands: make(chan liveCommand, 32), wait: make(chan struct{}),
		peers: make(map[key.NodePublic]*livePeer), byCore: make(map[*core.Peer]*livePeer),
		txScratch: newLiveTXScratch(), rxScratch: newLiveRXScratch(), wireScratch: make([][]byte, datapathLaneBatch*datapathBatchSize),
		txEvents: make(chan laneEvent, datapathLaneBatch), rxEvents: make(chan laneEvent, 2*datapathLaneBatch), txDone: make(chan struct{}), rxDone: make(chan struct{}),
		receiptPeers: make([]*livePeer, 0, 32), receipts: make(chan receiptChunk, 256), activation: make(chan liveActivation, 8), sessionWake: make(chan struct{}, 1)}
	d := &peerIO{c: c, tun: wrapped, ctx: ctx, cancel: cancel,
		txEvents: l.txEvents, rxEvents: l.rxEvents, errors: make(chan error, 1)}
	l.d = d
	l.publishDirectory()
	l.stats.enabled.Store(stageMetricsEnabled())
	fns, _, err := c.Bind().Open(0)
	if err != nil {
		cancel()
		return nil, err
	}
	d.wg.Go(l.run)
	d.wg.Go(l.txLoop)
	d.wg.Go(l.rxLoop)
	// One reader per TUN queue, including the injected-packet queue: locally
	// originated traffic (netstack, TSMP, subnet replies) arrives only there
	// under the multiqueue wrapper, and per-queue readers keep every kernel
	// queue drained independently of the others.
	for _, q := range wrapped.Queues() {
		q := q
		d.wg.Go(func() { d.readTUN(q) })
	}
	for _, fn := range fns {
		d.wg.Go(func() { d.readWire(fn) })
	}
	go func() { d.wg.Wait(); close(l.wait) }()
	return l, nil
}

func (l *PeerDatapath) Wait() chan struct{}      { return l.wait }
func (l *PeerDatapath) Errors() <-chan error     { return l.d.Errors() }
func (l *PeerDatapath) Stats() PeerDatapathStats { return l.d.Stats() }
func (l *PeerDatapath) Close()                   { l.d.Close(); <-l.wait }

// call is a control-owner rendezvous. Mutating policy/lifetime commands use
// pauseLanes to establish an execution/delivery barrier before acknowledging.
// Commands/callbacks must not reenter this adapter. Cancellation never strands
// an owner waiting to acknowledge a caller that has gone away.
func (l *PeerDatapath) call(fn func() error) error {
	done := make(chan error, 1)
	select {
	case l.commands <- liveCommand{fn, done}:
	case <-l.d.ctx.Done():
		return io.EOF
	}
	select {
	case err := <-done:
		return err
	case <-l.wait:
		// The owner has exited: no accepted closure can still access the
		// caller's borrowed configuration storage after this return.
		return io.EOF
	}
}

// SetPrivateKey installs or disables the local identity without closing TUN.
// The caller must configure Conn's identity before calling this method.
func (l *PeerDatapath) SetPrivateKey(k key.NodePrivate) error {
	return l.call(func() error {
		resume, err := l.pauseLanes()
		if err != nil {
			return err
		}
		defer resume()
		// Retire all indices and pending plaintext before accepting the new
		// identity. No crypto or writer runs concurrently with this barrier.
		for _, p := range l.peers {
			l.remove(p)
		}
		l.identity = core.LocalIdentity{}
		l.d.admission = nil
		if k.IsZero() {
			return nil
		}
		l.epoch++
		id, err := core.NewLocalIdentity(l.epoch, core.NewIdentity(key.NodePrivateAs[core.PrivateKey](k)))
		if err != nil {
			return err
		}
		a, err := core.NewAdmission(id)
		if err != nil {
			return err
		}
		l.identity, l.d.admission = id, a
		return nil
	})
}

func (l *PeerDatapath) SetPeerConfigFunc(fn func(key.NodePublic) (PeerDatapathPeerConfig, bool)) error {
	return l.call(func() error { l.config = fn; return nil })
}
func (l *PeerDatapath) SetDestinationFunc(fn func(netip.Addr) (key.NodePublic, bool)) error {
	return l.call(func() error { l.destination.Store(&fn); return nil })
}
func (l *PeerDatapath) SetStateFunc(fn func(key.NodePublic, PeerDatapathState)) error {
	return l.call(func() error { l.state = fn; return nil })
}
func (l *PeerDatapath) SetPriorityFunc(fn func(key.NodePublic) []byte) error {
	return l.call(func() error { l.priority = fn; return nil })
}
func (l *PeerDatapath) SyncPeer(k key.NodePublic, conf PeerDatapathPeerConfig, exists bool) error {
	return l.SyncPeerLookup(k, func(key.NodePublic) (PeerDatapathPeerConfig, bool) {
		return conf, exists
	})
}

// SyncPeerLookup reconciles an active peer's configuration, invoking lookup
// only when k is currently active. Idle configured peers are not activated and
// do not incur a lookup call.
func (l *PeerDatapath) SyncPeerLookup(k key.NodePublic, lookup func(key.NodePublic) (PeerDatapathPeerConfig, bool)) error {
	if l.directory.Load().byKey[k] == nil {
		return nil
	}
	return l.call(func() error {
		p := l.peers[k]
		if p == nil {
			return nil
		} // Do not activate idle configured peers.
		conf, exists := lookup(k)
		resume, err := l.pauseLanes()
		if err != nil {
			return err
		}
		defer resume()
		if !exists {
			l.remove(p)
			return nil
		}
		h, err := l.d.c.PeerHandle(k)
		if err != nil || h != p.handle {
			l.remove(p)
			return nil
		}
		p.allowed = slices.Clone(conf.AllowedIPs)
		p.update, err = p.p.SetPresharedKey(time.Now(), conf.PresharedKey)
		if err == nil && p.hybrid != conf.Hybrid {
			p.update, err = p.p.SetHybridHandshake(time.Now(), conf.Hybrid)
			if err == nil {
				p.hybrid = conf.Hybrid
			}
		}
		if err == nil && p.persistent != conf.PersistentKeepalive {
			p.update, err = p.p.SetPersistentKeepalive(time.Now(), conf.PersistentKeepalive, core.KeepaliveAfterInterval)
			if err == nil {
				p.persistent = conf.PersistentKeepalive
			}
		}
		return err
	})
}
func (l *PeerDatapath) MarkForHandshake(k key.NodePublic) error {
	return l.call(func() error {
		// Retire a known-dead session; the next demand lazily recreates it.
		// Idle keys remain idle. Pending plaintext is deliberately dropped.
		if p := l.peers[k]; p != nil {
			resume, err := l.pauseLanes()
			if err != nil {
				return err
			}
			defer resume()
			l.remove(p)
		}
		return nil
	})
}

// Rekey explicitly requests an initiation; the shared rate guard still applies.
func (l *PeerDatapath) Rekey(ctx context.Context, k key.NodePublic) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return l.call(func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		p := l.peers[k]
		if p == nil {
			return errors.New("magicsock: unknown peer")
		}
		out := core.Packet{Buffer: make([]byte, packet.GeneveFixedHeaderLength+core.MessageHybridInitiationSize), Offset: packet.GeneveFixedHeaderLength}
		v, u, err := p.p.Initiate(time.Now(), out)
		p.update = u
		if err == nil {
			p.status.HandshakeAttempts++
			l.transition(p, PeerDatapathState{State: PeerStateHandshake})
			l.d.sendControl(p.handle, v)
		}
		return err
	})
}

func (l *PeerDatapath) Status() []PeerDatapathStatus {
	result := make(chan []PeerDatapathStatus, 1)
	if err := l.call(func() error {
		out := make([]PeerDatapathStatus, 0, len(l.peers))
		for _, p := range l.peers {
			status := p.status
			status.TxBytes, status.RxBytes = p.txBytes.Load(), p.rxBytes.Load()
			out = append(out, status)
		}
		result <- out
		return nil
	}); err != nil {
		return nil
	}
	return <-result
}

func (l *PeerDatapath) transition(p *livePeer, state PeerDatapathState) {
	if p.state == state {
		return
	}
	p.state = state
	if l.state != nil {
		l.state(p.handle.NodeKey(), state)
	}
}

// remove requires both lanes parked or stopped.
func (l *PeerDatapath) remove(p *livePeer) {
	p.retired.Store(true)
	p.sendReady.Store(false)
	p.priorityPacket.Store(nil)
	l.directoryDirty = true
	delete(l.peers, p.handle.NodeKey())
	delete(l.byCore, p.p)
	p.p.Close()
	p.pending = nil
	p.pendingBytes = 0
	l.transition(p, PeerDatapathState{State: PeerStateNone})
}
func (l *PeerDatapath) activate(k key.NodePublic, now time.Time) (*livePeer, error) {
	if l.d.admission == nil || l.config == nil {
		return nil, core.ErrNoSession
	}
	if p := l.peers[k]; p != nil {
		if !p.handle.IsRetired() {
			return p, nil
		}
		resume, err := l.pauseLanes()
		if err != nil {
			return nil, err
		}
		l.remove(p)
		resume()
	}
	conf, ok := l.config(k)
	if !ok {
		return nil, core.ErrHandshake
	}
	h, err := l.d.c.PeerHandle(k)
	if err != nil {
		return nil, err
	}
	p, u, err := core.New(now, l.identity, &l.d.indexes, core.PublicKey(k.Raw32()), core.Config{
		PresharedKey: conf.PresharedKey, PaddingMTU: 1280, PersistentKeepalive: conf.PersistentKeepalive, Hybrid: conf.Hybrid,
		HandshakePolicy: core.HandshakePolicy{Rekey: true, Retry: true, Silence: true, EstablishForKeepalive: true}})
	if err != nil {
		return nil, err
	}
	r := &livePeer{p: p, tr: p.Transport(), handle: h, allowed: slices.Clone(conf.AllowedIPs), update: u, status: PeerDatapathStatus{Key: k}, persistent: conf.PersistentKeepalive, hybrid: conf.Hybrid}
	l.peers[k], l.byCore[p] = r, r
	l.directoryDirty = true
	l.publishDirectory()
	return r, nil
}

func (l *PeerDatapath) run() {
	defer func() {
		<-l.txDone
		<-l.rxDone
		for _, p := range l.peers {
			l.remove(p)
		}
		l.publishDirectory()
	}()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	controls := make([]core.Packet, 4)
	for i := range controls {
		controls[i] = core.Packet{Buffer: make([]byte, packet.GeneveFixedHeaderLength+core.MessageHybridInitiationSize), Offset: packet.GeneveFixedHeaderLength}
	}
	var armed time.Time
	for {
		if l.directoryDirty {
			l.publishDirectory()
		}
		var at time.Time
		for _, p := range l.peers {
			for _, deadline := range []time.Time{p.update.Wake.Deadline, p.initiateAt} {
				if !deadline.IsZero() && (at.IsZero() || deadline.Before(at)) {
					at = deadline
				}
			}
		}
		if at != armed {
			timer.Stop()
			if !at.IsZero() {
				timer.Reset(max(time.Until(at), 0))
			}
			armed = at
		}
		var tick <-chan time.Time
		if !at.IsZero() {
			tick = timer.C
		}
		select {
		case <-l.d.ctx.Done():
			return
		case cmd := <-l.commands:
			cmd.done <- cmd.apply()
		case request := <-l.activation:
			p, err := l.activate(request.key, time.Now())
			if err != nil {
				l.d.pendingDrops.Add(uint64(len(request.packets)))
				continue
			}
			l.d.nbsend(l.txEvents, laneEvent{kind: eventCold, cold: liveColdReady{p, request.packets}})
		case <-l.sessionWake:
			for _, p := range l.peers {
				if !p.wantsSession.Load() {
					continue
				}
				if p.p.HasSession(time.Now()) {
					l.established(p, time.Now())
					continue
				}
				if !p.update.Handshake.Pending && p.initiateAt.IsZero() {
					l.initiate(p, time.Now(), controls[0])
				}
			}
		case receipt := <-l.receipts:
			l.applyReceipts(receipt)
		case <-tick:
			armed = time.Time{}
			now := time.Now()
			for _, p := range l.peers {
				if p.handle.IsRetired() {
					resume, err := l.pauseLanes()
					if err != nil {
						return
					}
					l.remove(p)
					resume()
					continue
				}
				if !p.initiateAt.IsZero() && !now.Before(p.initiateAt) {
					l.initiate(p, now, controls[0])
				}
				if !p.update.Wake.Earliest.IsZero() && !now.Before(p.update.Wake.Earliest) {
					for i := range controls {
						controls[i].Offset = packet.GeneveFixedHeaderLength
						controls[i].Size = 0
					}
					r, err := p.p.HandleWake(now, controls)
					p.update = r.Update
					for _, v := range controls[:r.N] {
						l.d.sendControl(p.handle, v)
						if typ, _, _ := core.ParseHeader(v.Bytes()); typ == core.MessageInitiationType {
							p.status.HandshakeAttempts++
							l.transition(p, PeerDatapathState{State: PeerStateHandshake})
						}
					}
					if err != nil && !errors.Is(err, core.ErrNoSession) && !errors.Is(err, core.ErrExhausted) {
						l.d.fail(err)
						return
					}
				}
				l.established(p, time.Now())
			}
		}
	}
}

func (l *PeerDatapath) initiate(p *livePeer, now time.Time, out core.Packet) {
	out.Size = 0
	v, u, err := p.p.Initiate(now, out)
	p.update = u
	if errors.Is(err, core.ErrRateLimited) {
		p.initiateAt = u.Handshake.InitiateAt
		return
	}
	p.initiateAt = time.Time{}
	if err != nil {
		return
	}
	p.status.HandshakeAttempts++
	l.transition(p, PeerDatapathState{State: PeerStateHandshake})
	l.d.sendControl(p.handle, v)
}

// send consumes only the committed prefix. Socket failure cannot undo nonce
// reservations; it never causes generated ciphertext to be re-encrypted.
// Receipts accumulate on the TX lane's per-turn chunk: one handoff chansend
// per executor turn, not one per crypto vector.
func (l *PeerDatapath) send(p *livePeer, packets []core.Packet, receipts *receiptChunk) int {
	if p.retired.Load() || p.handle.IsRetired() {
		return len(packets)
	}
	if !p.sendReady.Load() {
		l.requestSession(p)
		return 0
	}
	r, err := p.tr.Send(time.Now(), packets)
	if r.N > 0 {
		wire := l.wireScratch[:r.N]
		defer clear(wire)
		for i, v := range packets[:r.N] {
			wire[i] = v.Buffer[v.Offset-packet.GeneveFixedHeaderLength : v.Offset+v.Size]
			p.txBytes.Add(uint64(v.Size))
		}
		for at := 0; at < len(wire); at += datapathBatchSize {
			if e := l.d.c.SendToPeer(p.handle, wire[at:min(at+datapathBatchSize, len(wire))], packet.GeneveFixedHeaderLength); e != nil {
				l.d.sendFailed()
			}
		}
	}
	if !receipts.add(l, p, r.Activity) {
		return r.N
	}
	if errors.Is(err, core.ErrNoSession) || errors.Is(err, core.ErrExhausted) {
		p.sendReady.Store(false)
		l.requestSession(p)
	} else if err != nil {
		l.d.fail(err)
	}
	return r.N
}

func (l *PeerDatapath) outbound(b *datapathBuffer, control core.Packet) {
	var receipts receiptChunk
	defer receipts.flush(l)
	l.outboundBatch([]*datapathBuffer{b}, &receipts)
}

func (l *PeerDatapath) outboundBatch(batches []*datapathBuffer, receipts *receiptChunk) {
	// Group descriptors, not payload copies. Groups are bounded by the input
	// vector, never by the number of configured tailnet peers.
	s := &l.txScratch
	defer s.reset()
	directory := l.directory.Load()
	destination := l.destination.Load()
	var cold map[key.NodePublic][]core.Packet
	for _, b := range batches {
		for _, meta := range b.tunPackets[:b.n] {
			_, dst, _, ok := datapathIP(b.slab[meta.Offset : meta.Offset+meta.Size])
			if !ok || destination == nil || *destination == nil {
				continue
			}
			k, ok := (*destination)(dst)
			if !ok {
				continue
			}
			p := directory.byKey[k]
			if p == nil {
				if cold == nil {
					cold = make(map[key.NodePublic][]core.Packet)
				}
				start := meta.Offset - core.TransportHeaderSize - packet.GeneveFixedHeaderLength
				end := min(len(b.slab), meta.Offset+meta.Size+31)
				cold[k] = append(cold[k], core.Packet{Buffer: b.slab[start:end:end], Offset: meta.Offset - start, Size: meta.Size})
				continue
			}
			if p.retired.Load() || p.handle.IsRetired() {
				continue
			}
			group, found := s.groups[p]
			if !found {
				group = len(s.peers)
				s.groups[p] = group
				s.peers = append(s.peers, p)
			}
			start := meta.Offset - core.TransportHeaderSize - packet.GeneveFixedHeaderLength
			end := min(len(b.slab), meta.Offset+meta.Size+31)
			s.entries = append(s.entries, liveTXEntry{group: group, packet: core.Packet{Buffer: b.slab[start:end:end], Offset: meta.Offset - start, Size: meta.Size}})
			s.counts[group]++
		}
	}
	// Partition into a single reusable descriptor array, preserving order
	// within every peer. Payload bytes stay in their original borrowed slab.
	at := 0
	for group := range s.peers {
		s.starts[group], s.next[group] = at, at
		at += s.counts[group]
	}
	for _, entry := range s.entries {
		s.packets[s.next[entry.group]] = entry.packet
		s.next[entry.group]++
	}
	for key, packets := range cold {
		request := liveActivation{key, copyLivePlain(packets)}
		select {
		case l.activation <- request:
		default:
			l.d.pendingDrops.Add(uint64(len(packets)))
		}
	}
	for group, p := range s.peers {
		l.flushPending(p, receipts)
		l.sendPriority(p, receipts)
		packets := s.packets[s.starts[group]:s.next[group]]
		n := l.send(p, packets, receipts)
		if n < len(packets) {
			l.queuePlain(p, copyLivePlain(packets[n:]))
		}
	}
}

func (l *PeerDatapath) established(p *livePeer, now time.Time) {
	if !p.p.HasSession(now) {
		p.sendReady.Store(false)
		if p.state.State == PeerStateEstablished {
			l.transition(p, PeerDatapathState{State: PeerStateExpired})
		}
		return
	}
	last := p.p.LastHandshake()
	notify := last != p.lastReady || p.wantsSession.Load()
	if last != p.lastReady {
		p.lastReady, p.status.LastHandshake = last, last
		p.status.HandshakeAttempts = 0
		p.initiateAt = time.Time{}
		l.transition(p, PeerDatapathState{State: PeerStateEstablished, Hybrid: p.p.HasHybridSession(now)})
		if l.priority != nil {
			msg := l.priority(p.handle.NodeKey())
			if len(msg) > 0 && len(msg) <= 512 {
				v := &core.Packet{Buffer: make([]byte, 24+len(msg)+31), Offset: 24, Size: len(msg)}
				copy(v.Buffer[v.Offset:], msg)
				p.priorityPacket.Store(v)
			}
		}
	}
	p.wantsSession.Store(false)
	p.sendReady.Store(true)
	if notify {
		l.notifyReady(p)
	}
}

func (l *PeerDatapath) inbound(b *datapathBuffer, out core.Packet) {
	var receipts receiptChunk
	defer receipts.flush(l)
	l.inboundBatch([]*datapathBuffer{b}, &receipts)
}

func (l *PeerDatapath) inboundBatch(batches []*datapathBuffer, receipts *receiptChunk) {
	// Preserve control/data arrival order. Batch contiguous transport runs for
	// one peer; delivery across peers remains under the same revocation owner.
	s := &l.rxScratch
	defer s.reset()
	for _, b := range batches {
		for _, meta := range b.wirePackets[:b.n] {
			if meta.Size > 0 {
				s.incoming = append(s.incoming, liveRXEntry{core.Packet{Buffer: b.slab, Offset: meta.Offset, Size: meta.Size}, meta.Endpoint})
			}
		}
	}
	for i := 0; i < len(s.incoming); {
		entry := s.incoming[i]
		i++
		v := entry.packet
		typ, index, err := core.ParseHeader(v.Bytes())
		if err != nil {
			continue
		}
		if typ != core.MessageTransportType {
			if !l.flushRXWrites(s) {
				return
			}
			if !l.receiveControl(v, entry.endpoint, receipts) {
				return
			}
			continue
		}
		wp, ok := l.d.indexes.Lookup(index)
		if !ok {
			continue
		}
		p := l.directory.Load().byCore[wp]
		if p == nil {
			continue
		}
		if p.retired.Load() || p.handle.IsRetired() {
			continue
		}
		packets := append(s.packets[:0], v)
		endpoints := append(s.endpoints[:0], entry.endpoint)
		for i < len(s.incoming) {
			next := s.incoming[i]
			t, ix, e := core.ParseHeader(next.packet.Bytes())
			if e != nil || t != core.MessageTransportType {
				break
			}
			corePeer, ok := l.d.indexes.Lookup(ix)
			if !ok || corePeer != wp {
				break
			}
			packets = append(packets, next.packet)
			endpoints = append(endpoints, next.endpoint)
			i++
		}
		s.packets, s.endpoints = packets, endpoints
		s.resultUsed = max(s.resultUsed, len(packets))
		results := s.results
		r, err := p.tr.Receive(time.Now(), packets, results)
		if err != nil {
			l.d.fail(err)
			return
		}
		writes := s.writes
		for j, rr := range results[:r.N] {
			if rr.Disposition == core.Dropped {
				continue
			}
			p.rxBytes.Add(uint64(packets[j].Size))
			if aware, ok := endpoints[j].(conn.PeerAwareEndpoint); ok {
				aware.FromPeer(p.handle.NodeKey().Raw32())
			}
			if rr.Disposition != core.Data {
				continue
			}
			src, _, n, ok := datapathIP(rr.Packet.Bytes())
			if !ok || !datapathSourceAllowed(src, p.allowed) {
				l.d.sourceDrops.Add(1)
				continue
			}
			v := rr.Packet
			writes = append(writes, v.Buffer[v.Offset-tstun.WritePacketStartOffset:v.Offset+n:v.Offset+n])
		}
		s.writes = writes

		if !receipts.add(l, p, r.Activity) {
			return
		}
		s.clearTransport()
	}
	l.flushRXWrites(s)
}

func (l *PeerDatapath) flushRXWrites(s *liveRXScratch) bool {
	defer func() { clear(s.writes); s.writes = s.writes[:0] }()
	for at := 0; at < len(s.writes); at += datapathBatchSize {
		_, err := l.d.tun.Write(s.writes[at:min(at+datapathBatchSize, len(s.writes))], tstun.WritePacketStartOffset)
		if err != nil && l.d.ctx.Err() == nil {
			l.d.fail(err)
			return false
		}
	}
	return true
}

func (l *PeerDatapath) control(wire core.Packet, ep conn.Endpoint, out core.Packet) {
	if l.d.admission == nil {
		return
	}
	now := time.Now()
	typ, index, err := core.ParseHeader(wire.Bytes())
	if err != nil {
		return
	}
	var p *livePeer
	var v core.Packet
	out.Size = 0
	switch typ {
	case core.MessageInitiationType:
		a, e := l.d.admission.Admit(now, wire.Bytes(), nil, false, nil)
		if e != nil {
			return
		}
		prepared, e := core.PrepareInitiation(a)
		if e != nil {
			return
		}
		remote := prepared.RemoteStatic()
		p, e = l.activate(key.NodePublicFromRaw32(mem.B(remote[:])), now)
		if e != nil {
			return
		}
		v, p.update, err = p.p.HandleInitiation(now, prepared, out)
	case core.MessageResponseType, core.MessageCookieReplyType:
		wp, ok := l.d.indexes.Lookup(index)
		if !ok {
			return
		}
		p = l.byCore[wp]
		if p == nil {
			return
		}
		if p.retired.Load() || p.handle.IsRetired() {
			resume, e := l.pauseLanes()
			if e != nil {
				return
			}
			l.remove(p)
			resume()
			return
		}
		if typ == core.MessageCookieReplyType {
			p.update, err = p.p.ConsumeCookie(now, wire.Bytes())
		} else {
			a, e := l.d.admission.Admit(now, wire.Bytes(), nil, false, nil)
			if e != nil {
				return
			}
			v, p.update, err = p.p.HandleResponse(now, a, out)
		}
	default:
		return
	}
	if err != nil {
		return
	}
	// A cookie reply is admission feedback, not proof of the remote peer's
	// private key. Never use it to authorize an endpoint association.
	if typ == core.MessageCookieReplyType {
		return
	}
	if v.Size == 0 {
		return
	}
	if aware, ok := ep.(conn.PeerAwareEndpoint); ok {
		aware.FromPeer(p.handle.NodeKey().Raw32())
	}
	l.d.sendControl(p.handle, v)
	if !p.p.HasSession(now) {
		l.transition(p, PeerDatapathState{State: PeerStateHandshake})
	}
	l.established(p, time.Now())
}
