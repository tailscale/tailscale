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
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	core "github.com/tailscale/wireguard-go/peer"
	"go4.org/mem"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/tstime/mono"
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
	d            *peerIO // I/O, cancellation, bounded slab pools and transport bridge only.
	commands     chan liveCommand
	wait         chan struct{}
	identity     core.LocalIdentity
	epoch        uint64
	peers        map[key.NodePublic]*livePeer
	byCore       map[*core.Peer]*livePeer
	dir          *liveDirectory // Incremental sharded lookup table for active peers.
	config       func(key.NodePublic) (PeerDatapathPeerConfig, bool)
	destination  atomic.Pointer[func(netip.Addr) (key.NodePublic, bool)]
	state        func(key.NodePublic, PeerDatapathState)
	priority     func(key.NodePublic) []byte
	rxScratch    liveRXScratch // Seed-socket RX lane only.
	rxEvents     chan laneEvent
	rxDone       chan struct{}
	receipts     chan receiptChunk
	receiptPeers []*livePeer // Control-owner scratch.
	activation   chan liveActivation
	sessionWake  chan struct{}
	stats        liveStageStats
	idleTimeout  atomic.Int64 // nanoseconds; <= 0 uses defaultPeerSocketIdleTimeout
	handshakeCfg PeerHandshakeConfig
}

type livePeer struct {
	p                     *core.Peer
	handle                *PeerHandle
	allowed               atomic.Pointer[[]netip.Prefix]
	update                core.Update
	pending               []core.Packet
	pendingBytes          int
	handshakePolicy       PeerHandshakeState
	lastReady             time.Time
	state                 PeerDatapathState
	status                PeerDatapathStatus
	persistent            time.Duration
	hybrid                bool
	tr                    *core.Transport
	retired               atomic.Bool
	sendReady             atomic.Bool
	wantsSession          atomic.Bool
	demandPending         atomic.Bool
	confirmedUnresponsive atomic.Bool
	nextWakeNano          atomic.Int64
	invokingPacket        atomic.Pointer[[]byte]
	readyQueued           atomic.Bool
	priorityPacket        atomic.Pointer[core.Packet]
	txBytes, rxBytes atomic.Uint64
	lastActivityNano atomic.Int64
	activities       []core.TransportActivity

	// Demand-driven per-peer TX worker state.
	txQueue         chan txWorkItem
	txQueuedPackets atomic.Int32
	txQueuedSlabs   atomic.Int32
	txStartMu       sync.Mutex
	txDone    chan struct{}
	txRunning atomic.Bool
	stopCh    chan struct{}
	stopOnce  sync.Once

	// Per-peer RX serialization between seed rxLoop and connected socket RX.
	rxMu                sync.Mutex
	rxReceipts          receiptChunk
	rxReceiptsLastFlush time.Time

	// Optional per-peer connected UDP socket state.
	sockMu      sync.Mutex
	sock        connectedPeerSocket
	sockClosed  *atomic.Bool
	connRXDone  chan struct{}
	sockState   PeerSocketState
	sockRecvErr atomic.Bool
}

type liveCommand struct {
	apply func() error
	done  chan error
}

func (l *PeerDatapath) getIdleTimeout() time.Duration {
	if ns := l.idleTimeout.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return defaultPeerSocketIdleTimeout
}

// setIdleTimeout overrides the idle retirement duration for connected peer
// sockets and TX workers. Intended for unit tests.
func (l *PeerDatapath) setIdleTimeout(d time.Duration) {
	l.idleTimeout.Store(int64(d))
}

// setHandshakeConfig overrides the demand-driven handshake retry and ICMP
// unreachable policy parameters. Intended for unit tests.
func (l *PeerDatapath) setHandshakeConfig(cfg PeerHandshakeConfig) error {
	return l.call(func() error {
		l.handshakeCfg = cfg
		return nil
	})
}

// peerConnectedRemote returns the remote AddrPort of k's active connected UDP
// socket, if one is currently open. Intended for unit tests.
func (l *PeerDatapath) peerConnectedRemote(k key.NodePublic) (netip.AddrPort, bool) {
	p := l.dir.lookupKey(k)
	if p == nil {
		return netip.AddrPort{}, false
	}
	p.sockMu.Lock()
	defer p.sockMu.Unlock()
	if p.sock == nil {
		return netip.AddrPort{}, false
	}
	return p.sock.RemoteAddr(), true
}

// peerTXWorkerRunning reports whether k currently has a live TX worker.
// Intended for unit tests.
func (l *PeerDatapath) peerTXWorkerRunning(k key.NodePublic) bool {
	p := l.dir.lookupKey(k)
	if p == nil {
		return false
	}
	return p.txRunning.Load()
}

// NewPeerDatapath opens Bind and starts shared I/O. It accepts an unset local
// identity at engine startup; SetPrivateKey enables protocol work afterwards.
// On success it exclusively owns wrapped and Bind, but not Conn.
func NewPeerDatapath(c *Conn, wrapped *tstun.Wrapper) (*PeerDatapath, error) {
	if c == nil || wrapped == nil {
		return nil, errors.New("magicsock: invalid live peer datapath configuration")
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &PeerDatapath{
		commands:     make(chan liveCommand, 32),
		wait:         make(chan struct{}),
		peers:        make(map[key.NodePublic]*livePeer),
		byCore:       make(map[*core.Peer]*livePeer),
		dir:          newLiveDirectory(),
		rxScratch:    newLiveRXScratch(),
		rxEvents:     make(chan laneEvent, 2*datapathLaneBatch),
		rxDone:       make(chan struct{}),
		receiptPeers: make([]*livePeer, 0, 32),
		receipts:     make(chan receiptChunk, 256),
		activation:   make(chan liveActivation, 32),
		sessionWake:  make(chan struct{}, 1),
	}
	d := &peerIO{
		c:           c,
		tun:         wrapped,
		ctx:         ctx,
		cancel:      cancel,
		rxEvents:    l.rxEvents,
		slabFree:    make(chan *datapathSlab, slabFreelistCap()),
		txSmallFree: make(chan *txSmallBuffer, txSmallFreelistCap()),
		errors:      make(chan error, 1),
	}
	l.d = d
	l.stats.enabled.Store(stageMetricsEnabled())
	fns, _, err := c.Bind().Open(0)
	if err != nil {
		cancel()
		return nil, err
	}
	d.wg.Go(l.run)
	d.wg.Go(l.rxLoop)
	// One reader per TUN queue, including the injected-packet queue: locally
	// originated traffic (netstack, TSMP, subnet replies) arrives only there
	// under the multiqueue wrapper, and per-queue readers keep every kernel
	// queue drained independently of the others.
	for _, q := range wrapped.Queues() {
		q := q
		d.wg.Go(func() { d.readTUN(l, q) })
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
		// Retire all active peers, their workers/sockets, and indices before
		// installing the new identity.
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

// SyncPeerLookup reconciles an active peer's configuration incrementally,
// invoking lookup only when k is currently active. Idle configured peers are
// not activated, do not incur a lookup call, and updating one peer never pauses
// other active peers.
func (l *PeerDatapath) SyncPeerLookup(k key.NodePublic, lookup func(key.NodePublic) (PeerDatapathPeerConfig, bool)) error {
	if l.dir.lookupKey(k) == nil {
		return nil
	}
	return l.call(func() error {
		p := l.peers[k]
		if p == nil {
			return nil
		} // Do not activate idle configured peers.
		conf, exists := lookup(k)
		if !exists {
			l.remove(p)
			return nil
		}
		h, err := l.d.c.PeerHandle(k)
		if err != nil || h != p.handle {
			l.remove(p)
			return nil
		}
		allowed := slices.Clone(conf.AllowedIPs)
		p.allowed.Store(&allowed)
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
	if l.dir.lookupKey(k) == nil {
		return nil
	}
	return l.call(func() error {
		// Retire a known-dead session; the next demand lazily recreates it.
		// Idle keys remain idle. Pending plaintext is deliberately dropped.
		if p := l.peers[k]; p != nil {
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
		now := time.Now()
		v, u, err := p.p.Initiate(now, out)
		p.update = u
		if err == nil {
			p.handshakePolicy.RecordInitiation(now, l.handshakeCfg)
			p.nextWakeNano.Store(p.handshakePolicy.NextDemandCheckAt(now, l.handshakeCfg).UnixNano())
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

// remove retires one peer incrementally: stops only p's TX worker and
// connected socket RX goroutine and drains in-flight RX without pausing other
// active peers.
func (l *PeerDatapath) remove(p *livePeer) {
	p.retired.Store(true)
	p.sendReady.Store(false)
	p.demandPending.Store(false)
	p.confirmedUnresponsive.Store(false)
	p.invokingPacket.Store(nil)
	p.priorityPacket.Store(nil)
	l.dir.remove(p.handle.NodeKey(), p)
	delete(l.peers, p.handle.NodeKey())
	delete(l.byCore, p.p)
	p.stopAndWait(l)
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
		l.remove(p)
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
		HandshakePolicy: core.HandshakePolicy{Rekey: true, Retry: false, Silence: true, EstablishForKeepalive: true}})
	if err != nil {
		return nil, err
	}
	r := &livePeer{
		p:          p,
		tr:         p.Transport(),
		handle:     h,
		update:     u,
		status:     PeerDatapathStatus{Key: k},
		persistent: conf.PersistentKeepalive,
		hybrid:     conf.Hybrid,
		txQueue:    make(chan txWorkItem, peerTXQueueDepth),
		stopCh:     make(chan struct{}),
	}
	allowed := slices.Clone(conf.AllowedIPs)
	r.allowed.Store(&allowed)
	r.lastActivityNano.Store(now.UnixNano())
	l.peers[k], l.byCore[p] = r, r
	l.dir.add(k, r)
	return r, nil
}

func (l *PeerDatapath) run() {
	defer func() {
		<-l.rxDone
		for _, p := range l.peers {
			l.remove(p)
		}
	}()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	controls := make([]core.Packet, 4)
	for i := range controls {
		controls[i] = core.Packet{Buffer: make([]byte, packet.GeneveFixedHeaderLength+core.MessageHybridInitiationSize), Offset: packet.GeneveFixedHeaderLength}
	}
	var armed time.Time
	for {
		var at time.Time
		for _, p := range l.peers {
			if deadline := p.update.Wake.Deadline; !deadline.IsZero() && (at.IsZero() || deadline.Before(at)) {
				at = deadline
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
				l.d.dropPending(uint64(len(request.packets)))
				continue
			}
			p.enqueueTX(l, txWorkItem{kind: txWorkOwned, packets: request.packets})
		case <-l.sessionWake:
			now := time.Now()
			monoNow := mono.Now()
			for _, p := range l.peers {
				if !p.demandPending.Swap(false) {
					continue
				}
				if p.handle.IsRetired() {
					l.remove(p)
					continue
				}
				if p.p.HasSession(now) {
					l.established(p, now)
					continue
				}
				ev := p.handle.ep.reachabilityEvidence(monoNow)
				dec := p.handshakePolicy.OnHostTraffic(now, false, ev, l.handshakeCfg)
				p.confirmedUnresponsive.Store(dec.ConfirmedUnresponsive)
				p.nextWakeNano.Store(p.handshakePolicy.NextDemandCheckAt(now, l.handshakeCfg).UnixNano())
				if dec.Initiate {
					l.initiate(p, now, controls[0], dec.IsRetry)
				}
				if dec.SendICMPUnreachable {
					if rawPtr := p.invokingPacket.Swap(nil); rawPtr != nil {
						if icmpPkt := synthesizePeerICMPUnreachable(*rawPtr); len(icmpPkt) > 0 {
							if err := l.d.tun.InjectInboundCopy(icmpPkt); err == nil {
								metricPeerGuardICMPUnreachableTx.Add(1)
							}
						}
					}
				}
			}
		case receipt := <-l.receipts:
			l.applyReceipts(receipt)
		case <-tick:
			armed = time.Time{}
			now := time.Now()
			for _, p := range l.peers {
				if p.handle.IsRetired() {
					l.remove(p)
					continue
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
							p.handshakePolicy.RecordInitiation(now, l.handshakeCfg)
							p.nextWakeNano.Store(p.handshakePolicy.NextDemandCheckAt(now, l.handshakeCfg).UnixNano())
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

func (l *PeerDatapath) initiate(p *livePeer, now time.Time, out core.Packet, retry bool) {
	out.Size = 0
	var (
		v   core.Packet
		u   core.Update
		err error
	)
	if retry {
		v, u, err = p.p.RetryInitiation(now, out)
	} else {
		v, u, err = p.p.Initiate(now, out)
	}
	p.update = u
	if errors.Is(err, core.ErrRateLimited) {
		p.handshakePolicy.OnInitiateRateLimited(u.Handshake.InitiateAt)
		p.nextWakeNano.Store(p.handshakePolicy.NextDemandCheckAt(now, l.handshakeCfg).UnixNano())
		return
	}
	if err != nil {
		return
	}
	p.status.HandshakeAttempts++
	l.transition(p, PeerDatapathState{State: PeerStateHandshake})
	l.d.sendControl(p.handle, v)
}

func (l *PeerDatapath) established(p *livePeer, now time.Time) {
	if !p.p.HasSession(now) {
		p.sendReady.Store(false)
		if p.state.State == PeerStateEstablished {
			l.transition(p, PeerDatapathState{State: PeerStateExpired})
		}
		return
	}
	p.handshakePolicy.OnLiveness()
	p.confirmedUnresponsive.Store(false)
	p.nextWakeNano.Store(0)
	p.invokingPacket.Store(nil)
	last := p.p.LastHandshake()
	notify := last != p.lastReady || p.wantsSession.Load()
	if last != p.lastReady {
		p.lastReady, p.status.LastHandshake = last, last
		p.status.HandshakeAttempts = 0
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
	l.inboundBatch([]*datapathBuffer{b}, &receipts, nil)
}

func (l *PeerDatapath) inboundBatch(batches []*datapathBuffer, receipts *receiptChunk, outWrites *[][]byte) {
	// Seed-socket RX: preserve control/data arrival order. Batch contiguous
	// transport runs for one peer; p.rxMu serializes p.tr.Receive with any
	// concurrent per-peer connected socket RX during roaming or rotation.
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
		p := l.dir.lookupCore(wp)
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

		now := time.Now()
		p.lastActivityNano.Store(now.UnixNano())
		p.rxMu.Lock()
		if p.retired.Load() || p.handle.IsRetired() {
			p.rxMu.Unlock()
			s.clearTransport()
			continue
		}
		r, err := p.tr.Receive(now, packets, results)
		if err != nil {
			p.rxMu.Unlock()
			l.d.fail(err)
			return
		}
		okReceipt := p.rxReceipts.add(l, p, r.Activity) && p.rxReceipts.flush(l)
		if okReceipt {
			p.rxReceiptsLastFlush = now
		}
		p.rxMu.Unlock()
		if !okReceipt {
			return
		}

		allowedPtr := p.allowed.Load()
		var allowed []netip.Prefix
		if allowedPtr != nil {
			allowed = *allowedPtr
		}
		writes := s.writes
		var deliveredRxBytes uint64
		for j, rr := range results[:r.N] {
			if rr.Disposition == core.Dropped {
				continue
			}
			deliveredRxBytes += uint64(packets[j].Size)
			if aware, ok := endpoints[j].(conn.PeerAwareEndpoint); ok {
				aware.FromPeer(p.handle.NodeKey().Raw32())
			}
			if rr.Disposition != core.Data {
				continue
			}
			src, _, n, ok := datapathIP(rr.Packet.Bytes())
			if !ok || !datapathSourceAllowed(src, allowed) {
				l.d.dropSource()
				continue
			}
			v := rr.Packet
			writes = append(writes, v.Buffer[v.Offset-tstun.WritePacketStartOffset:v.Offset+n:v.Offset+n])
		}
		if deliveredRxBytes > 0 {
			p.rxBytes.Add(deliveredRxBytes)
		}
		s.writes = writes
		s.clearTransport()
	}
	if outWrites != nil {
		*outWrites = append((*outWrites)[:0], s.writes...)
	} else {
		l.flushRXWrites(s)
	}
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
			l.remove(p)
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
	p.handshakePolicy.OnLiveness()
	p.confirmedUnresponsive.Store(false)
	p.nextWakeNano.Store(0)
	p.handle.ep.noteLiveness(now)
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
