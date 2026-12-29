// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	core "github.com/tailscale/wireguard-go/peer"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/batching"
	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/tstime/mono"
)

const (
	// peerTXQueueDepth is the bounded per-active-peer TX admission queue depth
	// in work items. Deep per-peer queueing absorbs TCP/netstack bursts without
	// stalling readTUN or other peers, while tail-drop at admission caps memory.
	peerTXQueueDepth = 128

	// peerTXCombineItems is the maximum number of already-ready work items a
	// peer's TX worker opportunistically combines into one crypto+send batch
	// without adding any coalescing delay.
	peerTXCombineItems = 32

	// txSmallBufSize is the pooled buffer size for small 1-2 packet TX reads so
	// single-packet queues do not pin 128 KiB slabs.
	txSmallBufSize = 4096

	// txPacketHeadroom is the writable headroom required before plaintext for
	// WireGuard transport header + Geneve header framing.
	txPacketHeadroom = core.TransportHeaderSize + packet.GeneveFixedHeaderLength
)

type txWorkKind uint8

const (
	txWorkSlab  txWorkKind = iota // whole datapathBuffer owned by one peer (zero-copy)
	txWorkSmall                   // small pooled buffer with 1..N copied packets
	txWorkOwned                   // owned []core.Packet (cold activation)
	txWorkWake                    // wake worker to flush pending/priority packets
)

type txSmallBuffer struct {
	buf     [txSmallBufSize]byte
	packets [4]core.Packet
	n       int
}

type txWorkItem struct {
	kind    txWorkKind
	slab    *datapathBuffer
	small   *txSmallBuffer
	packets []core.Packet
}

func (w txWorkItem) packetCount() int {
	switch w.kind {
	case txWorkSlab:
		if w.slab != nil {
			return w.slab.n
		}
	case txWorkSmall:
		if w.small != nil {
			return w.small.n
		}
	case txWorkOwned:
		return len(w.packets)
	}
	return 0
}

func (d *peerIO) getTXSlab() *datapathBuffer {
	if v := d.txSlabPool.Get(); v != nil {
		b := v.(*datapathBuffer)
		b.n = 0
		return b
	}
	return newDatapathBuffer(nil)
}

func (d *peerIO) putTXSlab(b *datapathBuffer) {
	if b == nil {
		return
	}
	b.n = 0
	d.txSlabPool.Put(b)
}

func (d *peerIO) getTXSmall() *txSmallBuffer {
	if v := d.txSmallPool.Get(); v != nil {
		sb := v.(*txSmallBuffer)
		sb.n = 0
		return sb
	}
	return &txSmallBuffer{}
}

func (d *peerIO) putTXSmall(sb *txSmallBuffer) {
	if sb == nil {
		return
	}
	clear(sb.packets[:sb.n])
	sb.n = 0
	d.txSmallPool.Put(sb)
}

func (d *peerIO) releaseTXItem(item txWorkItem) {
	switch item.kind {
	case txWorkSlab:
		d.putTXSlab(item.slab)
	case txWorkSmall:
		d.putTXSmall(item.small)
	}
}

func (p *livePeer) ensureTXWorker(l *PeerDatapath) {
	if p.retired.Load() || l.d.ctx.Err() != nil {
		return
	}
	p.txStartMu.Lock()
	if p.txRunning.Load() || p.retired.Load() || l.d.ctx.Err() != nil {
		p.txStartMu.Unlock()
		return
	}
	done := make(chan struct{})
	p.txDone = done
	p.txRunning.Store(true)
	p.txStartMu.Unlock()
	go p.txWorker(l, done)
}

func (p *livePeer) enqueueTX(l *PeerDatapath, item txWorkItem) bool {
	if p.retired.Load() || p.handle.IsRetired() {
		l.d.releaseTXItem(item)
		return false
	}
	if !p.txRunning.Load() {
		p.ensureTXWorker(l)
	}
	select {
	case p.txQueue <- item:
		return true
	default:
		if n := item.packetCount(); n > 0 {
			l.d.dropIngress(uint64(n))
		}
		l.d.releaseTXItem(item)
		return false
	}
}

func (p *livePeer) wakeTX(l *PeerDatapath) {
	if p.retired.Load() || p.handle.IsRetired() {
		return
	}
	if !p.txRunning.Load() {
		p.ensureTXWorker(l)
	}
	select {
	case p.txQueue <- txWorkItem{kind: txWorkWake}:
	default:
	}
}

// txWorker is the demand-driven per-active-peer TX goroutine. It runs
// encryption and socket writes independently of all other peers and of RX,
// opportunistically combines already-queued packets into batches up to
// datapathBatchSize, manages this peer's connected UDP socket lifecycle, and
// retires cleanly when idle.
func (p *livePeer) txWorker(l *PeerDatapath, done chan struct{}) {
	idleTimeout := l.getIdleTimeout()
	idleTimer := time.NewTimer(idleTimeout)
	defer idleTimer.Stop()

	var (
		receipts    receiptChunk
		items       [peerTXCombineItems]txWorkItem
		packets     = make([]core.Packet, 0, datapathBatchSize)
		wireScratch = make([][]byte, datapathBatchSize)
		lastNoteTX  mono.Time
	)

	finish := func() {
		receipts.flush(l)
		p.drainTXQueueOnExit(l)
		p.closeConnectedSocket()
		p.txStartMu.Lock()
		p.txRunning.Store(false)
		close(done)
		p.txStartMu.Unlock()
	}

	for {
		var first txWorkItem
		select {
		case first = <-p.txQueue:
		case <-p.stopCh:
			finish()
			return
		case <-l.d.ctx.Done():
			finish()
			return
		case <-idleTimer.C:
			// Check whether the peer has also been RX-active recently.
			now := time.Now()
			lastAct := time.Unix(0, p.lastActivityNano.Load())
			if !PeerSocketIdle(lastAct, now, idleTimeout) || len(p.pending) > 0 {
				idleTimer.Reset(idleTimeout)
				continue
			}
			// Retire connected socket on idle and attempt to retire this worker.
			p.reconcileSocket(l, now, false, true)
			p.txStartMu.Lock()
			if len(p.txQueue) == 0 && !p.readyQueued.Load() {
				p.txRunning.Store(false)
				close(done)
				p.txStartMu.Unlock()
				receipts.flush(l)
				return
			}
			p.txStartMu.Unlock()
			idleTimer.Reset(idleTimeout)
			continue
		}

		if !idleTimer.Stop() {
			select {
			case <-idleTimer.C:
			default:
			}
		}
		idleTimer.Reset(idleTimeout)

		// Drain currently-ready items up to peerTXCombineItems / datapathBatchSize
		// with zero added delay.
		items[0] = first
		nItems := 1
		pktCount := first.packetCount()
		for nItems < len(items) && pktCount < datapathBatchSize {
			select {
			case next := <-p.txQueue:
				items[nItems] = next
				nItems++
				pktCount += next.packetCount()
			default:
				goto process
			}
		}

	process:
		start := time.Now()
		p.lastActivityNano.Store(start.UnixNano())

		var stagePackets uint64
		packets = packets[:0]
		flushBatch := func() {
			if len(packets) == 0 {
				return
			}
			stagePackets += uint64(len(packets))
			p.flushPendingPeer(l, &receipts, wireScratch, &lastNoteTX)
			p.sendPriorityPeer(l, &receipts, wireScratch, &lastNoteTX)
			n := p.sendPackets(l, packets, &receipts, wireScratch, &lastNoteTX)
			if n < len(packets) {
				l.queuePlain(p, copyLivePlain(packets[n:]))
			}
			clear(packets)
			packets = packets[:0]
		}

		for i := range nItems {
			it := items[i]
			switch it.kind {
			case txWorkWake:
				p.readyQueued.Store(false)
				flushBatch()
				p.flushPendingPeer(l, &receipts, wireScratch, &lastNoteTX)
			case txWorkOwned:
				flushBatch()
				l.queuePlain(p, it.packets)
				p.flushPendingPeer(l, &receipts, wireScratch, &lastNoteTX)
				stagePackets += uint64(len(it.packets))
			case txWorkSmall:
				sb := it.small
				for j := range sb.n {
					if len(packets) >= datapathBatchSize {
						flushBatch()
					}
					packets = append(packets, sb.packets[j])
				}
			case txWorkSlab:
				b := it.slab
				for _, meta := range b.tunPackets[:b.n] {
					if len(packets) >= datapathBatchSize {
						flushBatch()
					}
					pktStart := meta.Offset - txPacketHeadroom
					pktEnd := min(len(b.slab), meta.Offset+meta.Size+31)
					packets = append(packets, core.Packet{
						Buffer: b.slab[pktStart:pktEnd:pktEnd],
						Offset: meta.Offset - pktStart,
						Size:   meta.Size,
					})
				}
			}
		}
		flushBatch()

		for i := range nItems {
			l.d.releaseTXItem(items[i])
			items[i] = txWorkItem{}
		}

		l.stats.recordTurn(stageTX, stagePackets, time.Since(start))
		if !receipts.flush(l) {
			finish()
			return
		}
	}
}

func (p *livePeer) drainTXQueueOnExit(l *PeerDatapath) {
	for {
		select {
		case it := <-p.txQueue:
			l.d.releaseTXItem(it)
		default:
			return
		}
	}
}

func (p *livePeer) sendPriorityPeer(l *PeerDatapath, receipts *receiptChunk, wireScratch [][]byte, lastNoteTX *mono.Time) {
	if !p.sendReady.Load() {
		return
	}
	if v := p.priorityPacket.Swap(nil); v != nil {
		p.sendPackets(l, []core.Packet{*v}, receipts, wireScratch, lastNoteTX)
	}
}

func (p *livePeer) flushPendingPeer(l *PeerDatapath, receipts *receiptChunk, wireScratch [][]byte, lastNoteTX *mono.Time) {
	if p.retired.Load() || p.handle.IsRetired() {
		p.pending = nil
		p.pendingBytes = 0
		return
	}
	if !p.sendReady.Load() {
		return
	}
	p.sendPriorityPeer(l, receipts, wireScratch, lastNoteTX)
	if len(p.pending) == 0 {
		return
	}
	n := p.sendPackets(l, p.pending, receipts, wireScratch, lastNoteTX)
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

func (p *livePeer) sendPackets(l *PeerDatapath, packets []core.Packet, receipts *receiptChunk, wireScratch [][]byte, lastNoteTX *mono.Time) int {
	if p.retired.Load() || p.handle.IsRetired() {
		return len(packets)
	}
	if !p.sendReady.Load() {
		l.requestSession(p)
		return 0
	}
	now := time.Now()
	r, err := p.tr.Send(now, packets)
	if r.N > 0 {
		wire := wireScratch[:r.N]
		var totalBytes int
		for i, v := range packets[:r.N] {
			wire[i] = v.Buffer[v.Offset-packet.GeneveFixedHeaderLength : v.Offset+v.Size]
			p.txBytes.Add(uint64(v.Size))
			totalBytes += v.Size
		}
		p.sendWire(l, wire, totalBytes, now, lastNoteTX)
		clear(wire)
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

// sendWire sends an encrypted ciphertext batch for p using p's connected UDP
// socket when the peer has a trusted direct UDP path, falling back cleanly to
// Conn.SendToPeer (seed socket / DERP / peer relay / disco refresh) otherwise.
func (p *livePeer) sendWire(l *PeerDatapath, wire [][]byte, totalBytes int, now time.Time, lastNoteTX *mono.Time) {
	monoNow := mono.Now()
	ep := p.handle.ep
	ap, trusted, withinGrace := ep.directPathState(monoNow)

	// Reconcile connected socket lifecycle whenever we have a direct path (or
	// had a connected socket open and need to close/rotate/recover from recvErr).
	recvErr := p.sockRecvErr.Swap(false)
	reconcileAddr := ap
	if !withinGrace {
		reconcileAddr = netip.AddrPort{}
	}
	sock := p.reconcileSocket(l, now, recvErr, false, reconcileAddr)

	if trusted && sock != nil {
		err := sock.WriteBatch(wire, packet.GeneveFixedHeaderLength)
		if err == nil {
			// Record outbound metrics once per batch and refresh endpoint TX
			// activity at most once per second (avoiding per-batch ep.mu lock).
			if ap.Addr().Is4() {
				l.d.c.metrics.outboundPacketsIPv4Total.Add(int64(len(wire)))
				l.d.c.metrics.outboundBytesIPv4Total.Add(int64(totalBytes))
			} else {
				l.d.c.metrics.outboundPacketsIPv6Total.Add(int64(len(wire)))
				l.d.c.metrics.outboundBytesIPv6Total.Add(int64(totalBytes))
			}
			if update := l.d.c.connCounter.Load(); update != nil {
				update(0, netip.AddrPortFrom(ep.nodeAddr, 0), ap, len(wire), totalBytes, false)
			}
			if *lastNoteTX == 0 || monoNow.Sub(*lastNoteTX) >= time.Second {
				ep.noteConnectedSend(monoNow)
				*lastNoteTX = monoNow
			}
			return
		}
		if isBadEndpointErr(err) {
			ep.noteBadEndpoint(epAddr{ap: ap})
		}
		// Close connected socket and enter cooldown; do not re-encrypt or
		// resend committed ciphertext on transient errors, matching SendToPeer.
		p.reconcileSocket(l, now, true, false, reconcileAddr)
		l.d.sendFailed()
		return
	}

	// Fallback path: seed socket, DERP, peer relay (Geneve), natlab/virtual
	// conn, or disco trust refresh window.
	if err := l.d.c.SendToPeer(p.handle, wire, packet.GeneveFixedHeaderLength); err != nil {
		l.d.sendFailed()
	}
}

func (l *PeerDatapath) seedForAddr(ap netip.AddrPort) (ruc *RebindingUDPConn, network string, port uint16, gen uint64, osUDP bool) {
	if !ap.IsValid() {
		return nil, "", 0, 0, false
	}
	if ap.Addr().Is6() {
		ruc = &l.d.c.pconn6
		network = "udp6"
	} else {
		ruc = &l.d.c.pconn4
		network = "udp4"
	}
	port, gen, osUDP = ruc.seedInfo()
	return ruc, network, port, gen, osUDP
}

// reconcileSocket runs the pure ReconcilePeerSocket policy and executes any
// required Open/Rotate/Close action. In steady state it performs a fast value
// comparison and returns the active connectedPeerSocket without allocations.
func (p *livePeer) reconcileSocket(l *PeerDatapath, now time.Time, sockErr bool, idle bool, directAddr ...netip.AddrPort) connectedPeerSocket {
	var ap netip.AddrPort
	if len(directAddr) > 0 {
		ap = directAddr[0]
	}

	ruc, network, seedPort, seedGen, osUDP := l.seedForAddr(ap)
	platformOK := connectedPeerSocketsSupported && osUDP

	p.sockMu.Lock()
	in := PeerSocketPolicyInput{
		PlatformSupported: platformOK,
		PeerRetired:       p.retired.Load() || p.handle.IsRetired(),
		Idle:              idle,
		SendError:         sockErr,
		BestDirectAddr:    ap,
		SeedPort:          seedPort,
		SeedGen:           seedGen,
		Now:               now,
	}
	nextState, action := ReconcilePeerSocket(p.sockState, in)
	if action == PeerSocketActionNone {
		sock := p.sock
		p.sockMu.Unlock()
		return sock
	}

	// Capture any existing socket to close outside the lock if rotating/closing.
	oldSock := p.sock
	oldClosed := p.sockClosed
	oldRXDone := p.connRXDone
	if action == PeerSocketActionClose || action == PeerSocketActionRotate {
		p.sock = nil
		p.sockClosed = nil
		p.connRXDone = nil
	}
	p.sockState = nextState
	p.sockMu.Unlock()

	if oldClosed != nil {
		oldClosed.Store(true)
	}
	if oldSock != nil {
		_ = oldSock.Close()
	}
	if oldRXDone != nil {
		<-oldRXDone
	}

	if action == PeerSocketActionClose {
		return nil
	}

	// Open or Rotate: dial a new connected UDP socket sharing the seed port.
	newSock, err := openConnectedPeerSocket(l.d.ctx, l.d.c, ruc, network, seedPort, ap)
	if err != nil {
		p.sockMu.Lock()
		p.sockState = PeerSocketState{
			Phase:         PeerSocketCooldown,
			Remote:        ap,
			LocalPort:     seedPort,
			SeedGen:       seedGen,
			CooldownUntil: now.Add(defaultPeerSocketCooldown),
		}
		p.sockMu.Unlock()
		return nil
	}

	closedFlag := &atomic.Bool{}
	rxDone := make(chan struct{})

	p.sockMu.Lock()
	if p.retired.Load() || p.handle.IsRetired() || l.d.ctx.Err() != nil {
		p.sockState = PeerSocketState{Phase: PeerSocketSeed}
		p.sockMu.Unlock()
		_ = newSock.Close()
		return nil
	}
	p.sock = newSock
	p.sockClosed = closedFlag
	p.connRXDone = rxDone
	p.sockMu.Unlock()

	go p.connRXLoop(l, newSock, closedFlag, rxDone)
	return newSock
}

func (p *livePeer) closeConnectedSocket() {
	p.sockMu.Lock()
	oldSock := p.sock
	oldClosed := p.sockClosed
	oldRXDone := p.connRXDone
	p.sock = nil
	p.sockClosed = nil
	p.connRXDone = nil
	p.sockState = PeerSocketState{Phase: PeerSocketSeed}
	p.sockMu.Unlock()

	if oldClosed != nil {
		oldClosed.Store(true)
	}
	if oldSock != nil {
		_ = oldSock.Close()
	}
	if oldRXDone != nil {
		<-oldRXDone
	}
}

// connRXLoop is the dedicated RX goroutine for one peer's connected UDP socket.
// In steady state it performs ReadBatch -> p.tr.Receive -> tun.Write directly
// on one goroutine with zero channel hops and zero cross-peer contention.
// Non-transport packets (disco, STUN, WireGuard handshakes, Geneve) are
// dispatched through magicsock's standard receiveIP / control paths.
func (p *livePeer) connRXLoop(l *PeerDatapath, sock connectedPeerSocket, closed *atomic.Bool, done chan struct{}) {
	defer close(done)

	var (
		slab         = make([]byte, datapathSlabSize)
		batchPackets = make([]batching.ReceivedPacket, datapathBatchSize)
		packets      = make([]core.Packet, 0, datapathBatchSize)
		results      = make([]core.ReceiveResult, datapathBatchSize)
		writes       = make([][]byte, 0, datapathBatchSize)
		receipts     receiptChunk
		epCache      epAddrEndpointCache
		remote       = sock.RemoteAddr()
		remoteIs4    = remote.Addr().Is4()
		ep           = p.handle.ep
		srcEpAddr    = epAddr{ap: remote}
	)
	defer receipts.flush(l)

	flushTransport := func(rxBytes int) bool {
		if len(packets) == 0 {
			return true
		}
		now := time.Now()
		monoNow := mono.Now()
		ep.lastRecvUDPAny.Store(monoNow)
		if ep.isWireguardOnly || ep.heartbeatDisabled || monoNow.Sub(ep.lastRecvWG.Load()) > 5*time.Second {
			ep.noteRecvActivity(srcEpAddr, monoNow)
		}
		if remoteIs4 {
			l.d.c.metrics.inboundPacketsIPv4Total.Add(int64(len(packets)))
			l.d.c.metrics.inboundBytesIPv4Total.Add(int64(rxBytes))
		} else {
			l.d.c.metrics.inboundPacketsIPv6Total.Add(int64(len(packets)))
			l.d.c.metrics.inboundBytesIPv6Total.Add(int64(rxBytes))
		}
		if buildfeatures.HasNetLog {
			if update := l.d.c.connCounter.Load(); update != nil {
				update(0, netip.AddrPortFrom(ep.nodeAddr, 0), remote, len(packets), rxBytes, true)
			}
		}

		p.rxMu.Lock()
		if p.retired.Load() || p.handle.IsRetired() {
			p.rxMu.Unlock()
			clear(packets)
			packets = packets[:0]
			return false
		}
		r, err := p.tr.Receive(now, packets, results)
		if err != nil {
			p.rxMu.Unlock()
			l.d.fail(err)
			return false
		}
		okReceipt := receipts.add(l, p, r.Activity) && receipts.flush(l)
		p.rxMu.Unlock()
		if !okReceipt {
			return false
		}

		allowedPtr := p.allowed.Load()
		var allowed []netip.Prefix
		if allowedPtr != nil {
			allowed = *allowedPtr
		}
		writes = writes[:0]
		for j, rr := range results[:r.N] {
			if rr.Disposition == core.Dropped {
				continue
			}
			p.rxBytes.Add(uint64(packets[j].Size))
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
		clear(results[:r.N])
		clear(packets)
		packets = packets[:0]

		if len(writes) > 0 {
			for at := 0; at < len(writes); at += datapathBatchSize {
				_, werr := l.d.tun.Write(writes[at:min(at+datapathBatchSize, len(writes))], tstun.WritePacketStartOffset)
				if werr != nil && l.d.ctx.Err() == nil {
					l.d.fail(werr)
					clear(writes)
					writes = writes[:0]
					return false
				}
			}
			clear(writes)
			writes = writes[:0]
		}
		return true
	}

	for {
		n, err := sock.ReadBatch(slab, batchPackets)
		if err != nil {
			if closed.Load() || errors.Is(err, net.ErrClosed) || l.d.ctx.Err() != nil {
				return
			}
			if neterror.PacketWasTruncated(err) {
				continue
			}
			p.sockRecvErr.Store(true)
			return
		}
		if n == 0 {
			continue
		}

		start := time.Now()
		p.lastActivityNano.Store(start.UnixNano())
		var rxBytes int
		var stagePackets uint64

		for i := range n {
			bp := batchPackets[i]
			if bp.Size == 0 {
				continue
			}
			buf := slab[bp.Offset : bp.Offset+bp.Size]
			if bp.Size >= core.TransportHeaderSize && binary.LittleEndian.Uint32(buf[:4]) == core.MessageTransportType {
				index := binary.LittleEndian.Uint32(buf[4:8])
				if wp, ok := l.d.indexes.Lookup(index); ok && wp == p.p {
					packets = append(packets, core.Packet{Buffer: slab, Offset: bp.Offset, Size: bp.Size})
					rxBytes += bp.Size
					stagePackets++
					continue
				}
			}

			// Non-transport packet (disco, STUN, WireGuard handshake, Geneve,
			// or foreign transport index). Flush any buffered transport packets
			// first to preserve arrival order.
			if !flushTransport(rxBytes) {
				return
			}
			rxBytes = 0

			var rp conn.ReceivedPacket
			rp.Offset = bp.Offset
			rp.Size = bp.Size
			src := bp.Source
			if !src.IsValid() {
				src = remote
			}
			isGeneve, ok := l.d.c.receiveIP(buf, src, &epCache, &rp)
			if !ok {
				continue
			}
			if isGeneve {
				if remoteIs4 {
					l.d.c.metrics.inboundPacketsPeerRelayIPv4Total.Add(1)
					l.d.c.metrics.inboundBytesPeerRelayIPv4Total.Add(int64(len(buf)))
				} else {
					l.d.c.metrics.inboundPacketsPeerRelayIPv6Total.Add(1)
					l.d.c.metrics.inboundBytesPeerRelayIPv6Total.Add(int64(len(buf)))
				}
			}
			wire := core.Packet{Buffer: slab, Offset: rp.Offset, Size: rp.Size}
			typ, _, perr := core.ParseHeader(wire.Bytes())
			if perr != nil {
				continue
			}
			if typ != core.MessageTransportType {
				if !p.deliverControlFromConnRX(l, wire, rp.Endpoint) {
					return
				}
			}
		}

		if !flushTransport(rxBytes) {
			return
		}
		l.stats.recordTurn(stageRX, stagePackets, time.Since(start))
	}
}

func (p *livePeer) deliverControlFromConnRX(l *PeerDatapath, wire core.Packet, ep conn.Endpoint) bool {
	data := slices.Clone(wire.Bytes())
	cmd := liveCommand{
		done: make(chan error, 1),
		apply: func() error {
			out := core.Packet{
				Buffer: make([]byte, packet.GeneveFixedHeaderLength+core.MessageHybridInitiationSize),
				Offset: packet.GeneveFixedHeaderLength,
			}
			l.control(core.Packet{Buffer: data, Size: len(data)}, ep, out)
			return nil
		},
	}
	select {
	case l.commands <- cmd:
	case <-p.stopCh:
		return false
	case <-l.d.ctx.Done():
		return false
	}
	select {
	case <-cmd.done:
		return true
	case <-p.stopCh:
		return false
	case <-l.d.ctx.Done():
		return false
	}
}

// stopAndWait stops p's TX worker and connected socket RX goroutine and waits
// for any concurrent seed rxLoop call on p to finish, while draining l.receipts
// on the control owner so no worker can block handing off receipts.
func (p *livePeer) stopAndWait(l *PeerDatapath) {
	p.stopOnce.Do(func() { close(p.stopCh) })

	// Capture worker completion channels and close connected socket.
	p.txStartMu.Lock()
	txDone := p.txDone
	txRunning := p.txRunning.Load()
	p.txStartMu.Unlock()

	p.sockMu.Lock()
	oldSock := p.sock
	oldClosed := p.sockClosed
	connRXDone := p.connRXDone
	p.sock = nil
	p.sockClosed = nil
	p.connRXDone = nil
	p.sockState = PeerSocketState{Phase: PeerSocketSeed}
	p.sockMu.Unlock()

	if oldClosed != nil {
		oldClosed.Store(true)
	}
	if oldSock != nil {
		_ = oldSock.Close()
	}

	stopped := make(chan struct{})
	go func() {
		if txRunning && txDone != nil {
			<-txDone
		}
		if connRXDone != nil {
			<-connRXDone
		}
		// Ensure no seed rxLoop call is still executing p.tr.Receive.
		p.rxMu.Lock()
		p.rxMu.Unlock()
		close(stopped)
	}()

	for {
		select {
		case <-stopped:
			return
		case r := <-l.receipts:
			l.applyReceipts(r)
		}
	}
}
