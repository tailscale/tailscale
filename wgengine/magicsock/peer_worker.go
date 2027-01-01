// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	core "github.com/tailscale/wireguard-go/peer"
	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/batching"
	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/tstime/mono"
)

const (
	// peerTXQueueDepth is the channel capacity of a per-active-peer TX
	// admission queue in work items. Actual queued packets and pinned 128 KiB
	// slabs are further bounded by peerTXMaxPackets() and peerTXMaxSlabs() so
	// multi-flow bursts cannot balloon pinned slab memory or cause bufferbloat.
	peerTXQueueDepth = 1024

	// peerTXCombineItems is the maximum number of already-ready work items a
	// peer's TX worker opportunistically combines into one crypto+send batch
	// without adding any coalescing delay.
	peerTXCombineItems = 128

	// peerTXSendPipeDepth is the number of encrypted batches pipelined between
	// a peer's TX encryption stage and its TX socket writer stage.
	peerTXSendPipeDepth = 8

	// peerRXDeliverPipeDepth is the number of decrypted slabs pipelined between
	// a peer's connected-socket ReadBatch+Decrypt stage and its TUN writer stage.
	peerRXDeliverPipeDepth = 8

	// txSmallBufSize is the pooled buffer size for small 1..txSmallMaxPackets
	// TX reads so small queues do not pin 128 KiB slabs.
	txSmallBufSize    = 4096
	txSmallMaxPackets = 8

	// txPacketHeadroom is the writable headroom required before plaintext for
	// WireGuard transport header + Geneve header framing.
	txPacketHeadroom = core.TransportHeaderSize + packet.GeneveFixedHeaderLength

	// receiptFlushInterval bounds how long txWorker and connRXLoop buffer
	// activity receipts before waking PeerDatapath.run. The first batch after
	// idle, while !sendReady, before control packets, or before blocking when
	// idle always flushes immediately to preserve handshake and
	// session-confirmation promptness.
	receiptFlushInterval = 10 * time.Millisecond
)

type txWorkKind uint8

const (
	txWorkSlab  txWorkKind = iota // whole datapathBuffer owned by one peer (zero-copy)
	txWorkSmall                   // small pooled buffer with 1..N copied packets
	txWorkOwned                   // owned []core.Packet (cold activation)
	txWorkWake                    // wake worker to flush pending/priority packets
)

func peerTXMaxPackets() int32 {
	if runtime.GOOS == "ios" {
		return 1024
	}
	return 16384
}

func peerTXMaxSlabs() int32 {
	if runtime.GOOS == "ios" {
		return 16
	}
	return 256
}

type txSmallBuffer struct {
	buf     [txSmallBufSize]byte
	packets [txSmallMaxPackets]core.Packet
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

// txSendJob is one encrypted batch handed from a peer's TX crypto stage to its
// decoupled TX socket writer stage. Released back to the peer's free channel
// after WriteBatch completes.
type txSendJob struct {
	wire       [][]byte
	totalBytes int
	release    []txWorkItem
}

// rxDeliverJob is one decrypted batch handed from a peer's connected-socket
// ReadBatch+Decrypt stage to its decoupled TUN writer stage.
type rxDeliverJob struct {
	slabObj *datapathSlab
	slab    []byte
	writes  [][]byte
}

func (d *peerIO) getRawSlab() *datapathSlab {
	return globalDatapathSlabPool.get()
}

func (d *peerIO) putRawSlab(s *datapathSlab) {
	globalDatapathSlabPool.put(s)
}

func (d *peerIO) getTXSlab() *datapathBuffer {
	var b *datapathBuffer
	if v := d.txMetaPool.Get(); v != nil {
		b = v.(*datapathBuffer)
	} else {
		b = &datapathBuffer{
			tunPackets: make([]tun.ReadPacket, datapathBatchSize),
		}
	}
	s := d.getRawSlab()
	b.slabObj = s
	b.slab = s.b
	b.n = 0
	return b
}

func (d *peerIO) putTXSlab(b *datapathBuffer) {
	if b == nil {
		return
	}
	d.putRawSlab(b.slabObj)
	b.slabObj = nil
	b.slab = nil
	b.n = 0
	d.txMetaPool.Put(b)
}

func (d *peerIO) getTXSmall() *txSmallBuffer {
	select {
	case sb := <-d.txSmallFree:
		sb.n = 0
		return sb
	default:
	}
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
	select {
	case d.txSmallFree <- sb:
	default:
		d.txSmallPool.Put(sb)
	}
}

func (d *peerIO) getRXJob() *rxDeliverJob {
	var job *rxDeliverJob
	if v := d.rxJobMetaPool.Get(); v != nil {
		job = v.(*rxDeliverJob)
	} else {
		job = &rxDeliverJob{
			writes: make([][]byte, 0, datapathBatchSize),
		}
	}
	s := d.getRawSlab()
	job.slabObj = s
	job.slab = s.b
	job.writes = job.writes[:0]
	return job
}

func (d *peerIO) putRXJob(job *rxDeliverJob) {
	if job == nil {
		return
	}
	d.putRawSlab(job.slabObj)
	job.slabObj = nil
	job.slab = nil
	clear(job.writes)
	job.writes = job.writes[:0]
	d.rxJobMetaPool.Put(job)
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

func (p *livePeer) accountTXDequeue(item txWorkItem) {
	if item.kind == txWorkSlab {
		p.txQueuedSlabs.Add(-1)
	}
	if n := int32(item.packetCount()); n > 0 {
		p.txQueuedPackets.Add(-n)
	}
}

func (p *livePeer) enqueueTX(l *PeerDatapath, item txWorkItem) bool {
	if p.retired.Load() || p.handle.IsRetired() {
		l.d.releaseTXItem(item)
		return false
	}
	if !p.txRunning.Load() {
		p.ensureTXWorker(l)
	}
	isSlab := item.kind == txWorkSlab
	pkts := int32(item.packetCount())
	if isSlab {
		if p.txQueuedSlabs.Add(1) > peerTXMaxSlabs() {
			p.txQueuedSlabs.Add(-1)
			if pkts > 0 {
				l.d.dropIngress(uint64(pkts))
			}
			l.d.releaseTXItem(item)
			return false
		}
	}
	if pkts > 0 {
		if p.txQueuedPackets.Add(pkts) > peerTXMaxPackets() {
			p.txQueuedPackets.Add(-pkts)
			if isSlab {
				p.txQueuedSlabs.Add(-1)
			}
			l.d.dropIngress(uint64(pkts))
			l.d.releaseTXItem(item)
			return false
		}
	}
	select {
	case p.txQueue <- item:
		if !p.txRunning.Load() {
			p.ensureTXWorker(l)
		}
		return true
	default:
		if isSlab {
			p.txQueuedSlabs.Add(-1)
		}
		if pkts > 0 {
			p.txQueuedPackets.Add(-pkts)
			l.d.dropIngress(uint64(pkts))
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
		if !p.txRunning.Load() {
			p.ensureTXWorker(l)
		}
	default:
	}
}

// txWorker is the demand-driven per-active-peer TX crypto stage. It drains
// ready plaintext items from p.txQueue, encrypts batches in place via
// p.tr.Send, and hands encrypted batches to a paired txSendLoop goroutine so
// encryption and socket WriteBatch syscalls overlap across CPU cores. Both
// goroutines retire cleanly when the peer goes idle.
func (p *livePeer) txWorker(l *PeerDatapath, done chan struct{}) {
	idleTimeout := l.getIdleTimeout()
	idleTimer := time.NewTimer(idleTimeout)
	defer idleTimer.Stop()

	sendCh := make(chan *txSendJob, peerTXSendPipeDepth)
	freeJobs := make(chan *txSendJob, peerTXSendPipeDepth+1)
	for range peerTXSendPipeDepth + 1 {
		freeJobs <- &txSendJob{
			wire:    make([][]byte, 0, datapathBatchSize),
			release: make([]txWorkItem, 0, peerTXCombineItems),
		}
	}
	sendDone := make(chan struct{})
	go p.txSendLoop(l, sendCh, freeJobs, sendDone)

	var (
		receipts          receiptChunk
		receiptsLastFlush time.Time
		items             [peerTXCombineItems]txWorkItem
		packets           = make([]core.Packet, 0, datapathBatchSize)
		curJob            *txSendJob
	)

	getJob := func() *txSendJob {
		if curJob != nil {
			return curJob
		}
		select {
		case curJob = <-freeJobs:
			return curJob
		case <-p.stopCh:
			return nil
		case <-l.d.ctx.Done():
			return nil
		}
	}

	finish := func() {
		if curJob != nil {
			for _, it := range curJob.release {
				l.d.releaseTXItem(it)
			}
			clear(curJob.release)
			curJob.release = curJob.release[:0]
			curJob = nil
		}
		for i := range items {
			if items[i].slab != nil || items[i].small != nil {
				l.d.releaseTXItem(items[i])
				items[i] = txWorkItem{}
			}
		}
		close(sendCh)
		<-sendDone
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
			p.accountTXDequeue(first)
		case <-p.stopCh:
			finish()
			return
		case <-l.d.ctx.Done():
			finish()
			return
		case <-idleTimer.C:
			now := time.Now()
			if p.confirmedUnresponsive.Load() && len(p.pending) > 0 {
				l.d.dropPending(uint64(len(p.pending)))
				p.pending = nil
				p.pendingBytes = 0
			}
			lastAct := time.Unix(0, p.lastActivityNano.Load())
			if !PeerSocketIdle(lastAct, now, idleTimeout) || len(p.pending) > 0 {
				rem := idleTimeout
				if len(p.pending) == 0 && !lastAct.IsZero() {
					if r := idleTimeout - now.Sub(lastAct); r > 0 && r < rem {
						rem = r
					}
				}
				idleTimer.Reset(rem)
				continue
			}
			// Stop txSendLoop before reconciling the connected socket so no
			// concurrent sendWire can race to reopen the socket while retiring.
			close(sendCh)
			<-sendDone
			p.reconcileSocket(l, now, false, true)
			receipts.flush(l)

			p.txStartMu.Lock()
			p.txRunning.Store(false)
			if (len(p.txQueue) == 0 && !p.readyQueued.Load()) || p.retired.Load() || l.d.ctx.Err() != nil {
				close(done)
				p.txStartMu.Unlock()
				return
			}
			// New work arrived while retiring; stay alive with a fresh send loop.
			p.txRunning.Store(true)
			p.txStartMu.Unlock()
			sendCh = make(chan *txSendJob, peerTXSendPipeDepth)
			sendDone = make(chan struct{})
			go p.txSendLoop(l, sendCh, freeJobs, sendDone)
			idleTimer.Reset(idleTimeout)
			continue
		}

		// Drain currently-ready items up to peerTXCombineItems / datapathBatchSize
		// with zero added delay.
		items[0] = first
		nItems := 1
		pktCount := first.packetCount()
		for nItems < len(items) && pktCount < datapathBatchSize {
			select {
			case next := <-p.txQueue:
				p.accountTXDequeue(next)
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
		releaseStart := 0

		// dispatchSend encrypts pkts and, when r.N > 0, takes ownership of
		// ownedItems and hands them to sendCh for release after WriteBatch.
		// When r.N == 0 (and ok == true), ownedItems remain owned by the caller.
		dispatchSend := func(pkts []core.Packet, ownedItems []txWorkItem) (int, bool) {
			if p.retired.Load() || p.handle.IsRetired() {
				for i, it := range ownedItems {
					l.d.releaseTXItem(it)
					ownedItems[i] = txWorkItem{}
				}
				return len(pkts), true
			}
			if !p.sendReady.Load() {
				var invoking []byte
				if len(pkts) > 0 {
					invoking = pkts[0].Bytes()
				}
				l.requestSessionDemand(p, start, invoking)
				return 0, true
			}
			job := getJob()
			if job == nil {
				for i, it := range ownedItems {
					l.d.releaseTXItem(it)
					ownedItems[i] = txWorkItem{}
				}
				return 0, false
			}
			r, err := p.tr.Send(start, pkts)
			if r.N > 0 {
				// Copy any unencrypted suffix BEFORE handing ownedItems to sendCh
				// so txSendLoop cannot recycle the underlying buffers first.
				// Only do this when pkts came from pooled ownedItems; when pkts
				// is p.pending (len(ownedItems) == 0), flushPending retains the
				// unsent suffix in p.pending directly.
				if r.N < len(pkts) && len(ownedItems) > 0 {
					l.queuePlain(p, copyLivePlain(pkts[r.N:]))
				}
				job.wire = job.wire[:0]
				job.totalBytes = 0
				for _, v := range pkts[:r.N] {
					job.wire = append(job.wire, v.Buffer[v.Offset-packet.GeneveFixedHeaderLength:v.Offset+v.Size])
					job.totalBytes += v.Size
				}
				p.txBytes.Add(uint64(job.totalBytes))
				job.release = append(job.release[:0], ownedItems...)
				clear(ownedItems)
				curJob = nil
				select {
				case sendCh <- job:
				case <-p.stopCh:
					for _, it := range job.release {
						l.d.releaseTXItem(it)
					}
					clear(job.release)
					job.release = job.release[:0]
					return r.N, false
				case <-l.d.ctx.Done():
					for _, it := range job.release {
						l.d.releaseTXItem(it)
					}
					clear(job.release)
					job.release = job.release[:0]
					return r.N, false
				}
			}
			if !receipts.add(l, p, r.Activity) {
				if r.N == 0 {
					for i, it := range ownedItems {
						l.d.releaseTXItem(it)
						ownedItems[i] = txWorkItem{}
					}
				}
				return r.N, false
			}
			if r.Activity.Valid() && receipts.n == 0 {
				// receiptChunk.add flushed upon reaching capacity.
				receiptsLastFlush = start
			}
			if errors.Is(err, core.ErrNoSession) || errors.Is(err, core.ErrExhausted) {
				p.sendReady.Store(false)
				var invoking []byte
				if len(pkts) > 0 {
					invoking = pkts[0].Bytes()
				}
				l.requestSessionDemand(p, start, invoking)
			} else if err != nil {
				l.d.fail(err)
			}
			return r.N, true
		}

		sendPriority := func() bool {
			if !p.sendReady.Load() {
				return true
			}
			if v := p.priorityPacket.Swap(nil); v != nil {
				_, ok := dispatchSend([]core.Packet{*v}, nil)
				return ok
			}
			return true
		}

		flushPending := func() bool {
			if p.retired.Load() || p.handle.IsRetired() {
				p.pending = nil
				p.pendingBytes = 0
				return true
			}
			if !p.sendReady.Load() {
				return true
			}
			if !sendPriority() {
				return false
			}
			if len(p.pending) == 0 {
				return true
			}
			n, ok := dispatchSend(p.pending, nil)
			if !ok {
				return false
			}
			clear(p.pending[:n])
			p.pending = p.pending[n:]
			p.pendingBytes = 0
			for _, v := range p.pending {
				p.pendingBytes += v.Size
			}
			if len(p.pending) == 0 {
				p.pending = nil
			}
			return true
		}

		flushBatch := func(upTo int) bool {
			if len(packets) == 0 {
				for k := releaseStart; k < upTo; k++ {
					l.d.releaseTXItem(items[k])
					items[k] = txWorkItem{}
				}
				releaseStart = upTo
				return true
			}
			stagePackets += uint64(len(packets))
			if !flushPending() || !sendPriority() {
				return false
			}
			owned := items[releaseStart:upTo]
			n, ok := dispatchSend(packets, owned)
			if !ok {
				return false
			}
			if n == 0 {
				if p.confirmedUnresponsive.Load() {
					if len(p.pending) > 0 {
						l.d.dropPending(uint64(len(p.pending)))
						p.pending = nil
						p.pendingBytes = 0
					}
					l.d.dropPending(uint64(len(packets)))
					var invoking []byte
					if len(packets) > 0 {
						invoking = packets[0].Bytes()
					}
					l.requestSessionDemand(p, start, invoking)
				} else {
					l.queuePlain(p, copyLivePlain(packets))
				}
				for k := releaseStart; k < upTo; k++ {
					l.d.releaseTXItem(items[k])
				}
			}
			for k := releaseStart; k < upTo; k++ {
				items[k] = txWorkItem{}
			}
			releaseStart = upTo
			clear(packets)
			packets = packets[:0]
			return true
		}

		for i := range nItems {
			it := items[i]
			switch it.kind {
			case txWorkWake:
				p.readyQueued.Store(false)
				if !flushBatch(i) || !flushPending() {
					finish()
					return
				}
				releaseStart = i + 1
				items[i] = txWorkItem{}
			case txWorkOwned:
				if !flushBatch(i) {
					finish()
					return
				}
				l.queuePlain(p, it.packets)
				if !flushPending() {
					finish()
					return
				}
				stagePackets += uint64(len(it.packets))
				releaseStart = i + 1
				items[i] = txWorkItem{}
			case txWorkSmall:
				sb := it.small
				if len(packets)+sb.n > datapathBatchSize {
					if !flushBatch(i) {
						finish()
						return
					}
				}
				for j := range sb.n {
					packets = append(packets, sb.packets[j])
				}
			case txWorkSlab:
				b := it.slab
				if len(packets)+b.n > datapathBatchSize && len(packets) > 0 {
					if !flushBatch(i) {
						finish()
						return
					}
				}
				for _, meta := range b.tunPackets[:b.n] {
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
		if !flushBatch(nItems) {
			finish()
			return
		}

		if l.stats.enabled.Load() {
			l.stats.recordTurn(stageTX, stagePackets, time.Since(start))
		}
		if receipts.n > 0 && (!p.sendReady.Load() || len(p.txQueue) == 0 || start.Sub(receiptsLastFlush) >= receiptFlushInterval) {
			if !receipts.flush(l) {
				finish()
				return
			}
			receiptsLastFlush = start
		}
	}
}

// txSendLoop is the decoupled per-peer socket writer stage. It writes
// encrypted batches via the peer's connected UDP socket (or SendToPeer
// fallback) concurrently with the next batch's ChaCha20 encryption.
func (p *livePeer) txSendLoop(l *PeerDatapath, sendCh <-chan *txSendJob, freeJobs chan<- *txSendJob, done chan struct{}) {
	defer close(done)
	var lastNoteTX mono.Time
	for job := range sendCh {
		if len(job.wire) > 0 && !p.retired.Load() && !p.handle.IsRetired() {
			p.sendWire(l, job.wire, job.totalBytes, time.Now(), &lastNoteTX)
		}
		for _, it := range job.release {
			l.d.releaseTXItem(it)
		}
		clear(job.wire)
		clear(job.release)
		job.wire = job.wire[:0]
		job.release = job.release[:0]
		job.totalBytes = 0
		freeJobs <- job
	}
}

func (p *livePeer) drainTXQueueOnExit(l *PeerDatapath) {
	for {
		select {
		case it := <-p.txQueue:
			p.accountTXDequeue(it)
			l.d.releaseTXItem(it)
		default:
			return
		}
	}
}

// sendWire sends an encrypted ciphertext batch for p using p's connected UDP
// socket when the peer has a trusted direct UDP path, falling back cleanly to
// Conn.SendToPeer (seed socket / DERP / peer relay / disco refresh) otherwise.
func (p *livePeer) sendWire(l *PeerDatapath, wire [][]byte, totalBytes int, now time.Time, lastNoteTX *mono.Time) {
	monoNow := mono.Now()
	ep := p.handle.ep
	ap, trusted, withinGrace := ep.directPathState(monoNow)

	recvErr := p.sockRecvErr.Swap(false)
	reconcileAddr := ap
	if !withinGrace {
		reconcileAddr = netip.AddrPort{}
	}
	sock := p.reconcileSocket(l, now, recvErr, false, reconcileAddr)

	if trusted && sock != nil {
		err := sock.WriteBatch(wire, packet.GeneveFixedHeaderLength)
		if err == nil {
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
		p.reconcileSocket(l, now, true, false, reconcileAddr)
		l.d.sendFailed()
		return
	}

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

	var closedFlag *atomic.Bool
	var rxDone chan struct{}
	if connectedPeerSocketsDemuxRX {
		closedFlag = &atomic.Bool{}
		rxDone = make(chan struct{})
	}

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

	if connectedPeerSocketsDemuxRX {
		go p.connRXLoop(l, newSock, closedFlag, rxDone)
	}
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

// connRXLoop is the dedicated RX reader+decrypt goroutine for one peer's
// connected UDP socket. Decrypted plaintext batches are handed to a paired
// rxDeliverLoop goroutine so socket ReadBatch + ChaCha20 decryption run
// concurrently with tun.Write (netstack / kernel TUN delivery).
func (p *livePeer) connRXLoop(l *PeerDatapath, sock connectedPeerSocket, closed *atomic.Bool, done chan struct{}) {
	defer close(done)

	deliverCh := make(chan *rxDeliverJob, peerRXDeliverPipeDepth)
	freeJobs := make(chan *rxDeliverJob, peerRXDeliverPipeDepth+1)
	for range peerRXDeliverPipeDepth + 1 {
		freeJobs <- l.d.getRXJob()
	}
	deliverDone := make(chan struct{})
	go p.rxDeliverLoop(l, deliverCh, freeJobs, deliverDone)
	var curJob *rxDeliverJob
	defer func() {
		close(deliverCh)
		<-deliverDone
		if curJob != nil {
			l.d.putRXJob(curJob)
			curJob = nil
		}
		for {
			select {
			case job := <-freeJobs:
				l.d.putRXJob(job)
			default:
				return
			}
		}
	}()

	var (
		batchPackets = make([]batching.ReceivedPacket, datapathBatchSize)
		packets      = make([]core.Packet, 0, datapathBatchSize)
		results      = make([]core.ReceiveResult, datapathBatchSize)
		epCache      epAddrEndpointCache
		remote       = sock.RemoteAddr()
		remoteIs4    = remote.Addr().Is4()
		ep           = p.handle.ep
		srcEpAddr    = epAddr{ap: remote}
	)
	defer func() {
		p.rxMu.Lock()
		p.rxReceipts.flush(l)
		p.rxMu.Unlock()
	}()

	acquireJob := func() *rxDeliverJob {
		if curJob != nil {
			return curJob
		}
		select {
		case curJob = <-freeJobs:
			return curJob
		case <-p.stopCh:
			return nil
		case <-l.d.ctx.Done():
			return nil
		}
	}

	flushTransport := func(job *rxDeliverJob, now time.Time, rxBytes int, handoff bool) bool {
		if len(packets) == 0 {
			return true
		}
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
		okReceipt := p.rxReceipts.add(l, p, r.Activity)
		if okReceipt {
			if p.rxReceipts.n == 0 {
				// receiptChunk.add flushed upon reaching capacity.
				p.rxReceiptsLastFlush = now
			} else if !handoff || !p.sendReady.Load() || now.Sub(p.rxReceiptsLastFlush) >= receiptFlushInterval {
				okReceipt = p.rxReceipts.flush(l)
				if okReceipt {
					p.rxReceiptsLastFlush = now
				}
			}
		}
		p.rxMu.Unlock()
		if !okReceipt {
			return false
		}

		allowedPtr := p.allowed.Load()
		var allowed []netip.Prefix
		if allowedPtr != nil {
			allowed = *allowedPtr
		}
		var deliveredRxBytes uint64
		for j, rr := range results[:r.N] {
			if rr.Disposition == core.Dropped {
				continue
			}
			deliveredRxBytes += uint64(packets[j].Size)
			if rr.Disposition != core.Data {
				continue
			}
			src, _, n, ok := datapathIP(rr.Packet.Bytes())
			if !ok || !datapathSourceAllowed(src, allowed) {
				l.d.dropSource()
				continue
			}
			v := rr.Packet
			job.writes = append(job.writes, v.Buffer[v.Offset-tstun.WritePacketStartOffset:v.Offset+n:v.Offset+n])
		}
		if deliveredRxBytes > 0 {
			p.rxBytes.Add(deliveredRxBytes)
		}
		clear(results[:r.N])
		clear(packets)
		packets = packets[:0]

		if handoff && len(job.writes) > 0 {
			select {
			case deliverCh <- job:
				curJob = nil
			case <-p.stopCh:
				return false
			case <-l.d.ctx.Done():
				return false
			}
		}
		return true
	}

	for {
		job := acquireJob()
		if job == nil {
			return
		}
		n, err := sock.ReadBatch(job.slab, batchPackets)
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
		job.writes = job.writes[:0]

		for i := range n {
			bp := batchPackets[i]
			if bp.Size == 0 {
				continue
			}
			buf := job.slab[bp.Offset : bp.Offset+bp.Size]
			if bp.Size >= core.TransportHeaderSize && binary.LittleEndian.Uint32(buf[:4]) == core.MessageTransportType {
				index := binary.LittleEndian.Uint32(buf[4:8])
				if wp, ok := l.d.indexes.Lookup(index); ok && wp == p.p {
					packets = append(packets, core.Packet{Buffer: job.slab, Offset: bp.Offset, Size: bp.Size})
					rxBytes += bp.Size
					stagePackets++
					continue
				}
			}

			// Non-transport packet (disco, STUN, WireGuard handshake, Geneve,
			// or foreign transport index). Decrypt any preceding transport run
			// before handling the control packet.
			if !flushTransport(job, start, rxBytes, false) {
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
			wire := core.Packet{Buffer: job.slab, Offset: rp.Offset, Size: rp.Size}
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

		if !flushTransport(job, start, rxBytes, true) {
			return
		}
		if curJob == job && len(job.writes) > 0 {
			select {
			case deliverCh <- job:
				curJob = nil
			case <-p.stopCh:
				return
			case <-l.d.ctx.Done():
				return
			}
		}
		if l.stats.enabled.Load() {
			l.stats.recordTurn(stageRX, stagePackets, time.Since(start))
		}
	}
}

func (p *livePeer) rxDeliverLoop(l *PeerDatapath, deliverCh <-chan *rxDeliverJob, freeJobs chan<- *rxDeliverJob, done chan struct{}) {
	defer close(done)
	for job := range deliverCh {
		if len(job.writes) > 0 && !p.retired.Load() && l.d.ctx.Err() == nil {
			for at := 0; at < len(job.writes); at += datapathBatchSize {
				_, werr := l.d.tun.Write(job.writes[at:min(at+datapathBatchSize, len(job.writes))], tstun.WritePacketStartOffset)
				if werr != nil && l.d.ctx.Err() == nil {
					l.d.fail(werr)
					break
				}
			}
		}
		clear(job.writes)
		job.writes = job.writes[:0]
		freeJobs <- job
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
