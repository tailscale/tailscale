// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"context"
	"encoding/binary"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	core "github.com/tailscale/wireguard-go/peer"
	"github.com/tailscale/wireguard-go/peerindex"
	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/net/tstun"
	"tailscale.com/types/key"
	"tailscale.com/util/clientmetric"
)

// PeerDatapathPeerConfig is an authorized peer's crypto and source policy.
// Socket/path selection belongs to its existing magicsock handle.
type PeerDatapathPeerConfig struct {
	Key                 key.NodePublic
	AllowedIPs          []netip.Prefix
	PresharedKey        core.PresharedKey
	PersistentKeepalive time.Duration
	Hybrid              bool
}

type peerIO struct {
	c                                                  *Conn
	tun                                                *tstun.Wrapper
	ctx                                                context.Context
	cancel                                             context.CancelFunc
	wg                                                 sync.WaitGroup
	closeOnce                                          sync.Once
	indexes                                            peerindex.Table[*core.Peer]
	admission                                          *core.Admission
	rxEvents                                           chan laneEvent
	txSmallFree                                        chan *txSmallBuffer
	txMetaPool                                         sync.Pool
	rxJobMetaPool                                      sync.Pool
	txSmallPool                                        sync.Pool
	errors                                             chan error
	controlSent, sourceDrops, pendingDrops, sendErrors atomic.Uint64
	ingressDrops                                       atomic.Uint64
}

// nbsend enqueues one lane event unless the queue is full. Only work events
// are dropped at admission; pause events use blocking sends so a barrier can
// never be dropped.
func (d *peerIO) nbsend(ch chan laneEvent, ev laneEvent) bool {
	select {
	case ch <- ev:
		return true
	default:
		return false
	}
}

// Adapter overload and drop counters. These are node-wide diagnostics, not
// per-peer loss attribution: a dropped ciphertext packet was already counted
// as a wire transmit by magicsock's counters.
var (
	metricPeerGuardPendingDrops      = clientmetric.NewCounter("peerguard_pending_drops")
	metricPeerGuardSourceDrops       = clientmetric.NewCounter("peerguard_source_drops")
	metricPeerGuardSendErrors        = clientmetric.NewCounter("peerguard_send_errors")
	metricPeerGuardControlTx         = clientmetric.NewCounter("peerguard_control_tx")
	metricPeerGuardTransportDrop     = clientmetric.NewCounter("peerguard_transport_dropped_rx")
	metricPeerGuardIngressDrops      = clientmetric.NewCounter("peerguard_ingress_drops")
	metricPeerGuardICMPUnreachableTx = clientmetric.NewCounter("peerguard_icmp_unreachable_tx")
)

func (d *peerIO) dropPending(n uint64) {
	d.pendingDrops.Add(n)
	metricPeerGuardPendingDrops.Add(int64(n))
}
func (d *peerIO) dropSource() {
	d.sourceDrops.Add(1)
	metricPeerGuardSourceDrops.Add(1)
}
func (d *peerIO) sendFailed() {
	d.sendErrors.Add(1)
	metricPeerGuardSendErrors.Add(1)
}

type PeerDatapathStats struct{ ControlTransmits, SourceDrops, PendingDrops, SendErrors, IngressDrops uint64 }

func (d *peerIO) Stats() PeerDatapathStats {
	return PeerDatapathStats{d.controlSent.Load(), d.sourceDrops.Load(), d.pendingDrops.Load(), d.sendErrors.Load(), d.ingressDrops.Load()}
}
func (d *peerIO) Errors() <-chan error { return d.errors }
func (d *peerIO) fail(err error) {
	if err == nil || d.ctx.Err() != nil {
		return
	}

	select {
	case d.errors <- err:
	default:
	}
	d.cancel()
	d.tun.Close()
	d.c.Bind().Close()
}
func (d *peerIO) Close() {
	d.closeOnce.Do(func() { d.cancel(); d.tun.Close(); d.c.Bind().Close(); d.wg.Wait() })
}

// datapathSlab wraps a pooled 128 KiB I/O slab shared across TX and RX and
// across PeerDatapath instances so running multiple concurrent tailnets does
// not multiply 128 KiB slab pool memory by N.
type datapathSlab struct {
	b []byte
}

// sharedDatapathSlabPool is a process-wide bounded freelist + sync.Pool for
// 128 KiB datapathSlab objects. Its freelist capacity respects slabFreelistCap
// (16 on iOS, 64 elsewhere).
type sharedDatapathSlabPool struct {
	free chan *datapathSlab
	pool sync.Pool
}

var globalDatapathSlabPool = &sharedDatapathSlabPool{
	free: make(chan *datapathSlab, slabFreelistCap()),
}

func (p *sharedDatapathSlabPool) get() *datapathSlab {
	select {
	case s := <-p.free:
		return s
	default:
	}
	if v := p.pool.Get(); v != nil {
		return v.(*datapathSlab)
	}
	return &datapathSlab{b: make([]byte, datapathSlabSize)}
}

func (p *sharedDatapathSlabPool) put(s *datapathSlab) {
	if s == nil {
		return
	}
	select {
	case p.free <- s:
	default:
		p.pool.Put(s)
	}
}

type datapathBuffer struct {
	slabObj     *datapathSlab
	slab        []byte
	tunPackets  []tun.ReadPacket
	wirePackets []conn.ReceivedPacket
	n           int
	free        chan *datapathBuffer
}

const datapathSlabSize = 2 * (1<<16 - 1)
const datapathBatchSize = 128

// datapathLaneBatch is the number of reader batches an executor turn may
// combine and the slab credit count per reader. It bounds in-flight payload
// per direction and the per-turn crypto vector width together with
// datapathBatchSize and the slab size.
const datapathLaneBatch = 4

func slabFreelistCap() int {
	if runtime.GOOS == "ios" {
		return 16
	}
	return 64
}

func txSmallFreelistCap() int {
	if runtime.GOOS == "ios" {
		return 64
	}
	return 256
}

func newDatapathBuffer(free chan *datapathBuffer) *datapathBuffer {
	return &datapathBuffer{slab: make([]byte, datapathSlabSize), tunPackets: make([]tun.ReadPacket, datapathBatchSize), wirePackets: make([]conn.ReceivedPacket, datapathBatchSize), free: free}
}

func newWireBuffer(free chan *datapathBuffer) *datapathBuffer {
	return &datapathBuffer{slab: make([]byte, datapathSlabSize), wirePackets: make([]conn.ReceivedPacket, datapathBatchSize), free: free}
}

// pool returns a bounded slab credit pool for one reader. The TX reader uses
// datapathLaneBatch credits so the TX executor can combine several reader
// batches into wider crypto vectors instead of serializing per small batch.
func (d *peerIO) pool() chan *datapathBuffer {
	return d.poolN(datapathLaneBatch)
}
func (d *peerIO) poolN(n int) chan *datapathBuffer {
	free := make(chan *datapathBuffer, n)
	for range n {
		free <- newWireBuffer(free)
	}
	return free
}
func (d *peerIO) release(b *datapathBuffer) {
	select {
	case b.free <- b:
	case <-d.ctx.Done():
	}
}
func (d *peerIO) dropIngress(n uint64) {
	d.ingressDrops.Add(n)
	metricPeerGuardIngressDrops.Add(int64(n))
}

// readTUN reads one TUN queue, including the injected-packet queue, and
// dispatches plaintext directly to each active peer's bounded TX queue.
// A full or stalled peer queue drops only that peer's excess plaintext at
// admission (tail-drop) without blocking readTUN or stalling other peers.
func (d *peerIO) readTUN(l *PeerDatapath, q tun.Queue) {
	readBuf := d.getTXSlab()
	defer func() { d.putTXSlab(readBuf) }()

	var (
		cachedKey  key.NodePublic
		cachedPeer *livePeer
		peerKeys   [datapathBatchSize]key.NodePublic
		peerPtrs   [datapathBatchSize]*livePeer
		validMask  [datapathBatchSize]bool
	)

	lookupPeer := func(k key.NodePublic) *livePeer {
		if k == cachedKey && cachedPeer != nil && !cachedPeer.retired.Load() {
			return cachedPeer
		}
		p := l.dir.lookupKey(k)
		if p != nil && !p.retired.Load() {
			cachedKey, cachedPeer = k, p
			return p
		}
		return nil
	}

	for {
		if d.ctx.Err() != nil {
			return
		}
		n, err := q.Read(readBuf.slab, readBuf.tunPackets)
		readBuf.n = n
		if n > 0 {
			destPtr := l.destination.Load()
			if destPtr != nil && *destPtr != nil {
				destFn := *destPtr
				if n == 1 {
					meta := readBuf.tunPackets[0]
					_, dst, _, ok := datapathIP(readBuf.slab[meta.Offset : meta.Offset+meta.Size])
					if ok {
						if k, ok := destFn(dst); ok {
							p := lookupPeer(k)
							if p == nil {
								d.requestColdSingle(l, k, readBuf.slab, meta)
							} else if !p.handle.IsRetired() {
								if txPacketHeadroom+meta.Size+31 <= txSmallBufSize {
									sb := d.getTXSmall()
									copy(sb.buf[txPacketHeadroom:], readBuf.slab[meta.Offset:meta.Offset+meta.Size])
									sb.packets[0] = core.Packet{
										Buffer: sb.buf[:txPacketHeadroom+meta.Size+31],
										Offset: txPacketHeadroom,
										Size:   meta.Size,
									}
									sb.n = 1
									p.enqueueTX(l, txWorkItem{kind: txWorkSmall, small: sb})
								} else {
									p.enqueueTX(l, txWorkItem{kind: txWorkSlab, slab: readBuf})
									readBuf = d.getTXSlab()
								}
							}
						}
					}
				} else {
					var (
						singlePeer *livePeer
						prevDst    netip.Addr
						prevKey    key.NodePublic
						prevKeyOK  bool
						prevPeer   *livePeer
					)
					allSameActive := true
					anyValid := false
					for i := range n {
						meta := readBuf.tunPackets[i]
						_, dst, _, ok := datapathIP(readBuf.slab[meta.Offset : meta.Offset+meta.Size])
						if !ok {
							validMask[i] = false
							allSameActive = false
							continue
						}
						var k key.NodePublic
						var p *livePeer
						if dst == prevDst && prevDst.IsValid() {
							ok = prevKeyOK
							k = prevKey
							p = prevPeer
						} else {
							k, ok = destFn(dst)
							prevDst = dst
							prevKey = k
							prevKeyOK = ok
							if ok {
								p = lookupPeer(k)
							}
							prevPeer = p
						}
						if !ok {
							validMask[i] = false
							allSameActive = false
							continue
						}
						anyValid = true
						validMask[i] = true
						peerKeys[i] = k
						peerPtrs[i] = p
						if p == nil || p.handle.IsRetired() {
							allSameActive = false
						} else if singlePeer == nil {
							singlePeer = p
						} else if singlePeer != p {
							allSameActive = false
						}
					}
					if anyValid {
						if allSameActive && singlePeer != nil {
							if sb := d.tryCompactToSmall(readBuf.slab, readBuf.tunPackets[:n]); sb != nil {
								singlePeer.enqueueTX(l, txWorkItem{kind: txWorkSmall, small: sb})
							} else {
								// Zero-copy fast path: entire read batch goes to one active peer.
								singlePeer.enqueueTX(l, txWorkItem{kind: txWorkSlab, slab: readBuf})
								readBuf = d.getTXSlab()
							}
						} else {
							d.dispatchMixedBatch(l, readBuf, n, validMask[:n], peerKeys[:n], peerPtrs[:n])
						}
					}
					clear(peerPtrs[:n])
				}
			}
		}
		if err != nil {
			if d.ctx.Err() == nil {
				d.fail(err)
			}
			return
		}
	}
}

func (d *peerIO) requestColdSingle(l *PeerDatapath, k key.NodePublic, slab []byte, meta tun.ReadPacket) {
	b := make([]byte, txPacketHeadroom+meta.Size+31)
	copy(b[txPacketHeadroom:], slab[meta.Offset:meta.Offset+meta.Size])
	req := liveActivation{
		key:     k,
		packets: []core.Packet{{Buffer: b, Offset: txPacketHeadroom, Size: meta.Size}},
	}
	select {
	case l.activation <- req:
	default:
		d.dropPending(1)
	}
}

// tryCompactToSmall copies a small multi-packet batch into a pooled
// txSmallBuffer when packet count and total framed bytes fit, avoiding pinning
// a 128 KiB slab for a handful of small packets (e.g. TCP ACKs or short RPCs).
func (d *peerIO) tryCompactToSmall(slab []byte, metas []tun.ReadPacket) *txSmallBuffer {
	if len(metas) == 0 || len(metas) > txSmallMaxPackets {
		return nil
	}
	total := 0
	for _, meta := range metas {
		total += txPacketHeadroom + meta.Size + 31
		if total > txSmallBufSize {
			return nil
		}
	}
	sb := d.getTXSmall()
	off := 0
	for i, meta := range metas {
		pktEnd := off + txPacketHeadroom + meta.Size + 31
		copy(sb.buf[off+txPacketHeadroom:], slab[meta.Offset:meta.Offset+meta.Size])
		sb.packets[i] = core.Packet{
			Buffer: sb.buf[off:pktEnd:pktEnd],
			Offset: txPacketHeadroom,
			Size:   meta.Size,
		}
		off = pktEnd
	}
	sb.n = len(metas)
	return sb
}

type mixedActiveSlot struct {
	peer     *livePeer
	small    *txSmallBuffer
	smallOff int
	buf      *datapathBuffer
}

// dispatchMixedBatch splits a multi-peer TUN read into per-peer independent
// pooled buffers so a slow peer never pins another peer's slab. Each peer
// starts in a 4 KiB txSmallBuffer and promotes to a 128 KiB slab only if its
// packets in this read exceed txSmallBufSize or txSmallMaxPackets.
func (d *peerIO) dispatchMixedBatch(l *PeerDatapath, readBuf *datapathBuffer, n int, valid []bool, keys []key.NodePublic, peers []*livePeer) {
	var (
		cold       map[key.NodePublic][]core.Packet
		activeArr  [8]mixedActiveSlot
		activeN    int
		activeMore map[*livePeer]*mixedActiveSlot
	)
	for i := range n {
		if !valid[i] {
			continue
		}
		meta := readBuf.tunPackets[i]
		p := peers[i]
		if p == nil {
			if cold == nil {
				cold = make(map[key.NodePublic][]core.Packet)
			}
			b := make([]byte, txPacketHeadroom+meta.Size+31)
			copy(b[txPacketHeadroom:], readBuf.slab[meta.Offset:meta.Offset+meta.Size])
			cold[keys[i]] = append(cold[keys[i]], core.Packet{Buffer: b, Offset: txPacketHeadroom, Size: meta.Size})
			continue
		}
		if p.retired.Load() || p.handle.IsRetired() {
			continue
		}
		var slot *mixedActiveSlot
		for j := range activeN {
			if activeArr[j].peer == p {
				slot = &activeArr[j]
				break
			}
		}
		if slot == nil && activeMore != nil {
			slot = activeMore[p]
		}
		if slot == nil {
			if activeN < len(activeArr) {
				activeArr[activeN] = mixedActiveSlot{peer: p}
				slot = &activeArr[activeN]
				activeN++
			} else {
				if activeMore == nil {
					activeMore = make(map[*livePeer]*mixedActiveSlot)
				}
				slot = &mixedActiveSlot{peer: p}
				activeMore[p] = slot
			}
		}

		needBytes := txPacketHeadroom + meta.Size + 31
		if slot.buf == nil {
			if needBytes <= txSmallBufSize && (slot.small == nil || (slot.smallOff+needBytes <= txSmallBufSize && slot.small.n < txSmallMaxPackets)) {
				if slot.small == nil {
					slot.small = d.getTXSmall()
					slot.smallOff = 0
				}
				pktStart := slot.smallOff
				pktEnd := pktStart + needBytes
				copy(slot.small.buf[pktStart+txPacketHeadroom:], readBuf.slab[meta.Offset:meta.Offset+meta.Size])
				slot.small.packets[slot.small.n] = core.Packet{
					Buffer: slot.small.buf[pktStart:pktEnd:pktEnd],
					Offset: txPacketHeadroom,
					Size:   meta.Size,
				}
				slot.small.n++
				slot.smallOff = pktEnd
				continue
			}
			// Flush any accumulated small buffer first to preserve packet order,
			// then promote this peer to a full 128 KiB slab for the remaining packets.
			if slot.small != nil {
				if slot.small.n > 0 {
					p.enqueueTX(l, txWorkItem{kind: txWorkSmall, small: slot.small})
				} else {
					d.putTXSmall(slot.small)
				}
				slot.small = nil
				slot.smallOff = 0
			}
			slot.buf = d.getTXSlab()
		}

		dstBuf := slot.buf
		// Pack with tun.ReadPacketSpacing headroom so txWorker can encrypt in place.
		off := txPacketHeadroom
		if dstBuf.n > 0 {
			prev := dstBuf.tunPackets[dstBuf.n-1]
			off = prev.Offset + prev.Size + 31 + txPacketHeadroom
		}
		if off+meta.Size+31 > len(dstBuf.slab) || dstBuf.n >= len(dstBuf.tunPackets) {
			p.enqueueTX(l, txWorkItem{kind: txWorkSlab, slab: dstBuf})
			dstBuf = d.getTXSlab()
			slot.buf = dstBuf
			off = txPacketHeadroom
		}
		copy(dstBuf.slab[off:], readBuf.slab[meta.Offset:meta.Offset+meta.Size])
		dstBuf.tunPackets[dstBuf.n] = tun.ReadPacket{Offset: off, Size: meta.Size}
		dstBuf.n++
	}
	for k, pkts := range cold {
		select {
		case l.activation <- liveActivation{key: k, packets: pkts}:
		default:
			d.dropPending(uint64(len(pkts)))
		}
	}
	flushSlot := func(slot *mixedActiveSlot) {
		if slot.small != nil {
			if slot.small.n > 0 {
				slot.peer.enqueueTX(l, txWorkItem{kind: txWorkSmall, small: slot.small})
			} else {
				d.putTXSmall(slot.small)
			}
		}
		if slot.buf != nil {
			if slot.buf.n > 0 {
				slot.peer.enqueueTX(l, txWorkItem{kind: txWorkSlab, slab: slot.buf})
			} else {
				d.putTXSlab(slot.buf)
			}
		}
	}
	for j := range activeN {
		flushSlot(&activeArr[j])
	}
	for _, slot := range activeMore {
		flushSlot(slot)
	}
}
func (d *peerIO) readWire(fn conn.ReceiveFunc) {
	free := d.poolN(2 * datapathLaneBatch)
	for {
		var b *datapathBuffer
		select {
		case b = <-free:
		case <-d.ctx.Done():
			return
		}
		n, err := fn(b.slab, b.wirePackets)
		b.n = n
		if n > 0 {
			// Wire ingress never sheds load at admission: a full event queue
			// blocks the reader (kernel socket buffers absorb bursts) rather
			// than dropping authenticated traffic.
			select {
			case d.rxEvents <- laneEvent{kind: eventWork, work: b}:
			case <-d.ctx.Done():
				return
			}
		} else {
			d.release(b)
		}
		if err != nil {
			if d.ctx.Err() == nil {
				d.fail(err)
			}
			return
		}
	}
}
func datapathSourceAllowed(src netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(src) {
			return true
		}
	}
	return false
}

// Validate IP lengths/IHL and trim authenticated padding before source policy
// or tstun NAT/filter interception. Reject unsupported IPv6 jumbograms.
func datapathIP(b []byte) (src, dst netip.Addr, n int, ok bool) {
	if len(b) == 0 {
		return
	}
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return
		}
		ihl := int(b[0]&15) * 4
		n = int(binary.BigEndian.Uint16(b[2:4]))
		if ihl < 20 || n < ihl || n > len(b) {
			return
		}
		src = netip.AddrFrom4([4]byte(b[12:16]))
		dst = netip.AddrFrom4([4]byte(b[16:20]))
	case 6:
		if len(b) < 40 {
			return
		}
		n = 40 + int(binary.BigEndian.Uint16(b[4:6]))
		if n > len(b) || (n == 40 && b[6] == 0) {
			return // No IPv6 jumbogram/hop-by-hop payload with a zero length.
		}
		src = netip.AddrFrom16([16]byte(b[8:24]))
		dst = netip.AddrFrom16([16]byte(b[24:40]))
	default:
		return
	}
	ok = true
	return
}

func (d *peerIO) sendControl(handle *PeerHandle, v core.Packet) {
	if v.Size > 0 {
		d.controlSent.Add(1)
		metricPeerGuardControlTx.Add(1)
		if err := d.c.SendToPeer(handle, [][]byte{v.Buffer[:v.Offset+v.Size]}, v.Offset); err != nil {
			d.sendFailed()
		}
	}
}
