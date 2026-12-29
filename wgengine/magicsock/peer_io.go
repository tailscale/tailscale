// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"context"
	"encoding/binary"
	"net/netip"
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
	txEvents                                           chan laneEvent
	rxEvents                                           chan laneEvent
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
	metricPeerGuardPendingDrops  = clientmetric.NewCounter("peerguard_pending_drops")
	metricPeerGuardSourceDrops   = clientmetric.NewCounter("peerguard_source_drops")
	metricPeerGuardSendErrors    = clientmetric.NewCounter("peerguard_send_errors")
	metricPeerGuardControlTx     = clientmetric.NewCounter("peerguard_control_tx")
	metricPeerGuardTransportDrop = clientmetric.NewCounter("peerguard_transport_dropped_rx")
	metricPeerGuardIngressDrops  = clientmetric.NewCounter("peerguard_ingress_drops")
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

type datapathBuffer struct {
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

func newDatapathBuffer(free chan *datapathBuffer) *datapathBuffer {
	return &datapathBuffer{slab: make([]byte, datapathSlabSize), tunPackets: make([]tun.ReadPacket, datapathBatchSize), wirePackets: make([]conn.ReceivedPacket, datapathBatchSize), free: free}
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
		free <- newDatapathBuffer(free)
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

// readTUN reads one TUN queue, including the injected-packet queue, with its
// own bounded slab credits. Every queue's reader feeds the shared TX
// executor; per-queue readers keep kernel queues drained independently.
// The plaintext handoff is bounded with tail-drop at admission: a full
// crypto ingress drops the incoming plaintext batch and immediately
// recycles its slab. Overload is shed as recoverable end-to-end loss while
// the queues and latency stay short; packets admitted here are never
// dropped downstream of crypto, whose committed nonces are unrecoverable.
func (d *peerIO) readTUN(q tun.Queue) {
	free := d.pool()
	for {
		var b *datapathBuffer
		select {
		case b = <-free:
		case <-d.ctx.Done():
			return
		}
		n, err := q.Read(b.slab, b.tunPackets)
		b.n = n
		if n > 0 {
			// The lane event channel IS the plaintext admission FIFO: full means
			// drop-and-release at admission (recoverable end-to-end loss) while
			// queues and latency stay short; admitted plaintext is never dropped
			// downstream of crypto, whose committed nonces are unrecoverable.
			if !d.nbsend(d.txEvents, laneEvent{kind: eventWork, work: b}) {
				d.dropIngress(uint64(n))
				d.release(b)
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
func (d *peerIO) readWire(fn conn.ReceiveFunc) {
	free := d.pool()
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
