// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net/netip"
	"syscall"

	"tailscale.com/net/fastpath"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/nettype"
)

// fastPathCore returns the external data plane, or [fastpath.Disabled].
func (c *Conn) fastPathCore() fastpath.Core { return fastpath.Or(c.fastPath) }

// setFastPathObserver calls store, which installs (on) or removes (!on) a
// callback that must see every packet. While it is installed, b keeps the
// external data plane from handling packets: it is set before the store and
// cleared after it.
func (c *Conn) setFastPathObserver(b fastpath.Block, on bool, store func()) {
	// The mutex keeps an install and a removal from ending up with the callback
	// of one and the block of the other.
	c.fastPathObserverMu.Lock()
	defer c.fastPathObserverMu.Unlock()
	if on {
		c.fastPathCore().SetBlock(b, true)
	}
	store()
	if !on {
		c.fastPathCore().SetBlock(b, false)
	}
}

// adoptUDP hands a new socket to the external data plane. It is the adopt func of
// [RebindingUDPConn].
func (c *Conn) adoptUDP(network string, pc nettype.PacketConn) nettype.PacketConn {
	pc = c.fastPathCore().AdoptUDP(network, pc)
	// Closing the previous socket withdrew all paths of its family. Make the
	// endpoints publish theirs again although nothing changed for them.
	c.fastPathSocketGen.Add(1)
	return pc
}

// parkFastPathUDPLocked stops the wakeups by incoming packets if nothing can need
// them. Without a private key, WireGuard and disco packets are dropped, but a
// netcheck that is still running needs its STUN replies: without them it would
// take UDP for blocked and probe all DERP regions over HTTPS.
//
// c.mu must be held.
func (c *Conn) parkFastPathUDPLocked() {
	if c.privateKey.IsZero() && c.everHadKey && !c.endpointsUpdateActive {
		c.fastPathCore().ParkUDP(true)
	}
}

// onFastPathDisabled goes back to plain sockets after the external data plane has
// ended. The paths have to be established anew.
func (c *Conn) onFastPathDisabled() {
	c.Rebind()
	c.ReSTUN("fastpath-off")
}

// endpointFastPath is the state of an [endpoint] in the external data plane. It is
// guarded by endpoint.mu.
type endpointFastPath struct {
	path   fastpath.Path // nil if not open
	closed bool          // the endpoint was deleted, never open path again

	// What was last published. addr is invalid if nothing is.
	addr      netip.AddrPort
	until     mono.Time
	socketGen int64  // Conn.fastPathSocketGen
	token     uint32 // identifies the publications of one addr in send errors

	stats fastpath.PathStats // counters of path that were already accounted for
	is6   bool               // family of the last addr, for the sent packets

	lastRecv mono.AtomicTime // like endpoint.lastRecvWG; not guarded by endpoint.mu
}

// lastRecv returns the time of the last packet for WireGuard from de, whoever
// handled it. Like lastRecvWG it is only accurate to about 10 seconds.
func (de *endpoint) lastRecv() mono.Time {
	return max(de.lastRecvWG.Load(), de.fp.lastRecv.Load())
}

// publishFastPathLocked tells the external data plane to which address it may send
// de's packets, and until when. It must be called at the end of every section
// under de.mu that may have changed one of its inputs.
//
// Calling the data plane with de.mu and possibly c.mu held is safe, as it never
// waits for Go code.
//
// de.mu must be held.
func (de *endpoint) publishFastPathLocked() {
	if de.c == nil || de.c.fastPath == nil {
		return
	}
	if de.fp.closed || de.isWireguardOnly || de.heartbeatDisabled {
		// The latter two extend the trust in their address in noteRecvActivity,
		// so all their data must come through Go.
		de.closeFastPathLocked()
		return
	}
	now := mono.Now()
	ap := de.bestAddr.ap
	// Without a heartbeat nobody would refresh the trust. The next packet must go
	// through send, which starts the heartbeat again.
	if !de.bestAddr.isDirect() || !now.Before(de.trustBestAddrUntil) || de.expired ||
		de.heartBeatTimer == nil || ap.Addr().Zone() != "" {
		de.withdrawFastPathLocked()
		return
	}
	fp := &de.fp
	socketGen := de.c.fastPathSocketGen.Load()
	if fp.addr == ap && fp.until == de.trustBestAddrUntil && fp.socketGen == socketGen {
		return
	}
	if fp.path == nil {
		fp.path = de.c.fastPath.OpenPath(de.publicKey, func(token uint32, errno syscall.Errno) {
			de.c.fastPathSendError(de, token, errno)
		})
		if fp.path == nil {
			return
		}
		fp.stats = fastpath.PathStats{}
	}
	if fp.addr != ap {
		fp.token++
	}
	fp.addr, fp.until, fp.socketGen, fp.is6 = ap, de.trustBestAddrUntil, socketGen, ap.Addr().Is6()
	fp.path.Set(ap, fp.token, de.trustBestAddrUntil.Sub(now))
}

// withdrawFastPathLocked ends the sending by the external data plane.
//
// de.mu must be held.
func (de *endpoint) withdrawFastPathLocked() {
	if !de.fp.addr.IsValid() {
		return
	}
	de.fp.path.Withdraw()
	de.fp.addr = netip.AddrPort{}
	// Account for the packets now, before the address family may change.
	de.pullFastPathLocked()
}

// closeFastPathLocked ends the handling of de's packets by the external data
// plane, in both directions.
//
// de.mu must be held.
func (de *endpoint) closeFastPathLocked() {
	if de.fp.path == nil {
		return
	}
	de.withdrawFastPathLocked()
	de.pullFastPathLocked()
	de.fp.path.Close()
	de.fp.path = nil
}

// deleteFastPath is closeFastPathLocked for good: late goroutines of de cannot
// open the path again.
func (de *endpoint) deleteFastPath() {
	de.mu.Lock()
	defer de.mu.Unlock()
	de.fp.closed = true
	de.closeFastPathLocked()
}

// pullFastPathLocked updates de's activity times and the metrics with the packets
// that the external data plane handled. It never extends the trust in an address
// and arms no timer.
//
// de.mu must be held.
func (de *endpoint) pullFastPathLocked() {
	fp := &de.fp
	if fp.path == nil {
		return
	}
	st := fp.path.Stats()
	now := mono.Now()
	// A zero lastSendExt means that de was reset: packets from before must not
	// make it look active.
	if st.TxAge != fastpath.Never && !de.lastSendExt.IsZero() {
		at := now.Add(-st.TxAge)
		de.lastSendExt = max(de.lastSendExt, at)
		de.lastSendAny = max(de.lastSendAny, at)
	}
	if st.RxAge != fastpath.Never {
		at := now.Add(-st.RxAge)
		// Receivers store to it without de.mu. lastRecvWG stays as it is: it also
		// decides how often noteRecvActivity asks for a check of the peer.
		de.lastRecvUDPAny.StoreLater(at)
		fp.lastRecv.StoreLater(at)
	}
	if m := de.c.metrics; m != nil {
		outPkts, outBytes := &m.outboundPacketsIPv4Total, &m.outboundBytesIPv4Total
		if fp.is6 {
			outPkts, outBytes = &m.outboundPacketsIPv6Total, &m.outboundBytesIPv6Total
		}
		outPkts.Add(int64(st.TxPkts - fp.stats.TxPkts))
		outBytes.Add(int64(st.TxBytes - fp.stats.TxBytes))
		m.inboundPacketsIPv4Total.Add(int64(st.Rx4Pkts - fp.stats.Rx4Pkts))
		m.inboundBytesIPv4Total.Add(int64(st.Rx4Bytes - fp.stats.Rx4Bytes))
		m.inboundPacketsIPv6Total.Add(int64(st.Rx6Pkts - fp.stats.Rx6Pkts))
		m.inboundBytesIPv6Total.Add(int64(st.Rx6Bytes - fp.stats.Rx6Bytes))
	}
	fp.stats = st
}

// fastPathSendError handles a send error of the external data plane, which has
// stopped sending to de until the next publication. token identifies the address.
// It does what [endpoint.send] and [Conn.sendUDPBatch] do for their errors.
func (c *Conn) fastPathSendError(de *endpoint, token uint32, errno syscall.Errno) {
	de.mu.Lock()
	if token != de.fp.token || !de.fp.addr.IsValid() {
		de.mu.Unlock()
		return // about an address that is not in use any more
	}
	addr := epAddr{ap: de.fp.addr}
	// Withdraw it explicitly, as it may have been published again since the error.
	// The next publication is then not taken for unchanged.
	de.withdrawFastPathLocked()
	de.mu.Unlock()

	if isBadEndpointErr(errno) {
		de.noteBadEndpoint(addr)
	}
	c.maybeRebindOnWriteError(errno)
}
