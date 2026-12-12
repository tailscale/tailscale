// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/tstime/mono"
	"tailscale.com/util/clientmetric"
)

var (
	metricLossMitTxRetrans      = clientmetric.NewCounter("magicsock_lossmit_tx_retrans")
	metricLossMitTxDups         = clientmetric.NewCounter("magicsock_lossmit_tx_dups")
	metricLossMitRxDups         = clientmetric.NewCounter("magicsock_lossmit_rx_dups")
	metricLossMitRxRecovered    = clientmetric.NewCounter("magicsock_lossmit_rx_recovered")
	metricLossMitRxHoldTimeouts = clientmetric.NewCounter("magicsock_lossmit_rx_hold_timeouts")
)

// Opt-in per-peer packet-loss mitigation for high-loss / asymmetric P2P UDP
// paths (see https://github.com/tailscale/tailscale/issues/23151).
//
// Wire format uses a 2-byte magic prefix (0x74, 0x52 = "tR") whose first byte
// has bit 6 set (0x74 & 0xC0 == 0x40), guaranteeing zero overlap with:
//   - STUN binding packets (msg[0]&0xC0 == 0)
//   - Geneve-encapsulated peer-relay packets (msg[0]&0xC0 == 0)
//   - WireGuard packets (msg[0] in 0x01..0x04)
//   - Tailscale DISCO packets (msg[0] == 0x54)
//
// Unmodified Tailscale peers never reply to PROBE packets, so links to
// unmodified peers remain 100% standard naked WireGuard.
const (
	lossMitMagic0 = 0x74 // 't'
	lossMitMagic1 = 0x52 // 'R'

	lossMitKindData     = 0x01
	lossMitKindAck      = 0x02
	lossMitKindProbe    = 0x03
	lossMitKindProbeAck = 0x04

	lossMitProtoVersion = 0x01

	lossMitMinLen        = 12
	lossMitDataHeaderLen = 12 // magic(2) + kind(1) + flags(1) + sessionID(4) + seq(4)
	lossMitAckLen        = 78 // magic(2) + kind(1) + flags(1) + sessionID(4) + highSeq(4) + rxLossPermille(2) + bitmap(64)
	lossMitProbeLen      = 12 // magic(2) + kind(1) + ver(1) + sessionID(4) + caps(4)

	lossMitFlagRetransmit    = 1 << 0
	lossMitFlagSmallDup      = 1 << 1
	lossMitFlagArqEnabled    = 1 << 2
	lossMitFlagBypassReorder = 1 << 3
	// Bits 4..5 encode (dupCopies - 1) in [0..3] so receivers can compute true
	// raw channel loss even while small-packet duplication masks packet drops.
	lossMitFlagDupShift = 4
	lossMitFlagDupMask  = 0x3 << lossMitFlagDupShift

	lossMitCapDupSmall    = 1 << 0
	lossMitCapSelectiveAQ = 1 << 1
	lossMitCapForceOn     = 1 << 2

	// Small WireGuard packet threshold (bytes): covers TCP ACKs (~84-112B),
	// WireGuard handshakes (92B/148B), keepalives (32B), DNS, and interactive SSH.
	lossMitSmallPktThreshold  = 280
	lossMitBypassReorderBytes = 160 // inner TCP ACKs / WG handshakes never wait behind data gaps

	lossMitTxRingSize    = 1024
	lossMitTxRingMask    = lossMitTxRingSize - 1
	lossMitRxRingSize    = 1024
	lossMitRxRingMask    = lossMitRxRingSize - 1
	lossMitDedupSize     = 65536
	lossMitDedupMask     = lossMitDedupSize - 1
	lossMitAckBitmapBits = 512

	lossMitGapThreshold    = 3 // tolerate minor natural UDP reordering before fast-retransmitting
	lossMitMaxRetries      = 3
	lossMitMaxPktAge       = 350 * time.Millisecond
	lossMitMinRetransGap   = 15 * time.Millisecond
	lossMitMaxHoldCap      = 200 * time.Millisecond
	lossMitMinHold         = 45 * time.Millisecond
	lossMitProbeInterval   = 5 * time.Second
	lossMitTickInterval    = 4 * time.Millisecond
	lossMitIdleStopAfter   = 30 * time.Second
	lossMitMaxTrackedAddrs = 8
	lossMitUnansExpirePkts = 24
	lossMitUnansExpireDur  = 3 * time.Second

	receiveLossMitName = "ReceiveLossMit"
)

type lossMitMode int

const (
	lossMitOff lossMitMode = iota
	lossMitAuto
	lossMitOn
	lossMitDupOnly
)

func (m lossMitMode) String() string {
	switch m {
	case lossMitAuto:
		return "auto"
	case lossMitOn:
		return "on"
	case lossMitDupOnly:
		return "dup"
	default:
		return "off"
	}
}

func currentLossMitMode() lossMitMode {
	switch strings.ToLower(strings.TrimSpace(debugLossMitigation())) {
	case "auto":
		return lossMitAuto
	case "on", "1", "true", "arq":
		return lossMitOn
	case "dup", "duponly":
		return lossMitDupOnly
	default:
		return lossMitOff
	}
}

func lossMitEnabled() bool {
	return currentLossMitMode() != lossMitOff
}

func isLossMitPacket(msg []byte) bool {
	return len(msg) >= lossMitMinLen && msg[0] == lossMitMagic0 && msg[1] == lossMitMagic1
}

type lossMitRxPacket struct {
	ep  *endpoint
	buf []byte // pooled slice of cap >= len; return to lossMitBufPool after copying into slab
}

var lossMitBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 2048)
		return &b
	},
}

func getLossMitBuf(n int) []byte {
	bp := lossMitBufPool.Get().(*[]byte)
	b := *bp
	if cap(b) < n {
		b = make([]byte, n)
	} else {
		b = b[:n]
	}
	return b
}

func putLossMitBuf(b []byte) {
	if cap(b) > 8192 {
		return
	}
	b = b[:0]
	lossMitBufPool.Put(&b)
}

func randNonZeroUint32() uint32 {
	var b [4]byte
	for {
		_, _ = rand.Read(b[:])
		if v := binary.BigEndian.Uint32(b[:]); v != 0 {
			return v
		}
	}
}

type lossMitTxSlot struct {
	seq         uint32
	sentAt      mono.Time
	lastRetrans mono.Time
	retries     uint8
	acked       bool
	pkt         []byte // framed [12B header + WG payload]
}

type lossMitRxSlot struct {
	seq       uint32
	arrivedAt mono.Time
	pkt       []byte // raw WG payload (owned, pooled or reused)
}

// peerLossMit holds per-peer loss-mitigation state attached lazily to an endpoint.
type peerLossMit struct {
	ep        *endpoint
	mode      lossMitMode
	sendUDPFn func(netip.AddrPort, []byte) (bool, error) // optional override for tests; nil uses ep.c.sendUDPStd

	// Peer capability state (protected by capMu). Supports simultaneous
	// dual-stack (IPv4 + IPv6) asymmetric paths without flapping or probe storms.
	capMu           sync.Mutex
	txAddr          netip.AddrPort               // last outbound direct UDP addr used by sendBatch
	verifiedAddrs   map[netip.AddrPort]mono.Time // verified peer addr -> last heard timestamp
	lastProbeByAddr map[netip.AddrPort]mono.Time // per-addr probe rate limiting
	loggedActive    map[netip.AddrPort]bool      // log activation once per (peer, addr)
	peerCaps        atomic.Uint32
	lastActivity    mono.Time
	unansweredTx    uint32
	firstUnansAt    mono.Time
	tickerRunning   bool
	stopCh          chan struct{}

	// TX state (protected by txMu).
	txMu               sync.Mutex
	txSessionID        uint32
	txSeq              uint32
	txRing             [lossMitTxRingSize]lossMitTxSlot
	txHighAcked        uint32
	txArqActive        bool          // hysteresis state for auto-mode Tier 2 ARQ
	peerRxLossPermille atomic.Uint32 // reported by peer's ACK (0..1000)
	srttMs             int64         // smoothed RTT estimate in ms
	srttInit           bool

	// RX state (protected by rxMu).
	rxMu            sync.Mutex
	rxSessionID     uint32
	rxInitialized   bool
	rxNextDeliver   uint32
	rxHighSeq       uint32
	rxSeen          [lossMitDedupSize]uint32
	rxReorder       [lossMitRxRingSize]lossMitRxSlot
	rxBufferedCount int
	rxLastSrc       netip.AddrPort
	rxAckDirty      bool
	rxLastAckSent   mono.Time

	// Inbound loss estimator (protected by rxMu).
	rxWinStartSeq      uint32
	rxWinDupCopiesSent uint32 // sum of extra (copies-1) advertised by non-retrans pkts in window
	rxWinArrivedCopies uint32 // total non-retrans wire copies received in window (incl. dups)
	rxWinSamples       uint32
	rxWinLastTime      mono.Time
	rxLossPermille     atomic.Uint32 // 0..1000
}

func newPeerLossMit(ep *endpoint, mode lossMitMode) *peerLossMit {
	return &peerLossMit{
		ep:          ep,
		mode:        mode,
		txSessionID: randNonZeroUint32(),
		srttMs:      50,
	}
}

func (de *endpoint) getOrInitLossMit() *peerLossMit {
	mode := currentLossMitMode()
	if mode == lossMitOff {
		return nil
	}
	if lm := de.lossMit.Load(); lm != nil {
		return lm
	}
	lm := newPeerLossMit(de, mode)
	if de.lossMit.CompareAndSwap(nil, lm) {
		return lm
	}
	return de.lossMit.Load()
}

func (lm *peerLossMit) close() {
	lm.capMu.Lock()
	if lm.stopCh != nil {
		close(lm.stopCh)
		lm.stopCh = nil
		lm.tickerRunning = false
	}
	lm.txAddr = netip.AddrPort{}
	clear(lm.verifiedAddrs)
	clear(lm.lastProbeByAddr)
	clear(lm.loggedActive)
	lm.unansweredTx = 0
	lm.firstUnansAt = 0
	lm.capMu.Unlock()

	lm.rxMu.Lock()
	for i := range lm.rxReorder {
		if lm.rxReorder[i].pkt != nil {
			putLossMitBuf(lm.rxReorder[i].pkt)
			lm.rxReorder[i].pkt = nil
		}
		lm.rxReorder[i].seq = 0
	}
	lm.rxBufferedCount = 0
	lm.rxInitialized = false
	lm.rxMu.Unlock()
}

func (lm *peerLossMit) ensureTickerLocked(now mono.Time) {
	lm.lastActivity = now
	if lm.tickerRunning {
		return
	}
	ch := make(chan struct{})
	lm.stopCh = ch
	lm.tickerRunning = true
	go lm.tickLoop(ch)
}

func (lm *peerLossMit) tickLoop(stopCh <-chan struct{}) {
	ticker := time.NewTicker(lossMitTickInterval)
	defer ticker.Stop()
	donec := lm.ep.c.donec
	for {
		select {
		case <-stopCh:
			return
		case <-donec:
			return
		case <-ticker.C:
			now := mono.Now()
			lm.capMu.Lock()
			idle := lm.lastActivity != 0 && now.Sub(lm.lastActivity) > lossMitIdleStopAfter
			txAddr := lm.txAddr
			txCapable := txAddr.IsValid() && lm.isAddrVerifiedLocked(txAddr)
			anyCapable := len(lm.verifiedAddrs) > 0
			if idle {
				lm.tickerRunning = false
				lm.stopCh = nil
				lm.capMu.Unlock()
				return
			}
			lm.capMu.Unlock()

			if anyCapable {
				lm.tickRx(now)
			}
			if txCapable {
				lm.tickTx(now, txAddr)
			}
		}
	}
}

func (lm *peerLossMit) buildProbe(kind byte) [lossMitProbeLen]byte {
	var pkt [lossMitProbeLen]byte
	pkt[0] = lossMitMagic0
	pkt[1] = lossMitMagic1
	pkt[2] = kind
	pkt[3] = lossMitProtoVersion
	binary.BigEndian.PutUint32(pkt[4:8], lm.txSessionID)
	caps := uint32(lossMitCapDupSmall)
	if lm.mode != lossMitDupOnly {
		caps |= lossMitCapSelectiveAQ
	}
	if lm.mode == lossMitOn {
		caps |= lossMitCapForceOn
	}
	binary.BigEndian.PutUint32(pkt[8:12], caps)
	return pkt
}

func (lm *peerLossMit) sendRawUDP(ap netip.AddrPort, b []byte) (bool, error) {
	if lm.sendUDPFn != nil {
		return lm.sendUDPFn(ap, b)
	}
	return lm.ep.c.sendUDPStd(ap, b)
}

func evictOldestAddr(m map[netip.AddrPort]mono.Time) {
	var oldestKey netip.AddrPort
	var oldestVal mono.Time
	first := true
	for k, v := range m {
		if first || v < oldestVal {
			oldestKey = k
			oldestVal = v
			first = false
		}
	}
	if !first {
		delete(m, oldestKey)
	}
}

func (lm *peerLossMit) isAddrVerifiedLocked(ap netip.AddrPort) bool {
	_, ok := lm.verifiedAddrs[ap]
	return ok
}

func (lm *peerLossMit) markAddrVerifiedLocked(ap netip.AddrPort, now mono.Time) (logNow bool) {
	if !ap.IsValid() {
		return false
	}
	if lm.verifiedAddrs == nil {
		lm.verifiedAddrs = make(map[netip.AddrPort]mono.Time, 4)
	}
	if _, exists := lm.verifiedAddrs[ap]; !exists && len(lm.verifiedAddrs) >= lossMitMaxTrackedAddrs {
		evictOldestAddr(lm.verifiedAddrs)
	}
	lm.verifiedAddrs[ap] = now
	lm.lastActivity = now
	lm.unansweredTx = 0
	lm.firstUnansAt = 0

	if lm.loggedActive == nil {
		lm.loggedActive = make(map[netip.AddrPort]bool, 4)
	}
	if !lm.loggedActive[ap] {
		if len(lm.loggedActive) >= lossMitMaxTrackedAddrs*2 {
			clear(lm.loggedActive)
		}
		lm.loggedActive[ap] = true
		logNow = true
	}
	return logNow
}

func (lm *peerLossMit) maybeProbe(ap netip.AddrPort, now mono.Time) (capable bool) {
	var needProbe bool
	var dupProbe int
	lm.capMu.Lock()
	lm.txAddr = ap
	lastHeard, ok := lm.verifiedAddrs[ap]
	if ok {
		// Downgrade/restart safety: if a previously verified address stops
		// answering any loss-mitigation frames (e.g. peer restarted on the same
		// port with unmodified Tailscale), expire it so we fall back to stock WG.
		if lm.unansweredTx >= lossMitUnansExpirePkts &&
			lm.firstUnansAt != 0 &&
			now.Sub(lm.firstUnansAt) >= lossMitUnansExpireDur &&
			now.Sub(lastHeard) >= lossMitUnansExpireDur {
			delete(lm.verifiedAddrs, ap)
			lm.unansweredTx = 0
			lm.firstUnansAt = 0
			ok = false
		}
	}
	capable = ok
	if !capable {
		if lm.lastProbeByAddr == nil {
			lm.lastProbeByAddr = make(map[netip.AddrPort]mono.Time, 4)
		}
		lastP := lm.lastProbeByAddr[ap]
		if lastP == 0 || now.Sub(lastP) >= lossMitProbeInterval {
			if _, exists := lm.lastProbeByAddr[ap]; !exists && len(lm.lastProbeByAddr) >= lossMitMaxTrackedAddrs {
				evictOldestAddr(lm.lastProbeByAddr)
			}
			lm.lastProbeByAddr[ap] = now
			needProbe = true
			// Send 2 copies (24B total) so capability negotiation succeeds in
			// 1 RTT even under severe asymmetric reverse-path loss.
			dupProbe = 2
		}
	} else {
		lm.lastActivity = now
		if lm.unansweredTx == 0 {
			lm.firstUnansAt = now
		}
		lm.unansweredTx++
	}
	lm.capMu.Unlock()

	if needProbe {
		probe := lm.buildProbe(lossMitKindProbe)
		for range dupProbe {
			_, _ = lm.sendRawUDP(ap, probe[:])
		}
	}
	return capable
}

func (lm *peerLossMit) dupCopiesForSmall(lossPermille uint16) int {
	switch lm.mode {
	case lossMitOn, lossMitDupOnly:
		return 4
	case lossMitAuto:
		switch {
		case lossPermille >= 150:
			return 4
		case lossPermille >= 50:
			return 3
		case lossPermille >= 10:
			return 2
		default:
			return 1
		}
	default:
		return 1
	}
}

func (lm *peerLossMit) outboundLossPermille() uint16 {
	return uint16(lm.peerRxLossPermille.Load())
}

func (lm *peerLossMit) shouldUseARQLocked(outboundLossPermille uint16) bool {
	if lm.mode == lossMitDupOnly {
		lm.txArqActive = false
		return false
	}
	caps := lm.peerCaps.Load()
	peerSupportsARQ := (caps & lossMitCapSelectiveAQ) != 0
	peerForceOn := (caps & lossMitCapForceOn) != 0
	if !peerSupportsARQ {
		lm.txArqActive = false
		return false
	}
	if lm.mode == lossMitOn || peerForceOn {
		lm.txArqActive = true
		return true
	}
	// In auto mode, engage Tier 2 bounded selective-ARQ with hysteresis:
	// engage at >=4% sustained outbound loss (where TCP CUBIC collapses) and
	// disengage once loss drops below 1.5% (keeping clean paths at 0ms hold).
	if lm.txArqActive {
		if outboundLossPermille < 15 {
			lm.txArqActive = false
		}
	} else {
		if outboundLossPermille >= 40 {
			lm.txArqActive = true
		}
	}
	return lm.txArqActive
}

// sendBatch attempts to transmit WireGuard packets in buffs via loss-mitigation
// framing on a direct UDP path. Returns handled=false if the peer is not
// loss-mitigation capable, allowing the caller to fall back to stock UDP batching.
func (lm *peerLossMit) sendBatch(addr epAddr, buffs [][]byte, offset int) (handled bool, err error) {
	if addr.vni.IsSet() || !addr.ap.IsValid() {
		return false, nil
	}
	now := mono.Now()
	if !lm.maybeProbe(addr.ap, now) {
		return false, nil
	}

	type txSendItem struct {
		pkt    []byte
		copies int
		pooled bool
	}
	var toSend [16]txSendItem
	sendList := toSend[:0]

	lm.txMu.Lock()
	// Use OUR outbound loss rate (as measured and reported back by the peer) so asymmetric
	// reverse-path loss never needlessly engages forward reorder buffering.
	outboundLoss := lm.outboundLossPermille()
	useARQ := lm.shouldUseARQLocked(outboundLoss)
	smallDup := lm.dupCopiesForSmall(outboundLoss)

	for _, raw := range buffs {
		wg := raw[offset:]
		if len(wg) == 0 {
			continue
		}
		lm.txSeq++
		if lm.txSeq == 0 {
			lm.txSeq = 1
		}
		seq := lm.txSeq
		isSmall := len(wg) <= lossMitSmallPktThreshold
		bypassReorder := len(wg) <= lossMitBypassReorderBytes || (wg[0] >= 1 && wg[0] <= 3)

		var flags byte
		if useARQ {
			flags |= lossMitFlagArqEnabled
		}
		if bypassReorder {
			flags |= lossMitFlagBypassReorder
		}
		copies := 1
		if isSmall && smallDup > 1 {
			copies = min(smallDup, 4)
			flags |= lossMitFlagSmallDup
			flags |= byte(copies-1) << lossMitFlagDupShift
		}

		totalLen := lossMitDataHeaderLen + len(wg)
		if useARQ {
			slot := &lm.txRing[seq&lossMitTxRingMask]
			if cap(slot.pkt) < totalLen {
				slot.pkt = make([]byte, totalLen)
			} else {
				slot.pkt = slot.pkt[:totalLen]
			}
			slot.pkt[0] = lossMitMagic0
			slot.pkt[1] = lossMitMagic1
			slot.pkt[2] = lossMitKindData
			slot.pkt[3] = flags
			binary.BigEndian.PutUint32(slot.pkt[4:8], lm.txSessionID)
			binary.BigEndian.PutUint32(slot.pkt[8:12], seq)
			copy(slot.pkt[lossMitDataHeaderLen:], wg)

			slot.seq = seq
			slot.sentAt = now
			slot.lastRetrans = now
			slot.retries = 0
			slot.acked = false

			// Copy into a transient pooled slice so txMu does not need to be held during syscalls.
			out := getLossMitBuf(totalLen)
			copy(out, slot.pkt)
			sendList = append(sendList, txSendItem{pkt: out, copies: copies, pooled: true})
		} else {
			out := getLossMitBuf(totalLen)
			out[0] = lossMitMagic0
			out[1] = lossMitMagic1
			out[2] = lossMitKindData
			out[3] = flags
			binary.BigEndian.PutUint32(out[4:8], lm.txSessionID)
			binary.BigEndian.PutUint32(out[8:12], seq)
			copy(out[lossMitDataHeaderLen:], wg)
			sendList = append(sendList, txSendItem{pkt: out, copies: copies, pooled: true})
		}
	}
	lm.txMu.Unlock()

	if useARQ {
		lm.capMu.Lock()
		lm.ensureTickerLocked(now)
		lm.capMu.Unlock()
	}

	var firstErr error
	for _, item := range sendList {
		for k := range item.copies {
			_, werr := lm.sendRawUDP(addr.ap, item.pkt)
			if werr != nil && firstErr == nil {
				firstErr = werr
			}
			if k > 0 {
				metricLossMitTxDups.Add(1)
			}
		}
		if item.pooled {
			putLossMitBuf(item.pkt)
		}
	}
	return true, firstErr
}

// handleIncoming processes a packet matching lossMitMagic.
// If passToWG is true, rp has been updated in-place to deliver the inner
// WireGuard packet immediately to wireguard-go with zero copies.
func (lm *peerLossMit) handleIncoming(b []byte, ipp netip.AddrPort, now mono.Time, rp *conn.ReceivedPacket) (passToWG bool) {
	if len(b) < lossMitMinLen {
		return false
	}
	kind := b[2]
	switch kind {
	case lossMitKindProbe:
		lm.handleProbe(b, ipp, now, true)
		return false
	case lossMitKindProbeAck:
		lm.handleProbe(b, ipp, now, false)
		return false
	case lossMitKindAck:
		lm.handleAck(b, ipp, now)
		return false
	case lossMitKindData:
		return lm.handleData(b, ipp, now, rp)
	default:
		return false
	}
}

func (lm *peerLossMit) handleProbe(b []byte, ipp netip.AddrPort, now mono.Time, reply bool) {
	if len(b) < lossMitProbeLen {
		return
	}
	caps := binary.BigEndian.Uint32(b[8:12])
	lm.capMu.Lock()
	lm.peerCaps.Store(caps)
	logNow := lm.markAddrVerifiedLocked(ipp, now)
	lm.ensureTickerLocked(now)
	lm.capMu.Unlock()

	if logNow {
		lm.ep.c.logf("magicsock: loss-mitigation active for peer %s (%v) mode=%s peerCaps=0x%x",
			lm.ep.publicKey.ShortString(), ipp, lm.mode, caps)
	}
	if reply {
		ack := lm.buildProbe(lossMitKindProbeAck)
		copies := 2
		if lm.mode == lossMitOn {
			copies = 3
		}
		for range copies {
			_, _ = lm.sendRawUDP(ipp, ack[:])
		}
	}
}

func (lm *peerLossMit) handleAck(b []byte, ipp netip.AddrPort, now mono.Time) {
	if len(b) < lossMitAckLen {
		return
	}
	sessID := binary.BigEndian.Uint32(b[4:8])
	highSeq := binary.BigEndian.Uint32(b[8:12])
	rxLoss := binary.BigEndian.Uint16(b[12:14])

	var bitmap [8]uint64
	for w := range 8 {
		off := 14 + w*8
		bitmap[w] = binary.BigEndian.Uint64(b[off : off+8])
	}

	lm.capMu.Lock()
	lm.markAddrVerifiedLocked(ipp, now)
	retransDst := ipp
	if lm.txAddr.IsValid() && lm.isAddrVerifiedLocked(lm.txAddr) {
		retransDst = lm.txAddr
	}
	lm.capMu.Unlock()

	var retrans [][]byte
	var retransCopies int

	lm.txMu.Lock()
	if sessID != lm.txSessionID {
		lm.txMu.Unlock()
		return
	}
	lm.peerRxLossPermille.Store(uint32(rxLoss))

	markAcked := func(seq uint32) {
		slot := &lm.txRing[seq&lossMitTxRingMask]
		if slot.seq == seq && !slot.acked {
			slot.acked = true
			if slot.retries == 0 {
				rtt := now.Sub(slot.sentAt).Milliseconds()
				if rtt >= 4 && rtt <= 500 {
					if !lm.srttInit {
						lm.srttMs = rtt
						lm.srttInit = true
					} else {
						lm.srttMs = (lm.srttMs*7 + rtt) / 8
					}
				}
			}
		}
	}

	if highSeq > 0 {
		markAcked(highSeq)
		if highSeq > lm.txHighAcked {
			lm.txHighAcked = highSeq
		}
	}

	srtt := time.Duration(lm.srttMs) * time.Millisecond
	retransCooldown := max(srtt*11/10, lossMitMinRetransGap)
	retransCopies = 1
	if rxLoss >= 50 {
		// Under >=5% forward loss, sending 2x on selective retransmit recovers >99%
		// within 1 RTT while adding <=20% overhead, keeping inner TCP CUBIC fast.
		retransCopies = 2
	}

	const maxRetransPerAck = 24
	for offset := uint32(1); offset <= lossMitAckBitmapBits && offset < highSeq; offset++ {
		seq := highSeq - offset
		bitIdx := offset - 1
		w := bitIdx / 64
		bit := bitIdx % 64
		if (bitmap[w] & (uint64(1) << bit)) != 0 {
			markAcked(seq)
			continue
		}
		if offset < lossMitGapThreshold {
			continue
		}
		if len(retrans) >= maxRetransPerAck {
			continue
		}
		slot := &lm.txRing[seq&lossMitTxRingMask]
		if slot.seq != seq || slot.acked || slot.retries >= lossMitMaxRetries || len(slot.pkt) == 0 {
			continue
		}
		if now.Sub(slot.sentAt) > lossMitMaxPktAge {
			slot.acked = true // abandon stale packet to prevent bufferbloat
			continue
		}
		// On first fast-retransmit (retries == 0), bitmap gap >= lossMitGapThreshold
		// already proves >=3 newer packets arrived, so retransmit immediately without
		// waiting for an RTT cooldown. Apply cooldown only on subsequent retries.
		if slot.retries > 0 && now.Sub(slot.lastRetrans) < retransCooldown {
			continue
		}
		slot.retries++
		slot.lastRetrans = now
		out := getLossMitBuf(len(slot.pkt))
		copy(out, slot.pkt)
		out[3] |= lossMitFlagRetransmit
		retrans = append(retrans, out)
	}
	lm.txMu.Unlock()

	for _, pkt := range retrans {
		for range retransCopies {
			_, _ = lm.sendRawUDP(retransDst, pkt)
		}
		metricLossMitTxRetrans.Add(1)
		putLossMitBuf(pkt)
	}
}

func (lm *peerLossMit) handleData(b []byte, ipp netip.AddrPort, now mono.Time, rp *conn.ReceivedPacket) bool {
	if len(b) <= lossMitDataHeaderLen {
		return false
	}
	flags := b[3]
	sessID := binary.BigEndian.Uint32(b[4:8])
	seq := binary.BigEndian.Uint32(b[8:12])
	if seq == 0 {
		return false
	}
	wgPayload := b[lossMitDataHeaderLen:]
	arqEnabled := (flags & lossMitFlagArqEnabled) != 0
	bypassReorder := (flags & lossMitFlagBypassReorder) != 0

	// Implicit capability confirmation if we receive a DATA frame directly,
	// without disturbing txAddr if the peer uses a different IP family.
	lm.capMu.Lock()
	if lm.peerCaps.Load() == 0 {
		lm.peerCaps.Store(lossMitCapDupSmall | lossMitCapSelectiveAQ)
	}
	lm.markAddrVerifiedLocked(ipp, now)
	lm.ensureTickerLocked(now)
	lm.capMu.Unlock()

	var flushBatch [][]byte
	var immediateAck bool
	var deliverInPlace bool

	lm.rxMu.Lock()
	lm.rxLastSrc = ipp
	if !lm.rxInitialized || lm.rxSessionID != sessID {
		lm.resetRxLocked(sessID, seq, now)
	}

	// Track raw wire copy arrivals for non-retransmitted packets in window (even duplicates)
	// so we measure true raw channel loss even when small-packet dup masks packet loss.
	isRetrans := (flags & lossMitFlagRetransmit) != 0
	advertisedCopies := uint32(1) + uint32((flags&lossMitFlagDupMask)>>lossMitFlagDupShift)

	// O(1) duplicate suppression.
	slotIdx := seq & lossMitDedupMask
	if lm.rxSeen[slotIdx] == seq {
		if !isRetrans && seq >= lm.rxWinStartSeq {
			lm.rxWinArrivedCopies++
		}
		lm.rxMu.Unlock()
		metricLossMitRxDups.Add(1)
		return false
	}
	lm.rxSeen[slotIdx] = seq
	if !isRetrans && seq >= lm.rxWinStartSeq {
		lm.rxWinArrivedCopies++
		if advertisedCopies > 1 {
			lm.rxWinDupCopiesSent += advertisedCopies - 1
		}
	}

	gapOpened := false
	if seq > lm.rxHighSeq {
		if seq > lm.rxHighSeq+1 {
			gapOpened = true
		}
		lm.rxHighSeq = seq
	}
	lm.updateLossEstimateLocked(now)
	lm.rxAckDirty = true

	if !arqEnabled {
		// Passthrough / dup-only mode: flush any prior buffered packets cleanly,
		// then deliver immediately with zero copy and zero reorder hold.
		if lm.rxBufferedCount > 0 {
			flushBatch = lm.advancePastLocked(lm.rxHighSeq+1, flushBatch)
		}
		if seq >= lm.rxNextDeliver {
			lm.rxNextDeliver = seq + 1
		}
		deliverInPlace = true
	} else if bypassReorder {
		// Small control/ACK packets (inner TCP ACKs, WG handshakes) never wait behind data gaps.
		if seq == lm.rxNextDeliver {
			lm.rxNextDeliver++
			flushBatch = lm.drainContiguousLocked(flushBatch)
		}
		deliverInPlace = true
	} else if seq == lm.rxNextDeliver {
		lm.rxNextDeliver++
		if lm.rxBufferedCount == 0 {
			// Fast path: in-order and nothing buffered behind us -> 0-copy in-place delivery!
			deliverInPlace = true
		} else {
			// This packet closed a gap! Queue it first, then flush all newly unblocked packets
			// in exact order via lossMitRecvCh so inner TCP sees a clean zero-loss stream.
			if (flags & lossMitFlagRetransmit) != 0 {
				metricLossMitRxRecovered.Add(1)
			}
			cp := getLossMitBuf(len(wgPayload))
			copy(cp, wgPayload)
			flushBatch = append(flushBatch, cp)
			flushBatch = lm.drainContiguousLocked(flushBatch)
		}
	} else if seq < lm.rxNextDeliver {
		// Late arrival after bounded hold already slid past it: still deliver in-place
		// (WireGuard's 8192-packet replay window accepts it cleanly).
		deliverInPlace = true
	} else {
		// seq > lm.rxNextDeliver: buffer in bounded reorder ring while selective-ARQ fills the gap.
		if seq-lm.rxNextDeliver >= lossMitRxRingSize/2 {
			// Prevent ring wrap: force-advance past oldest missing seq.
			target := seq - lossMitRxRingSize/2 + 1
			flushBatch = lm.advancePastLocked(target, flushBatch)
		}
		rslot := &lm.rxReorder[seq&lossMitRxRingMask]
		if rslot.pkt != nil {
			putLossMitBuf(rslot.pkt)
			lm.rxBufferedCount--
		}
		cp := getLossMitBuf(len(wgPayload))
		copy(cp, wgPayload)
		rslot.seq = seq
		rslot.arrivedAt = now
		rslot.pkt = cp
		lm.rxBufferedCount++

		if gapOpened && (lm.rxLastAckSent == 0 || now.Sub(lm.rxLastAckSent) >= 4*time.Millisecond) {
			immediateAck = true
		}
	}

	var ackPkt [lossMitAckLen]byte
	var ackDup int
	if immediateAck {
		ackPkt, ackDup = lm.buildAckLocked(now)
	}
	lm.rxMu.Unlock()

	if immediateAck {
		for range ackDup {
			_, _ = lm.sendRawUDP(ipp, ackPkt[:])
		}
	}
	for _, pkt := range flushBatch {
		lm.ep.c.enqueueLossMitRx(lm.ep, pkt)
	}
	if deliverInPlace {
		rp.Offset += lossMitDataHeaderLen
		rp.Size -= lossMitDataHeaderLen
		rp.Endpoint = lm.ep
		return true
	}
	return false
}

func (lm *peerLossMit) resetRxLocked(sessID, firstSeq uint32, now mono.Time) {
	for i := range lm.rxReorder {
		if lm.rxReorder[i].pkt != nil {
			putLossMitBuf(lm.rxReorder[i].pkt)
			lm.rxReorder[i].pkt = nil
		}
		lm.rxReorder[i].seq = 0
	}
	clear(lm.rxSeen[:])
	lm.rxSessionID = sessID
	lm.rxInitialized = true
	lm.rxNextDeliver = firstSeq
	lm.rxHighSeq = firstSeq
	lm.rxBufferedCount = 0
	lm.rxWinStartSeq = firstSeq
	lm.rxWinDupCopiesSent = 0
	lm.rxWinArrivedCopies = 0
	lm.rxWinSamples = 0
	lm.rxWinLastTime = now
}

func (lm *peerLossMit) updateLossEstimateLocked(now mono.Time) {
	if lm.rxHighSeq < lm.rxWinStartSeq {
		return
	}
	expectedSeqs := lm.rxHighSeq - lm.rxWinStartSeq + 1
	// Wait at least 15ms into a window so same-burst packets delivered by Go timers
	// or UDP GRO aren't falsely counted as lost before the rest of the burst arrives.
	if lm.rxWinLastTime != 0 && now.Sub(lm.rxWinLastTime) < 15*time.Millisecond {
		return
	}
	if expectedSeqs < 48 && (lm.rxWinLastTime == 0 || now.Sub(lm.rxWinLastTime) < 150*time.Millisecond || expectedSeqs < 10) {
		return
	}
	expectedCopies := expectedSeqs + lm.rxWinDupCopiesSent
	var sample uint32
	if lm.rxWinArrivedCopies < expectedCopies {
		sample = (expectedCopies - lm.rxWinArrivedCopies) * 1000 / expectedCopies
	}
	if lm.rxWinSamples == 0 {
		lm.rxLossPermille.Store(sample)
	} else {
		prev := lm.rxLossPermille.Load()
		ewma := (prev*6 + sample*4) / 10
		lm.rxLossPermille.Store(ewma)
	}
	lm.rxWinSamples++
	lm.rxWinStartSeq = lm.rxHighSeq + 1
	lm.rxWinDupCopiesSent = 0
	lm.rxWinArrivedCopies = 0
	lm.rxWinLastTime = now
}

func (lm *peerLossMit) drainContiguousLocked(out [][]byte) [][]byte {
	for {
		// Skip any seq already delivered via bypassReorder.
		if lm.rxNextDeliver <= lm.rxHighSeq && lm.rxSeen[lm.rxNextDeliver&lossMitDedupMask] == lm.rxNextDeliver {
			rslot := &lm.rxReorder[lm.rxNextDeliver&lossMitRxRingMask]
			if rslot.seq == lm.rxNextDeliver && rslot.pkt != nil {
				out = append(out, rslot.pkt)
				rslot.pkt = nil
				rslot.seq = 0
				lm.rxBufferedCount--
				lm.rxNextDeliver++
				continue
			}
			// Already delivered in-place via bypassReorder.
			lm.rxNextDeliver++
			continue
		}
		break
	}
	return out
}

func (lm *peerLossMit) advancePastLocked(target uint32, out [][]byte) [][]byte {
	for lm.rxNextDeliver < target && lm.rxNextDeliver <= lm.rxHighSeq {
		rslot := &lm.rxReorder[lm.rxNextDeliver&lossMitRxRingMask]
		if rslot.seq == lm.rxNextDeliver && rslot.pkt != nil {
			out = append(out, rslot.pkt)
			rslot.pkt = nil
			rslot.seq = 0
			lm.rxBufferedCount--
		}
		lm.rxNextDeliver++
	}
	return lm.drainContiguousLocked(out)
}

func (lm *peerLossMit) buildAckLocked(now mono.Time) (pkt [lossMitAckLen]byte, copies int) {
	pkt[0] = lossMitMagic0
	pkt[1] = lossMitMagic1
	pkt[2] = lossMitKindAck
	pkt[3] = 0
	binary.BigEndian.PutUint32(pkt[4:8], lm.rxSessionID)
	binary.BigEndian.PutUint32(pkt[8:12], lm.rxHighSeq)
	loss := uint16(lm.rxLossPermille.Load())
	binary.BigEndian.PutUint16(pkt[12:14], loss)

	var bitmap [8]uint64
	for offset := uint32(1); offset <= lossMitAckBitmapBits && offset < lm.rxHighSeq; offset++ {
		seq := lm.rxHighSeq - offset
		if lm.rxSeen[seq&lossMitDedupMask] == seq {
			bitIdx := offset - 1
			bitmap[bitIdx/64] |= uint64(1) << (bitIdx % 64)
		}
	}
	for w := range 8 {
		off := 14 + w*8
		binary.BigEndian.PutUint64(pkt[off:off+8], bitmap[w])
	}
	lm.rxAckDirty = false
	lm.rxLastAckSent = now

	// Duplicate ACK packets to survive severe reverse-path loss.
	copies = lm.dupCopiesForSmall(lm.outboundLossPermille())
	return pkt, copies
}

func (lm *peerLossMit) tickRx(now mono.Time) {
	var flushBatch [][]byte
	var sendAck bool
	var ackPkt [lossMitAckLen]byte
	var ackDup int
	var dst netip.AddrPort

	lm.txMu.Lock()
	srtt := time.Duration(lm.srttMs) * time.Millisecond
	lm.txMu.Unlock()
	maxHold := min(max(srtt*35/10, lossMitMinHold), lossMitMaxHoldCap)

	lm.rxMu.Lock()
	dst = lm.rxLastSrc
	if lm.rxBufferedCount > 0 {
		// Find earliest buffered packet after rxNextDeliver to measure how long the gap has waited.
		var oldestArrived mono.Time
		limit := min(lm.rxHighSeq, lm.rxNextDeliver+lossMitRxRingSize)
		for seq := lm.rxNextDeliver + 1; seq <= limit; seq++ {
			rslot := &lm.rxReorder[seq&lossMitRxRingMask]
			if rslot.seq == seq && rslot.pkt != nil {
				oldestArrived = rslot.arrivedAt
				break
			}
		}
		if oldestArrived != 0 && now.Sub(oldestArrived) >= maxHold {
			metricLossMitRxHoldTimeouts.Add(1)
			// Slide past the unrecoverable hole to the next buffered packet.
			lm.rxNextDeliver++
			flushBatch = lm.drainContiguousLocked(flushBatch)
		}
	}
	// Send periodic SACK whenever new data arrived OR while still holding buffered packets
	// waiting on a missing seq (handles dropped reverse SACKs during bursts/tails).
	needAck := lm.rxAckDirty || (lm.rxBufferedCount > 0 && (lm.rxLastAckSent == 0 || now.Sub(lm.rxLastAckSent) >= 25*time.Millisecond))
	if needAck && dst.IsValid() {
		ackPkt, ackDup = lm.buildAckLocked(now)
		sendAck = true
	}
	lm.rxMu.Unlock()

	if sendAck {
		for range ackDup {
			_, _ = lm.sendRawUDP(dst, ackPkt[:])
		}
	}
	for _, pkt := range flushBatch {
		lm.ep.c.enqueueLossMitRx(lm.ep, pkt)
	}
}

func (lm *peerLossMit) tickTx(now mono.Time, ap netip.AddrPort) {
	var tlpPkts [][]byte
	var copies int

	lm.txMu.Lock()
	if !lm.shouldUseARQLocked(lm.outboundLossPermille()) {
		lm.txMu.Unlock()
		return
	}
	srtt := time.Duration(lm.srttMs) * time.Millisecond
	tlpTimeout := max(srtt*14/10, 25*time.Millisecond)
	copies = 1
	if lm.peerRxLossPermille.Load() >= 50 {
		copies = 2
	}

	// Tail Loss Probe: scan recent unacked packets (including those within
	// lossMitGapThreshold of txHighAcked that bitmap fast-retransmit skipped).
	if lm.txSeq > 0 {
		start := uint32(1)
		if lm.txSeq > 256 {
			start = lm.txSeq - 256
		}
		const maxTLPPerTick = 12
		for seq := start; seq <= lm.txSeq && len(tlpPkts) < maxTLPPerTick; seq++ {
			slot := &lm.txRing[seq&lossMitTxRingMask]
			if slot.seq != seq || slot.acked || slot.retries >= lossMitMaxRetries || len(slot.pkt) == 0 {
				continue
			}
			if now.Sub(slot.sentAt) > lossMitMaxPktAge {
				slot.acked = true
				continue
			}
			if now.Sub(slot.lastRetrans) >= tlpTimeout {
				slot.retries++
				slot.lastRetrans = now
				out := getLossMitBuf(len(slot.pkt))
				copy(out, slot.pkt)
				out[3] |= lossMitFlagRetransmit
				tlpPkts = append(tlpPkts, out)
			}
		}
	}
	lm.txMu.Unlock()

	for _, pkt := range tlpPkts {
		for range copies {
			_, _ = lm.sendRawUDP(ap, pkt)
		}
		metricLossMitTxRetrans.Add(1)
		putLossMitBuf(pkt)
	}
}

// ---------- Conn integration (ReceiveFunc for flushed/recovered packets) ----------

func (c *Conn) enqueueLossMitRx(ep *endpoint, buf []byte) {
	select {
	case c.lossMitRecvCh <- lossMitRxPacket{ep: ep, buf: buf}:
	default:
		putLossMitBuf(buf)
	}
}

func (c *connBind) mkReceiveLossMitFunc() conn.ReceiveFunc {
	healthItem := c.health.ReceiveFuncStats(receiveLossMitName)
	if !buildfeatures.HasHealth || healthItem == nil {
		return c.receiveLossMit
	}
	return func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		healthItem.Enter()
		defer healthItem.Exit()
		return c.receiveLossMit(slab, packets)
	}
}

func (c *connBind) receiveLossMit(slab []byte, packets []conn.ReceivedPacket) (int, error) {
	if len(packets) == 0 {
		return 0, nil
	}
	var first lossMitRxPacket
	select {
	case <-c.donec:
		return 0, net.ErrClosed
	case first = <-c.lossMitRecvCh:
	}

	offset := 0
	count := 0
	appendItem := func(item lossMitRxPacket) bool {
		n := len(item.buf)
		if offset+n > len(slab) {
			putLossMitBuf(item.buf)
			return false
		}
		copy(slab[offset:offset+n], item.buf)
		packets[count].Offset = offset
		packets[count].Size = n
		packets[count].Endpoint = item.ep
		offset += n
		count++
		putLossMitBuf(item.buf)
		return true
	}

	appendItem(first)

	// Drain any immediately ready queued packets into the same wireguard-go batch.
	for count < len(packets) && len(slab)-offset >= 2048 {
		select {
		case item := <-c.lossMitRecvCh:
			if !appendItem(item) {
				return count, nil
			}
		default:
			return count, nil
		}
	}
	return count, nil
}
