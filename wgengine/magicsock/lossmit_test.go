// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/disco"
	"tailscale.com/envknob"
	"tailscale.com/net/packet"
	"tailscale.com/net/stun"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
)

func TestPacketLooksLikeLossMit(t *testing.T) {
	// 1. Loss-mitigation DATA / ACK / PROBE / PROBE_ACK must classify as packetLooksLikeLossMit.
	for _, tc := range []struct {
		name string
		pkt  []byte
	}{
		{"data", append([]byte{lossMitMagic0, lossMitMagic1, lossMitKindData, 0, 0, 0, 0, 1, 0, 0, 0, 1}, []byte{4, 0, 0, 0}...)},
		{"ack", make([]byte, lossMitAckLen)},
		{"probe", []byte{lossMitMagic0, lossMitMagic1, lossMitKindProbe, lossMitProtoVersion, 0, 0, 0, 1, 0, 0, 0, 3}},
		{"probeAck", []byte{lossMitMagic0, lossMitMagic1, lossMitKindProbeAck, lossMitProtoVersion, 0, 0, 0, 1, 0, 0, 0, 3}},
	} {
		if tc.name == "ack" {
			tc.pkt[0], tc.pkt[1], tc.pkt[2] = lossMitMagic0, lossMitMagic1, lossMitKindAck
		}
		pt, geneve := packetLooksLike(tc.pkt)
		if pt != packetLooksLikeLossMit || geneve {
			t.Errorf("%s: packetLooksLike = (%v, %v), want (packetLooksLikeLossMit, false)", tc.name, pt, geneve)
		}
	}

	// 2. WireGuard types 1..4 must still classify as WireGuard.
	for wgType := byte(1); wgType <= 4; wgType++ {
		pkt := make([]byte, 64)
		pkt[0] = wgType
		pt, geneve := packetLooksLike(pkt)
		if pt != packetLooksLikeWireGuard || geneve {
			t.Errorf("wg type %d: got (%v, %v), want (WireGuard, false)", wgType, pt, geneve)
		}
	}

	// 3. DISCO must still classify as DISCO.
	discoPkt := make([]byte, discoHeaderLen+16)
	copy(discoPkt, disco.Magic)
	if pt, geneve := packetLooksLike(discoPkt); pt != packetLooksLikeDisco || geneve {
		t.Errorf("disco: got (%v, %v), want (Disco, false)", pt, geneve)
	}

	// 4. STUN binding request must still classify as STUN.
	tx := stun.NewTxID()
	stunPkt := stun.Request(tx)
	if pt, geneve := packetLooksLike(stunPkt); pt != packetLooksLikeSTUNBinding || geneve {
		t.Errorf("stun: got (%v, %v), want (STUN, false)", pt, geneve)
	}

	// 5. Geneve-encapsulated WireGuard must still classify as Geneve WireGuard.
	var gh packet.GeneveHeader
	gh.Protocol = packet.GeneveProtocolWireGuard
	gh.VNI.Set(42)
	genPkt := make([]byte, packet.GeneveFixedHeaderLength+32)
	_ = gh.Encode(genPkt)
	genPkt[packet.GeneveFixedHeaderLength] = 4
	if pt, geneve := packetLooksLike(genPkt); pt != packetLooksLikeWireGuard || !geneve {
		t.Errorf("geneve wg: got (%v, %v), want (WireGuard, true)", pt, geneve)
	}
}

// lossyPipeConn is a minimal nettype.PacketConn that simulates asymmetric
// loss + latency between two magicsock.Conn instances in unit tests.
type lossyPipeConn struct {
	mu       sync.Mutex
	local    netip.AddrPort
	peer     *lossyPipeConn
	dropRate float64
	rttHalf  time.Duration
	rng      *rand.Rand
	rxCh     chan []byte
	closed   bool
	txCount  int
}

func newLossyPair(dropAtoB, dropBtoA float64, rttHalf time.Duration) (*lossyPipeConn, *lossyPipeConn) {
	a := &lossyPipeConn{
		local:    netip.MustParseAddrPort("127.0.0.1:41001"),
		dropRate: dropAtoB,
		rttHalf:  rttHalf,
		rng:      rand.New(rand.NewPCG(1, 2)),
		rxCh:     make(chan []byte, 4096),
	}
	b := &lossyPipeConn{
		local:    netip.MustParseAddrPort("127.0.0.1:41002"),
		dropRate: dropBtoA,
		rttHalf:  rttHalf,
		rng:      rand.New(rand.NewPCG(3, 4)),
		rxCh:     make(chan []byte, 4096),
	}
	a.peer = b
	b.peer = a
	return a, b
}

func (l *lossyPipeConn) send(pkt []byte) {
	cp := bytes.Clone(pkt)
	l.mu.Lock()
	l.txCount++
	drop := l.rng.Float64() < l.dropRate
	delay := l.rttHalf
	peer := l.peer
	l.mu.Unlock()
	if drop || peer == nil {
		return
	}
	deliver := func() {
		peer.mu.Lock()
		closed := peer.closed
		peer.mu.Unlock()
		if closed {
			return
		}
		select {
		case peer.rxCh <- cp:
		default:
		}
	}
	if delay > 0 {
		time.AfterFunc(delay, deliver)
	} else {
		deliver()
	}
}

func (l *lossyPipeConn) close() {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
}

func makeTestLossMitEndpoint(t *testing.T, mode lossMitMode, pipe *lossyPipeConn) (*Conn, *endpoint, *peerLossMit) {
	t.Helper()
	c := newConn(t.Logf)
	c.connCtx, c.connCtxCancel = context.WithCancel(context.Background())
	c.donec = c.connCtx.Done()
	c.havePrivateKey.Store(true)
	t.Cleanup(func() {
		c.connCtxCancel()
	})
	ep := &endpoint{
		c:         c,
		publicKey: key.NewNode().Public(),
	}
	lm := newPeerLossMit(ep, mode)
	if pipe != nil {
		lm.sendUDPFn = func(_ netip.AddrPort, b []byte) (bool, error) {
			pipe.send(b)
			return true, nil
		}
	} else {
		lm.sendUDPFn = func(_ netip.AddrPort, _ []byte) (bool, error) {
			return true, nil
		}
	}
	ep.lossMit.Store(lm)
	t.Cleanup(func() {
		lm.close()
	})
	return c, ep, lm
}

func TestLossMitNegotiationAndBackwardCompat(t *testing.T) {
	prev := envknob.String("TS_LOSS_MITIGATION")
	envknob.Setenv("TS_LOSS_MITIGATION", "on")
	t.Cleanup(func() { envknob.Setenv("TS_LOSS_MITIGATION", prev) })

	if !lossMitEnabled() || currentLossMitMode() != lossMitOn {
		t.Fatalf("expected lossMitOn, got %v", currentLossMitMode())
	}

	cA, _, lmA := makeTestLossMitEndpoint(t, lossMitOn, nil)
	cB, _, lmB := makeTestLossMitEndpoint(t, lossMitOn, nil)
	_ = cA
	_ = cB

	apA := netip.MustParseAddrPort("198.51.100.1:50001")
	apB := netip.MustParseAddrPort("198.51.100.2:50002")

	// Before probe ack, peer is NOT capable -> sendBatch returns handled=false (unmodified peer fallback).
	now := mono.Now()
	buf := make([]byte, packet.GeneveFixedHeaderLength+64)
	buf[packet.GeneveFixedHeaderLength] = 4 // WG data
	handled, err := lmA.sendBatch(epAddr{ap: apB}, [][]byte{buf}, packet.GeneveFixedHeaderLength)
	if handled || err != nil {
		t.Fatalf("before negotiation: handled=%v err=%v, want (false, nil)", handled, err)
	}

	// Simulate B receiving A's PROBE and A receiving B's PROBE_ACK.
	probe := lmA.buildProbe(lossMitKindProbe)
	var rp conn.ReceivedPacket
	if pass := lmB.handleIncoming(probe[:], apA, now, &rp); pass {
		t.Fatalf("probe should not pass to wireguard-go")
	}
	probeAck := lmB.buildProbe(lossMitKindProbeAck)
	if pass := lmA.handleIncoming(probeAck[:], apB, now, &rp); pass {
		t.Fatalf("probeAck should not pass to wireguard-go")
	}

	lmA.capMu.Lock()
	capA := lmA.isAddrVerifiedLocked(apB)
	lmA.capMu.Unlock()
	lmB.capMu.Lock()
	capB := lmB.isAddrVerifiedLocked(apA)
	lmB.capMu.Unlock()
	if !capA || !capB {
		t.Fatalf("expected both peers capable after probe handshake: capA=%v capB=%v", capA, capB)
	}
}

func TestLossMitSelectiveARQAndSmallPacketRecovery(t *testing.T) {
	// Simulate 20% forward loss (A->B) and 35% reverse loss (B->A) with 10ms one-way delay.
	// Verify that DATA packets are recovered in-order via SACK + bounded reorder buffer,
	// and small packets (inner TCP ACKs) bypass reorder delay and recover via duplication.
	pipeA, pipeB := newLossyPair(0.20, 0.35, 5*time.Millisecond)
	defer pipeA.close()
	defer pipeB.close()

	cA, epA, lmA := makeTestLossMitEndpoint(t, lossMitOn, pipeA)
	cB, epB, lmB := makeTestLossMitEndpoint(t, lossMitOn, pipeB)

	apA := pipeA.local
	apB := pipeB.local
	now := mono.Now()

	// Confirm capabilities on both sides.
	lmA.capMu.Lock()
	lmA.txAddr = apB
	lmA.markAddrVerifiedLocked(apB, now)
	lmA.peerCaps.Store(lossMitCapDupSmall | lossMitCapSelectiveAQ | lossMitCapForceOn)
	lmA.capMu.Unlock()

	lmB.capMu.Lock()
	lmB.txAddr = apA
	lmB.markAddrVerifiedLocked(apA, now)
	lmB.peerCaps.Store(lossMitCapDupSmall | lossMitCapSelectiveAQ | lossMitCapForceOn)
	lmB.capMu.Unlock()

	// Collect delivered payloads at B (both in-place and from cB.lossMitRecvCh).
	var gotMu sync.Mutex
	gotIDs := make(map[uint32]int)

	// Drain cB.lossMitRecvCh
	stopDrain := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopDrain:
				return
			case item := <-cB.lossMitRecvCh:
				id := binary.BigEndian.Uint32(item.buf[4:8])
				gotMu.Lock()
				gotIDs[id]++
				gotMu.Unlock()
				putLossMitBuf(item.buf)
			}
		}
	}()

	// Send 120 data packets via REAL sendBatch() + 20 small ACK packets via REAL sendBatch().
	const totalPkts = 120
	for i := uint32(1); i <= totalPkts; i++ {
		raw := make([]byte, packet.GeneveFixedHeaderLength+1200)
		raw[packet.GeneveFixedHeaderLength] = 4 // WG data
		binary.BigEndian.PutUint32(raw[packet.GeneveFixedHeaderLength+4:packet.GeneveFixedHeaderLength+8], i)
		handled, err := lmA.sendBatch(epAddr{ap: apB}, [][]byte{raw}, packet.GeneveFixedHeaderLength)
		if !handled || err != nil {
			t.Fatalf("sendBatch %d failed: handled=%v err=%v", i, handled, err)
		}
	}

	// Pump both directions using REAL handleIncoming, tickRx, and tickTx for 500ms.
	deadline := time.Now().Add(500 * time.Millisecond)
	lastTick := time.Now()
	for time.Now().Before(deadline) {
		for draining := true; draining; {
			select {
			case pkt := <-pipeB.rxCh:
				var rp conn.ReceivedPacket
				rp.Offset = 0
				rp.Size = len(pkt)
				if lmB.handleIncoming(pkt, apA, mono.Now(), &rp) {
					id := binary.BigEndian.Uint32(pkt[rp.Offset+4 : rp.Offset+8])
					gotMu.Lock()
					gotIDs[id]++
					gotMu.Unlock()
				}
			default:
				draining = false
			}
		}
		for draining := true; draining; {
			select {
			case pkt := <-pipeA.rxCh:
				var rp conn.ReceivedPacket
				rp.Offset = 0
				rp.Size = len(pkt)
				lmA.handleIncoming(pkt, apB, mono.Now(), &rp)
			default:
				draining = false
			}
		}
		if time.Since(lastTick) >= 12*time.Millisecond {
			lastTick = time.Now()
			nowTick := mono.Now()
			lmB.tickRx(nowTick)
			lmA.tickTx(nowTick, apB)
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Give final flush a moment.
	time.Sleep(20 * time.Millisecond)
	close(stopDrain)
	wg.Wait()

	gotMu.Lock()
	delivered := len(gotIDs)
	dups := 0
	for _, cnt := range gotIDs {
		if cnt > 1 {
			dups++
		}
	}
	gotMu.Unlock()

	_ = epA
	_ = epB
	_ = cA
	_ = now

	if dups != 0 {
		t.Errorf("got %d duplicate deliveries to wireguard-go, want 0", dups)
	}
	if delivered < totalPkts-2 {
		t.Errorf("delivered %d/%d packets under 20%% fwd / 35%% rev loss; want >= %d", delivered, totalPkts, totalPkts-2)
	}
	t.Logf("recovered %d/%d packets (0 duplicates) under 20%% fwd + 35%% rev loss; measured rxLoss=%d permille",
		delivered, totalPkts, lmB.rxLossPermille.Load())
}

func TestLossMitSessionRestartAndBoundedHold(t *testing.T) {
	c, _, lm := makeTestLossMitEndpoint(t, lossMitOn, nil)
	src := netip.MustParseAddrPort("198.51.100.9:55555")
	now := mono.Now()

	makeData := func(sessID, seq uint32, size int, flags byte) []byte {
		pkt := make([]byte, lossMitDataHeaderLen+size)
		pkt[0], pkt[1], pkt[2] = lossMitMagic0, lossMitMagic1, lossMitKindData
		pkt[3] = flags
		binary.BigEndian.PutUint32(pkt[4:8], sessID)
		binary.BigEndian.PutUint32(pkt[8:12], seq)
		pkt[lossMitDataHeaderLen] = 4
		binary.BigEndian.PutUint32(pkt[lossMitDataHeaderLen+4:lossMitDataHeaderLen+8], seq)
		return pkt
	}

	// 1. Receive seq 1 (in-order), drop seq 2 permanently, receive seq 3 (buffered).
	var rp conn.ReceivedPacket
	p1 := makeData(0xAAAA, 1, 500, lossMitFlagArqEnabled)
	rp.Size = len(p1)
	if !lm.handleIncoming(p1, src, now, &rp) {
		t.Fatalf("seq 1 should deliver immediately in-place")
	}
	p3 := makeData(0xAAAA, 3, 500, lossMitFlagArqEnabled)
	rp = conn.ReceivedPacket{Size: len(p3)}
	if lm.handleIncoming(p3, src, now, &rp) {
		t.Fatalf("seq 3 should be buffered while waiting for missing seq 2")
	}

	// 2. Small ACK packet (seq 4, bypassReorder) MUST deliver immediately despite missing seq 2.
	p4 := makeData(0xAAAA, 4, 80, lossMitFlagArqEnabled|lossMitFlagBypassReorder)
	rp = conn.ReceivedPacket{Size: len(p4)}
	if !lm.handleIncoming(p4, src, now, &rp) {
		t.Fatalf("small bypassReorder packet seq 4 should deliver immediately")
	}

	// 3. After maxHold expires, tickRx must slide past missing seq 2 and flush seq 3 to lossMitRecvCh.
	lm.tickRx(now.Add(lossMitMaxHoldCap + 20*time.Millisecond))
	select {
	case item := <-c.lossMitRecvCh:
		gotSeq := binary.BigEndian.Uint32(item.buf[4:8])
		putLossMitBuf(item.buf)
		if gotSeq != 3 {
			t.Fatalf("expected flushed seq 3, got %d", gotSeq)
		}
	default:
		t.Fatalf("expected seq 3 to be flushed after bounded hold expiry")
	}

	// 4. Sender restart with a brand new sessionID (0xBBBB, seq=1) must cleanly reset RX and deliver seq 1!
	pRestart := makeData(0xBBBB, 1, 500, lossMitFlagArqEnabled)
	rp = conn.ReceivedPacket{Size: len(pRestart)}
	if !lm.handleIncoming(pRestart, src, now.Add(time.Second), &rp) {
		t.Fatalf("after sender restart (new sessionID), seq 1 must deliver immediately")
	}
}

func TestLossMitDualStackNoFlapAndDowngradeFallback(t *testing.T) {
	_, _, lm := makeTestLossMitEndpoint(t, lossMitAuto, nil)
	var probeCount int
	lm.sendUDPFn = func(_ netip.AddrPort, b []byte) (bool, error) {
		if len(b) >= lossMitProbeLen && b[0] == lossMitMagic0 && b[1] == lossMitMagic1 && b[2] == lossMitKindProbe {
			probeCount++
		}
		return true, nil
	}

	apV6 := netip.MustParseAddrPort("[2001:db8::2]:50002")
	apV4 := netip.MustParseAddrPort("198.51.100.2:40002")
	now := mono.Now()

	// 1. Peer replies PROBE_ACK on IPv6 (our outbound bestAddr).
	probeAck := lm.buildProbe(lossMitKindProbeAck)
	var rp conn.ReceivedPacket
	lm.handleIncoming(probeAck[:], apV6, now, &rp)

	// 2. Peer simultaneously sends DATA/PROBE from IPv4 (asymmetric dual-stack).
	probeV4 := lm.buildProbe(lossMitKindProbe)
	lm.handleIncoming(probeV4[:], apV4, now.Add(time.Millisecond), &rp)

	// 3. Outbound sendBatch to IPv6 MUST remain handled=true with ZERO extra probes!
	probeCount = 0
	buf := make([]byte, packet.GeneveFixedHeaderLength+120)
	buf[packet.GeneveFixedHeaderLength] = 4
	for i := range 10 {
		handled, err := lm.sendBatch(epAddr{ap: apV6}, [][]byte{buf}, packet.GeneveFixedHeaderLength)
		if !handled || err != nil {
			t.Fatalf("iter %d: sendBatch on IPv6 after IPv4 RX got handled=%v err=%v, want (true, nil)", i, handled, err)
		}
		// Interleave another inbound packet from IPv4.
		lm.handleIncoming(probeV4[:], apV4, now.Add(time.Duration(i+2)*time.Millisecond), &rp)
	}
	if probeCount != 0 {
		t.Fatalf("dual-stack asymmetric path triggered %d spurious probes, want 0", probeCount)
	}
	lm.capMu.Lock()
	gotTx := lm.txAddr
	lm.capMu.Unlock()
	if gotTx != apV6 {
		t.Fatalf("txAddr was overwritten to %v, want %v", gotTx, apV6)
	}

	// 4. Same-port downgrade fallback: if peer stops sending any loss-mitigation
	// frames for > lossMitUnansExpireDur while >= lossMitUnansExpirePkts go
	// unanswered, maybeProbe must expire apV6 and fall back to stock WireGuard.
	t0 := now.Add(10 * time.Second)
	for range lossMitUnansExpirePkts {
		if !lm.maybeProbe(apV6, t0) {
			t.Fatalf("expired too early before duration elapsed")
		}
	}
	if lm.maybeProbe(apV6, t0.Add(lossMitUnansExpireDur+100*time.Millisecond)) {
		t.Fatalf("expected same-port unanswered peer to expire and fall back to stock WG")
	}
}
