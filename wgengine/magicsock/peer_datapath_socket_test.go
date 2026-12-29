// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/batching"
	"tailscale.com/tstest"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
)

func TestPeerDatapathConnectedSocketTXRX(t *testing.T) {
	if !connectedPeerSocketsSupported {
		t.Skip("connected peer sockets not supported on this OS")
	}
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})

	// Warm session and trigger connected socket open on both peers.
	for i := range 8 {
		seq := uint64(i + 1)
		injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, seq)})
		receiveDatapathPacket(t, b, 1280, seq)
		injectDatapathBatch(t, b, [][]byte{datapathTestPacket(1280, b.ip, a.ip, seq+100)})
		receiveDatapathPacket(t, a, 1280, seq+100)
	}

	wantB := b.conn.pconn4.LocalAddr().AddrPort()
	wantA := a.conn.pconn4.LocalAddr().AddrPort()

	if err := tstest.WaitFor(2*time.Second, func() error {
		ra, okA := a.peer.peerConnectedRemote(b.key.Public())
		rb, okB := b.peer.peerConnectedRemote(a.key.Public())
		if !okA || ra != wantB {
			return errors.New("waiting for a's connected socket to b")
		}
		if !okB || rb != wantA {
			return errors.New("waiting for b's connected socket to a")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Send a full batch over the established connected sockets in both directions.
	batch := make([][]byte, 32)
	for i := range batch {
		batch[i] = datapathTestPacket(1280, a.ip, b.ip, uint64(1000+i))
	}
	injectDatapathBatch(t, a, batch)
	for i := range batch {
		receiveDatapathPacket(t, b, 1280, uint64(1000+i))
	}
}

func TestPeerDatapathConnectedSocketRebind(t *testing.T) {
	if !connectedPeerSocketsSupported {
		t.Skip("connected peer sockets not supported on this OS")
	}
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})

	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, 1)})
	receiveDatapathPacket(t, b, 1280, 1)

	_, genBefore, _ := a.conn.pconn4.seedInfo()

	// Rebind local seed socket on a (keeps port, increments generation).
	if err := a.conn.rebind(keepCurrentPort); err != nil {
		t.Fatalf("rebind: %v", err)
	}
	_, genAfter, _ := a.conn.pconn4.seedInfo()
	if genAfter <= genBefore {
		t.Fatalf("seed generation did not increment: before=%d after=%d", genBefore, genAfter)
	}

	// Traffic should transparently rotate the connected socket and keep flowing.
	for i := range 8 {
		seq := uint64(10 + i)
		injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, seq)})
		receiveDatapathPacket(t, b, 1280, seq)
	}

	pA := a.peer.dir.lookupKey(b.key.Public())
	if pA == nil {
		t.Fatal("missing peer on a")
	}
	pA.sockMu.Lock()
	gotGen := pA.sockState.SeedGen
	hasSock := pA.sock != nil
	pA.sockMu.Unlock()
	if !hasSock || gotGen != genAfter {
		t.Fatalf("connected socket did not rotate on rebind: hasSock=%v gotGen=%d wantGen=%d", hasSock, gotGen, genAfter)
	}
}

func TestPeerDatapathConnectedSocketRoaming(t *testing.T) {
	if !connectedPeerSocketsSupported {
		t.Skip("connected peer sockets not supported on this OS")
	}
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})

	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, 1)})
	receiveDatapathPacket(t, b, 1280, 1)

	oldB := b.conn.pconn4.LocalAddr().AddrPort()

	// Roam b to a brand-new local port.
	if err := b.conn.rebind(dropCurrentPort); err != nil {
		t.Fatalf("rebind b: %v", err)
	}
	newB := b.conn.pconn4.LocalAddr().AddrPort()
	if newB == oldB {
		t.Skip("kernel reassigned identical ephemeral port")
	}

	// Update a's endpoint bestAddr to b's new port (simulating disco pong after roam).
	a.conn.mu.Lock()
	ep := a.conn.peerMap.byNodeKey[b.key.Public()].ep
	a.conn.mu.Unlock()
	ep.mu.Lock()
	now := mono.Now()
	ep.setBestAddrLocked(addrQuality{epAddr: epAddr{ap: newB}, wireMTU: 1280})
	ep.trustBestAddrUntil = now.Add(time.Minute)
	ep.publishDirectPathLocked()
	ep.mu.Unlock()

	for i := range 8 {
		seq := uint64(20 + i)
		injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, seq)})
		receiveDatapathPacket(t, b, 1280, seq)
	}

	ra, ok := a.peer.peerConnectedRemote(b.key.Public())
	if !ok || ra != newB {
		t.Fatalf("connected socket did not rotate after roam: ok=%v remote=%v want=%v", ok, ra, newB)
	}
}

func TestPeerDatapathConnectedSocketIdleTeardown(t *testing.T) {
	if !connectedPeerSocketsSupported {
		t.Skip("connected peer sockets not supported on this OS")
	}
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})
	a.peer.setIdleTimeout(120 * time.Millisecond)

	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, 1)})
	receiveDatapathPacket(t, b, 1280, 1)

	if _, ok := a.peer.peerConnectedRemote(b.key.Public()); !ok {
		t.Fatal("expected connected socket after traffic")
	}

	// Wait for idle teardown of both connected socket and demand-driven TX worker.
	if err := tstest.WaitFor(2*time.Second, func() error {
		if _, ok := a.peer.peerConnectedRemote(b.key.Public()); ok {
			return errors.New("connected socket still open after idle")
		}
		if a.peer.peerTXWorkerRunning(b.key.Public()) {
			return errors.New("TX worker still running after idle")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// New traffic transparently respawns the TX worker and reopens the socket.
	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, 2)})
	receiveDatapathPacket(t, b, 1280, 2)
	if _, ok := a.peer.peerConnectedRemote(b.key.Public()); !ok {
		t.Fatal("expected connected socket to reopen on new traffic")
	}
}

type blockingPeerSocket struct {
	block  chan struct{}
	remote netip.AddrPort
}

func (s *blockingPeerSocket) WriteBatch([][]byte, int) error {
	<-s.block
	return errors.New("stalled socket closed")
}
func (s *blockingPeerSocket) ReadBatch([]byte, []batching.ReceivedPacket) (int, error) {
	<-s.block
	return 0, errors.New("stalled socket closed")
}
func (s *blockingPeerSocket) RemoteAddr() netip.AddrPort { return s.remote }
func (s *blockingPeerSocket) LocalAddr() netip.AddrPort  { return netip.AddrPort{} }
func (s *blockingPeerSocket) Close() error {
	select {
	case <-s.block:
	default:
		close(s.block)
	}
	return nil
}

// Verify that a completely stalled peer TX socket cannot stall readTUN,
// another active peer's TX, or inbound RX.
func TestPeerDatapathBackpressureIsolation(t *testing.T) {
	a := newDatapathTestStack(t, 1)
	b1 := newDatapathTestStack(t, 2)
	b2 := newDatapathTestStack(t, 3)
	a.peerMode, b1.peerMode, b2.peerMode = true, true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b1, b2})
	configureDatapathTestStack(t, b1, []*datapathTestStack{a})
	configureDatapathTestStack(t, b2, []*datapathTestStack{a})

	// Establish both peers.
	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b1.ip, 1)})
	receiveDatapathPacket(t, b1, 1280, 1)
	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b2.ip, 2)})
	receiveDatapathPacket(t, b2, 1280, 2)

	// Replace b1's connected socket on a with a permanently stalled socket.
	p1 := a.peer.dir.lookupKey(b1.key.Public())
	if p1 == nil {
		t.Fatal("missing peer b1 on a")
	}
	stalled := &blockingPeerSocket{
		block:  make(chan struct{}),
		remote: b1.conn.pconn4.LocalAddr().AddrPort(),
	}
	defer stalled.Close()

	seedPort, seedGen, _ := a.conn.pconn4.seedInfo()
	p1.closeConnectedSocket()
	p1.sockMu.Lock()
	p1.sock = stalled
	p1.sockState = PeerSocketState{
		Phase:     PeerSocketConnected,
		Remote:    stalled.remote,
		LocalPort: seedPort,
		SeedGen:   seedGen,
	}
	p1.sockMu.Unlock()

	// Flood b1 until its per-peer TX queue overflows and tail-drops, even if
	// the test TUN coalesces multiple injected batches per read.
	deadline := time.Now().Add(2 * time.Second)
	for seq := uint64(100); a.peer.Stats().IngressDrops == 0 && time.Now().Before(deadline); seq++ {
		injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b1.ip, seq)})
	}
	if a.peer.Stats().IngressDrops == 0 {
		t.Fatal("expected tail-drop on stalled peer b1's full TX queue")
	}

	// While b1 is completely stalled, b2 TX and RX must continue unimpeded.
	for i := range 16 {
		seq := uint64(500 + i)
		injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b2.ip, seq)})
		receiveDatapathPacket(t, b2, 1280, seq)
		injectDatapathBatch(t, b2, [][]byte{datapathTestPacket(1280, b2.ip, a.ip, seq+1000)})
		receiveDatapathPacket(t, a, 1280, seq+1000)
	}
}

func TestPeerDatapathSyncPeerLookupAndHybridState(t *testing.T) {
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})

	// Before activation, SyncPeerLookup must NOT call lookup for inactive peers.
	var calls atomic.Int32
	if err := a.peer.SyncPeerLookup(b.key.Public(), func(key.NodePublic) (PeerDatapathPeerConfig, bool) {
		calls.Add(1)
		return PeerDatapathPeerConfig{}, false
	}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatalf("SyncPeerLookup called lookup %d times for inactive peer, want 0", calls.Load())
	}

	// Configure both peers for hybrid PQ handshakes and observe PeerDatapathState.Hybrid.
	var gotState atomic.Pointer[PeerDatapathState]
	if err := a.peer.SetStateFunc(func(k key.NodePublic, st PeerDatapathState) {
		if k == b.key.Public() && st.State == PeerStateEstablished {
			s := st
			gotState.Store(&s)
		}
	}); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]*datapathTestStack{{a, b}, {b, a}} {
		peer := pair[1]
		conf := PeerDatapathPeerConfig{
			Key:        peer.key.Public(),
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(peer.ip, 32)},
			Hybrid:     true,
		}
		if err := pair[0].peer.SetPeerConfigFunc(func(k key.NodePublic) (PeerDatapathPeerConfig, bool) {
			return conf, k == conf.Key
		}); err != nil {
			t.Fatal(err)
		}
	}

	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, 1)})
	receiveDatapathPacket(t, b, 1280, 1)

	if err := tstest.WaitFor(2*time.Second, func() error {
		st := gotState.Load()
		if st == nil {
			return errors.New("waiting for PeerStateEstablished")
		}
		if !st.Hybrid {
			t.Fatalf("PeerDatapathState.Hybrid = false, want true")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Now that b is active on a, SyncPeerLookup must invoke lookup.
	if err := a.peer.SyncPeerLookup(b.key.Public(), func(k key.NodePublic) (PeerDatapathPeerConfig, bool) {
		calls.Add(1)
		return PeerDatapathPeerConfig{
			Key:        k,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(b.ip, 32)},
			Hybrid:     true,
		}, true
	}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("SyncPeerLookup called lookup %d times for active peer, want 1", calls.Load())
	}
}
