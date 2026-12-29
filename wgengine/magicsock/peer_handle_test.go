// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"encoding/binary"
	"errors"
	"reflect"
	"runtime"
	"testing"

	"go4.org/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

func TestPeerHandleLifetime(t *testing.T) {
	c := newTestConn(t)
	n := &tailcfg.Node{ID: 1, Key: key.NewNode().Public(), IsWireGuardOnly: true}
	c.UpsertPeer(n.View())
	p, err := c.PeerHandle(n.Key)
	if err != nil {
		t.Fatal(err)
	}
	if p.NodeKey() != n.Key || p.IsRetired() {
		t.Fatal("new handle has wrong identity/lifetime")
	}
	// Both incremental and full configuration updates preserve the handle.
	n.Name = "updated"
	c.UpsertPeer(n.View())
	c.SetNetworkMap(tailcfg.NodeView{}, []tailcfg.NodeView{n.View()})
	if again, err := c.PeerHandle(n.Key); err != nil || again != p {
		t.Fatal("configuration update replaced handle", err)
	}
	// A foreign Conn must not use this handle's transports. Empty batches
	// suffice: rejection happens before touching sockets or packet buffers.
	if err := new(Conn).SendToPeer(p, nil, 0); !errors.Is(err, errPeerHandleOwner) {
		t.Fatal("foreign Conn accepted handle", err)
	}
	c.RemovePeer(n.ID)
	if !p.IsRetired() {
		t.Fatal("removal did not retire handle")
	}
	if _, err := c.PeerHandle(n.Key); err == nil {
		t.Fatal("removed peer still resolves")
	}
	c.UpsertPeer(n.View())
	replacement, err := c.PeerHandle(n.Key)
	if err != nil || replacement == p || replacement.IsRetired() {
		t.Fatal("same-key re-add reused retired lifetime", err)
	}
	if err := c.SendToPeer(p, nil, 0); !errors.Is(err, errPeerRetired) {
		t.Fatal("retired handle accepted", err)
	}
	// Node key rotation retires the current lifetime too.
	oldKey := n.Key
	n.Key = key.NewNode().Public()
	c.UpsertPeer(n.View())
	rotated, err := c.PeerHandle(n.Key)
	if err != nil || rotated == replacement || !replacement.IsRetired() {
		t.Fatal("key rotation did not replace lifetime", err)
	}
	if _, err := c.PeerHandle(oldKey); err == nil {
		t.Fatal("rotated key still resolves")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if !rotated.IsRetired() {
		t.Fatal("Conn close did not fence handle")
	}
	if _, err := c.PeerHandle(n.Key); !errors.Is(err, errConnClosed) {
		t.Fatal("closed Conn resolved handle", err)
	}
}

func TestPeerHandleZero(t *testing.T) {
	for _, p := range []*PeerHandle{nil, new(PeerHandle)} {
		if !p.IsRetired() || !p.NodeKey().IsZero() {
			t.Fatal("invalid handle is usable")
		}
		if err := new(Conn).SendToPeer(p, nil, 0); !errors.Is(err, errPeerRetired) {
			t.Fatal("invalid handle accepted", err)
		}
	}
}

func TestPeerHandleIdlePopulation(t *testing.T) {
	// Intentionally use an unstarted Conn: no socket, WireGuard core or worker
	// exists. Test the lightweight registry seam in isolation, not resource
	// costs of existing endpoint/discovery setup or NewConn background work.
	c := &Conn{peerMap: newPeerMap(), logf: logger.Discard}
	before := runtime.NumGoroutine()
	for i := range 10000 {
		var raw [32]byte
		binary.LittleEndian.PutUint64(raw[:], uint64(i+1))
		ep := &endpoint{c: c, nodeID: tailcfg.NodeID(i + 1), publicKey: key.NodePublicFromRaw32(mem.B(raw[:])), isWireguardOnly: true}
		c.peerMap.upsertEndpoint(ep, key.DiscoPublic{}, false)
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Fatalf("idle peer installation added goroutines: before=%d after=%d", before, after)
	}
	if c.peerMap.nodeCount() != 10000 {
		t.Fatal("idle population missing peers")
	}
	var p *PeerHandle
	for _, pi := range c.peerMap.byNodeKey {
		p = &pi.PeerHandle
		if p.IsRetired() || pi.ep.heartBeatTimer != nil || pi.ep.probeUDPLifetime != nil {
			t.Fatal("idle peer acquired execution resources")
		}
	}
	if allocs := testing.AllocsPerRun(100, func() {
		got, err := c.PeerHandle(p.NodeKey())
		if err != nil || got != p {
			panic("unstable peer lookup")
		}
	}); allocs != 0 {
		t.Fatalf("stable handle lookup allocated: %v", allocs)
	}
	t.Logf("handle=%d bytes; peer registry record=%d bytes; existing endpoint=%d bytes (excluding referenced storage)",
		reflect.TypeFor[PeerHandle]().Size(), reflect.TypeFor[peerInfo]().Size(), reflect.TypeFor[endpoint]().Size())
}

var benchmarkPeerInfo *peerInfo

func BenchmarkPeerHandleRecord(b *testing.B) {
	ep := &endpoint{}
	b.ReportAllocs()
	for range b.N {
		benchmarkPeerInfo = &peerInfo{PeerHandle: PeerHandle{ep: ep}}
	}
}
