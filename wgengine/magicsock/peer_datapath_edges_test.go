// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	core "github.com/tailscale/wireguard-go/peer"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/logger"
)

func waitDatapathCondition(t *testing.T, fn func() bool) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !fn() {
		select {
		case <-tick.C:
		case <-deadline.C:
			t.Fatal("datapath condition timeout")
		}
	}
}

func TestMagicDatapathGeneve(t *testing.T) {
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	a.geneve, b.geneve = true, true
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})
	for _, d := range [][2]*datapathTestStack{{a, b}, {b, a}} {
		batch := make([][]byte, 64)
		for i := range batch {
			batch[i] = datapathTestPacket(1280, d[0].ip, d[1].ip, uint64(i))
		}
		injectDatapathBatch(t, d[0], batch)
		for i := range batch {
			receiveDatapathPacket(t, d[1], 1280, uint64(i))
		}
	}
}

func TestMagicDatapathDERP(t *testing.T) {
	derpMap, cleanup := runDERPAndStun(t, logger.Discard, localhostListener{}, tsaddr.TailscaleServiceIP())
	defer cleanup()
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	a.forceDERP, b.forceDERP = true, true
	for _, s := range []*datapathTestStack{a, b} {
		s.conn.SetDERPMap(derpMap)
		s.conn.ForceSetNearestDERP(1)
		s.conn.WaitReady(t)
	}
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})
	for _, d := range [][2]*datapathTestStack{{a, b}, {b, a}} {
		p := datapathTestPacket(1280, d[0].ip6, d[1].ip6, 77)
		injectDatapathBatch(t, d[0], [][]byte{p})
		receiveDatapathPacket(t, d[1], 1280, 77)
	}
}

func TestMagicDatapathSourcePolicyKeepaliveAndRekey(t *testing.T) {
	a, b := newDatapathTestStack(t, 1), newDatapathTestStack(t, 2)
	a.peerMode, b.peerMode = true, true
	a.keepalive = 50 * time.Millisecond
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	configureDatapathTestStack(t, b, []*datapathTestStack{a})
	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, 1)})
	receiveDatapathPacket(t, b, 1280, 1)
	before := a.peer.Stats().ControlTransmits
	waitDatapathCondition(t, func() bool { return a.peer.Stats().ControlTransmits > before })
	// Authenticated payloads from an unauthorized source must not reach tstun.
	bad := datapathTestPacket(1280, b.ip, b.ip, 2)
	injectDatapathBatch(t, a, [][]byte{bad})
	waitDatapathCondition(t, func() bool { return b.peer.Stats().SourceDrops > 0 })
	select {
	case <-b.tun.in:
		t.Fatal("unauthorized source delivered")
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.peer.Rekey(ctx, b.key.Public()); err != core.ErrRateLimited {
		t.Fatal("shared initiation guard", err)
	}
	// Real UDP timers use real time; wait once to exercise a legal explicit
	// rekey. This test is not included in benchmark timing.
	time.Sleep(core.RekeyTimeout + 10*time.Millisecond)
	if err := a.peer.Rekey(ctx, b.key.Public()); err != nil {
		t.Fatal(err)
	}
	injectDatapathBatch(t, a, [][]byte{datapathTestPacket(1280, a.ip, b.ip, 3)})
	receiveDatapathPacket(t, b, 1280, 3)
	a.peer.Close()
	a.peer.Close()
	b.peer.Close()
	if a.peer.d.indexes.Len() != 0 || b.peer.d.indexes.Len() != 0 {
		t.Fatal("index leak on close")
	}
}

func TestDatapathIPBounds(t *testing.T) {
	good := datapathTestPacket(64, tsaddr.TailscaleServiceIP(), tsaddr.TailscaleServiceIP(), 1)
	for _, n := range []int{0, 1, 19} {
		if _, _, _, ok := datapathIP(good[:n]); ok {
			t.Fatal("short IP accepted", n)
		}
	}
	bad := append([]byte(nil), good...)
	bad[0] = 0x44
	if _, _, _, ok := datapathIP(bad); ok {
		t.Fatal("short IHL accepted")
	}
	bad = append([]byte(nil), good...)
	binary.BigEndian.PutUint16(bad[2:4], 100)
	if _, _, _, ok := datapathIP(bad); ok {
		t.Fatal("overflow length accepted")
	}
	if _, _, n, ok := datapathIP(append(good, make([]byte, 16)...)); !ok || n != 64 {
		t.Fatal("padding trim", n, ok)
	}
}
