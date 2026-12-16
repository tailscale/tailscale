// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tailscale/wireguard-go/tun/tuntest"
	"tailscale.com/disco"
	"tailscale.com/envknob"
	"tailscale.com/net/netaddr"
	"tailscale.com/net/stun"
	"tailscale.com/net/tstun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstest/natlab"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/ringlog"
)

func Test_endpoint_handlePongConnLocked_fullSizeProbe(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "true")
	addr := epAddr{ap: netip.MustParseAddrPort("[2001:db8::1]:41641")}
	synctest.Test(t, func(t *testing.T) {
		c := &Conn{logf: t.Logf, peerMap: newPeerMap()}
		c.discoAtomic.Set(key.NewDisco())
		de := &endpoint{
			c:             c,
			sentPing:      make(map[stun.TxID]sentPing),
			endpointState: map[netip.AddrPort]*endpointState{addr.ap: {}},
			debugUpdates:  ringlog.New[EndpointChange](10),
		}
		de.updateDiscoKey(key.NewDisco().Public())
		di := &discoInfo{discoKey: key.NewDisco().Public(), discoShort: "test"}
		smallPong := func() {
			txid := stun.NewTxID()
			timer := time.NewTimer(time.Hour)
			timer.Stop()
			de.mu.Lock()
			de.sentPing[txid] = sentPing{to: addr, at: mono.Now(), timer: timer, purpose: pingDiscovery}
			de.mu.Unlock()
			de.handlePongConnLocked(&disco.Pong{TxID: txid, Src: addr.ap}, di, addr)
		}
		probes := func() (txids []stun.TxID) {
			de.mu.Lock()
			defer de.mu.Unlock()
			for txid, sp := range de.sentPing {
				if sp.probe == pathMTUPing && sp.size == fullSizePingSize() {
					txids = append(txids, txid)
				}
			}
			return txids
		}

		func() {
			// Hold c.mu as callers of handlePongConnLocked do. It also keeps the probe's send (there's no socket) from failing and forgetting it.
			c.mu.Lock()
			defer c.mu.Unlock()
			smallPong()
			smallPong()
			probe := probes()
			if len(probe) != 1 {
				t.Fatalf("small pongs sent %d full-size pings, want 1", len(probe))
			}
			if de.bestAddr.epAddr == addr {
				t.Fatal("small pong promoted an unverified path")
			}
			de.handlePongConnLocked(&disco.Pong{TxID: probe[0], Src: addr.ap}, di, addr)
			if de.bestAddr.epAddr != addr {
				t.Fatal("full-size pong did not promote the path")
			}
			smallPong()
			if de.bestAddr.epAddr != addr {
				t.Fatal("small pong dropped a verified path")
			}
		}()
		synctest.Wait()

		de.mu.Lock()
		de.endpointState[addr.ap].clear() // a network change
		de.mu.Unlock()
		time.Sleep(time.Second)
		trust := de.trustBestAddrUntil
		smallPong()
		if de.trustBestAddrUntil != trust {
			t.Fatal("small pong extended trust after the path's state was cleared")
		}
	})
}

func TestNoteRecvActivityFullSizeProbe(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "true")
	addr := epAddr{ap: netip.MustParseAddrPort("[2001:db8::1]:41641")}
	de := &endpoint{
		c:                 &Conn{logf: t.Logf},
		heartbeatDisabled: true,
		bestAddr:          addrQuality{epAddr: addr},
		endpointState:     map[netip.AddrPort]*endpointState{addr.ap: {}},
	}
	now := mono.Now()
	de.noteRecvActivity(addr, now)
	if de.trustBestAddrUntil != 0 {
		t.Fatal("received data trusted an unverified path with heartbeats disabled")
	}
	de.endpointState[addr.ap].pathMTU.verified = fullSizePingSize()
	de.noteRecvActivity(addr, now)
	if de.trustBestAddrUntil != now.Add(trustUDPAddrDuration) {
		t.Fatal("received data didn't trust a verified path with heartbeats disabled")
	}
}

func TestPathMTUProbeDue(t *testing.T) {
	// Waits are jittered ±20%, so check outside that window.
	early := func(d time.Duration) time.Duration { return d * 79 / 100 }
	late := func(d time.Duration) time.Duration { return d * 121 / 100 }
	var p pathMTUProbe
	at := mono.Now()
	for i := range fullSizeProbeTries {
		if !p.due(at) {
			t.Fatalf("try %d not due", i+1)
		}
		p.sent(at)
		if i < fullSizeProbeTries-1 && (p.due(at.Add(early(discoPingInterval))) || !p.due(at.Add(late(discoPingInterval)))) {
			t.Fatalf("try %d not retried about discoPingInterval later", i+1)
		}
		at = at.Add(late(discoPingInterval))
	}
	last := p.sentAt
	if p.due(last.Add(early(pathMTURetryMin))) || !p.due(last.Add(late(pathMTURetryMin))) {
		t.Error("an unanswered round isn't retried about pathMTURetryMin later")
	}

	// An answered round is confirmed again about pathMTUConfirmInterval later.
	next := last.Add(late(pathMTURetryMin))
	p.sent(next)
	p.answer(fullSizePingSize(), p.round, next)
	if p.due(next.Add(early(pathMTUConfirmInterval))) || !p.due(next.Add(late(pathMTUConfirmInterval))) {
		t.Error("a usable path isn't confirmed about pathMTUConfirmInterval later")
	}
}

func TestPathMTUHint(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "true")
	addr := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:41641")}
	start := mono.Now()
	p := pathMTUProbe{}
	p.sent(start)
	p.answer(fullSizePingSize(), p.round, start)
	de := &endpoint{
		c:             &Conn{logf: t.Logf},
		endpointState: map[netip.AddrPort]*endpointState{addr.ap: {pathMTU: p}},
	}
	ps := &de.endpointState[addr.ap].pathMTU
	soon := start.Add(time.Minute)
	if ps.due(soon) {
		t.Fatal("verified path due long before its confirmation")
	}
	de.notePathMTUHintLocked(addr, soon)
	if !ps.due(soon) || !ps.usable() {
		t.Fatalf("after a hint: due = %v, usable = %v; want a round due at once and the path still usable", ps.due(soon), ps.usable())
	}
	if !ps.sent(soon) {
		t.Fatal("hinted round didn't start fresh")
	}
	de.notePathMTUHintLocked(addr, soon.Add(time.Second))
	if ps.hinted {
		t.Error("hint taken during a round")
	}
	ps.answer(fullSizePingSize(), ps.round, soon)
	de.notePathMTUHintLocked(addr, soon.Add(pathMTUHintMinInterval/2))
	if ps.hinted {
		t.Error("hint taken within pathMTUHintMinInterval of the last one")
	}
	de.notePathMTUHintLocked(addr, soon.Add(pathMTUHintMinInterval))
	if !ps.hinted {
		t.Error("hint after pathMTUHintMinInterval ignored")
	}
}

func TestPathMTUProbeAnswer(t *testing.T) {
	full := fullSizePingSize()
	start := mono.Now()
	var p pathMTUProbe

	// Rounds are counted when decided, not started, so one restarted after the peer went idle doesn't count.
	rounds := metricPathMTURounds.Value()
	p.sent(start.Add(-2 * pathMTURoundMaxGap))
	p.sent(start)
	if got := metricPathMTURounds.Value() - rounds; got != 0 {
		t.Errorf("undecided rounds counted: %d", got)
	}
	p.answer(full, p.round, start)
	if got := metricPathMTURounds.Value() - rounds; got != 1 {
		t.Errorf("rounds after one passed = %d, want 1", got)
	}
	p = pathMTUProbe{}
	p.sent(start)
	p.carried(discoPingSize)
	if p.usable() || p.verified != discoPingSize {
		t.Fatalf("after a small pong: usable = %v, verified = %d; want false, %d", p.usable(), p.verified, discoPingSize)
	}
	p.answer(full-80, p.round, start)
	if p.usable() || p.verified != full-80 {
		t.Fatalf("before the full-size pong: usable = %v, verified = %d; want false, %d", p.usable(), p.verified, full-80)
	}
	p.answer(full, p.round, start)
	if !p.usable() || p.verified != full {
		t.Fatalf("after the full-size pong: usable = %v, verified = %d; want true, %d", p.usable(), p.verified, full)
	}
	p.answer(full+100, p.round, start)
	if p.verified != full+100 {
		t.Errorf("a larger pong left verified at %d, want %d: the record isn't capped at full size", p.verified, full+100)
	}

	// A confirmation round keeps the path usable until it's lost, ignores pongs from earlier rounds, and small pongs don't shrink it.
	later := start.Add(pathMTUConfirmInterval)
	prev := p.round
	p.sent(later)
	p.answer(full, prev, start)
	if p.answered {
		t.Error("a pong from the previous round counted")
	}
	p.carried(discoPingSize)
	if !p.usable() || p.verified != full+100 {
		t.Errorf("during a confirmation round: usable = %v, verified = %d; want true, %d", p.usable(), p.verified, full+100)
	}

	// A path that failed before keeps its back-off when it becomes usable again, and only loses it by passing a confirmation, so one that carries full size only some of the time doesn't flap.
	f := pathMTUProbe{failures: 2}
	f.sent(start)
	f.answer(full, f.round, start)
	if !f.usable() || f.failures != 2 {
		t.Errorf("after becoming usable again: usable = %v, failures = %d; want true, 2", f.usable(), f.failures)
	}
	f.sent(later)
	f.answer(full, f.round, later)
	if f.failures != 0 {
		t.Errorf("after a passed confirmation: failures = %d, want 0", f.failures)
	}
}

func TestPathMTUProbeSizes(t *testing.T) {
	full := fullSizePingSize()
	for _, ep := range []epAddr{
		{ap: netip.MustParseAddrPort("192.0.2.1:41641")},
		{ap: netip.MustParseAddrPort("[2001:db8::1]:41641")},
		relayAddr("192.0.2.9:7777"),
	} {
		for _, search := range []bool{false, true} {
			sizes := pathMTUProbeSizes(ep, search)
			if !slices.IsSorted(sizes) || !slices.Contains(sizes, full) || pingSizeToPktLen(sizes[0], ep) != 1280 {
				t.Errorf("%v search=%v: sizes %v should ascend from the 1280-byte step and include full size", ep, search, sizes)
			}
			if above := slices.Max(sizes) > full; above != search {
				t.Errorf("%v search=%v: sizes %v; want sizes above full size only with search", ep, search, sizes)
			}
		}
	}
	// Relay paths never search: nothing sets DF on the second leg.
	de := &endpoint{c: &Conn{}}
	de.c.peerMTUEnabled.Store(true)
	if got := de.pathMTUProbeSizesLocked(relayAddr("192.0.2.9:7777")); slices.Max(got) != full {
		t.Errorf("relay path sizes %v go above full size", got)
	}
	// A size over MaxDiscoPingSize is left out rather than sent cut down.
	if got := probeSizesFrom([]int{1252, MaxDiscoPingSize + 1}, epAddr{ap: netip.MustParseAddrPort("192.0.2.1:41641")}, true, full); slices.Contains(got, MaxDiscoPingSize+1) {
		t.Errorf("sizes %v include one over MaxDiscoPingSize", got)
	}
}

func relayAddr(s string) epAddr {
	ep := epAddr{ap: netip.MustParseAddrPort(s)}
	ep.vni.Set(7)
	return ep
}

func TestPathMTUAbandonRound(t *testing.T) {
	addr := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:41641")}
	usable := netip.MustParseAddrPort("192.0.2.2:41641")
	start := mono.Now()
	de := &endpoint{
		c:             &Conn{logf: t.Logf},
		endpointState: map[netip.AddrPort]*endpointState{addr.ap: {}, usable: {}},
		debugUpdates:  ringlog.New[EndpointChange](10),
	}
	u := &de.endpointState[usable].pathMTU
	u.sent(start)
	u.answer(fullSizePingSize(), u.round, start)
	p := &de.endpointState[addr.ap].pathMTU
	p.sent(start)
	p.gateSent = fullSizeProbeCopies
	round := p.round

	// The round's pings are dropped (as by invalidateDiscoPathLocked), so it's abandoned rather than left waiting for losses that will never be counted.
	de.abandonPathMTURoundsLocked()
	if p.inRound() || p.round == round || !p.due(start) {
		t.Errorf("round not abandoned: inRound = %v, new round = %v, due = %v", p.inRound(), p.round != round, p.due(start))
	}
	if p.failures != 0 {
		t.Error("an abandoned round counted as a failure")
	}
	de.noteFullSizeProbeLostLocked(sentPing{to: addr, at: start, size: fullSizePingSize(), probe: pathMTUPing, pathMTURound: round})
	if p.gateLost != 0 {
		t.Error("a loss from the abandoned round counted in the next one")
	}

	// So is one on its last try, whose copies are still due.
	for i := range fullSizeProbeTries {
		p.sent(start.Add(time.Duration(i) * discoPingInterval))
	}
	round = p.round
	de.abandonPathMTURoundsLocked()
	if p.round == round {
		t.Error("a round on its last try wasn't abandoned")
	}
	if !u.usable() || u.due(start.Add(time.Second)) {
		t.Error("a usable path between rounds was disturbed")
	}
}

func TestPathMTUSearch(t *testing.T) {
	// Peer MTU discovery's search sizes are recorded as they're carried, come down when lost, and feed wireMTU; none of it decides whether the path is used.
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "true")
	addr := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:41641")}
	full := fullSizePingSize()
	start := mono.Now()
	de := &endpoint{c: &Conn{logf: t.Logf}, endpointState: map[netip.AddrPort]*endpointState{addr.ap: {}}, debugUpdates: ringlog.New[EndpointChange](10)}
	st := de.endpointState[addr.ap]

	// Without peer MTU discovery there's no DF, so a large "tailscale ping --size" may be fragmented and still answered: it counts as full size only, and wireMTU doesn't follow the record.
	st.pathMTU.sent(start)
	de.notePathMTUPongLocked(&st.pathMTU, sentPing{to: addr, at: start, purpose: pingCLI, size: 8000 - 28, pathMTURound: st.pathMTU.round}, start)
	if st.pathMTU.verified != full {
		t.Errorf("without DF a 8000-byte pong took the record to %d, want %d", st.pathMTU.verified, full)
	}
	if _, ok := de.recordWireMTULocked(addr); ok {
		t.Error("wireMTU follows the record without peer MTU discovery")
	}

	de.c.peerMTUEnabled.Store(true)
	if !de.c.PeerMTUEnabled() {
		return // no peer MTU discovery on this platform, so no larger sizes either
	}
	st.clear()
	if got, _ := de.recordWireMTULocked(addr); got != tstun.SafeWireMTU() {
		t.Errorf("wireMTU before full size = %d, want the assumed %d", got, tstun.SafeWireMTU())
	}
	reset := st.pathMTU.resetID // the resetID pings were sent under, until the state is reset at the end
	pong := func(size int, at mono.Time) {
		de.notePathMTUPongLocked(&st.pathMTU, sentPing{to: addr, at: at, purpose: pingHeartbeat, size: size, probe: pathMTUPing, pathMTUReset: reset, pathMTURound: st.pathMTU.round}, at.Add(time.Millisecond))
	}
	st.pathMTU.sent(start)
	pong(full, start)
	pong(1500-28, start)
	if !st.pathMTU.usable() || st.pathMTU.verified != 1500-28 {
		t.Fatalf("after the 1500 pong: usable = %v, verified = %d", st.pathMTU.usable(), st.pathMTU.verified)
	}
	if got, _ := de.recordWireMTULocked(addr); got != 1500 {
		t.Errorf("wireMTU = %d, want 1500 from the record", got)
	}

	// The next round carries full size and 1400 but loses 1500.
	later := start.Add(pathMTUConfirmInterval)
	st.pathMTU.sent(later)
	pong(full, later)
	pong(1400-28, later)
	lose1500 := sentPing{to: addr, at: later, size: 1500 - 28, probe: pathMTUPing, pathMTURound: st.pathMTU.round}
	for range fullSizeProbeCopies - 1 {
		de.noteFullSizeProbeLostLocked(lose1500)
	}
	if st.pathMTU.verified != 1500-28 {
		t.Errorf("losing some copies of 1500 lowered the record to %d", st.pathMTU.verified)
	}
	de.noteFullSizeProbeLostLocked(lose1500)
	if !st.pathMTU.usable() || st.pathMTU.verified != 1400-28 {
		t.Errorf("after losing every copy of 1500: usable = %v, verified = %d; want true, %d", st.pathMTU.usable(), st.pathMTU.verified, 1400-28)
	}
	// Losing a size larger than the record, such as one over the interface MTU, changes nothing.
	for range fullSizeProbeCopies {
		de.noteFullSizeProbeLostLocked(sentPing{to: addr, at: later, size: 9000 - 28, probe: pathMTUPing, pathMTURound: st.pathMTU.round})
	}
	if st.pathMTU.verified != 1400-28 || st.pathMTU.roundLost {
		t.Errorf("losing 9000: verified = %d, roundLost = %v", st.pathMTU.verified, st.pathMTU.roundLost)
	}

	// After a reset, pongs to pings sent before it don't count.
	st.clear()
	st.pathMTU.sent(start)
	pong(full, start) // sent under the old resetID
	if st.pathMTU.usable() {
		t.Error("a pong to a ping sent before the path was reset made it usable")
	}
}

func TestPathMTUProbeConfirmationLost(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "true")
	addr := epAddr{ap: netip.MustParseAddrPort("[2001:db8::1]:41641")}
	sibling := netip.MustParseAddrPort("[2001:db8::2]:41641")
	siblingBefore := metricPathMTUBestLostToSibling.Value()
	start := mono.Now()
	p := pathMTUProbe{}
	p.sent(start)
	p.answer(fullSizePingSize()+100, p.round, start) // such as a peer MTU pong; losing a round forgets it too
	if !p.usable() {
		t.Fatal("full-size pong didn't make the path usable")
	}
	de := &endpoint{
		c:             &Conn{logf: t.Logf},
		bestAddr:      addrQuality{epAddr: addr},
		endpointState: map[netip.AddrPort]*endpointState{addr.ap: {pathMTU: p}, sibling: {pathMTU: p}},
		debugUpdates:  ringlog.New[EndpointChange](10),
	}
	st := de.endpointState[addr.ap]
	at := start.Add(pathMTUConfirmInterval)
	for i := range fullSizeProbeTries {
		sent := at.Add(time.Duration(i) * discoPingInterval)
		st.pathMTU.sent(sent)
		st.pathMTU.gateSent += fullSizeProbeCopies // the copies all go out within fullSizeProbeCopyOffsets, long before any times out
		for c := range fullSizeProbeCopies {
			de.noteFullSizeProbeLostLocked(sentPing{to: addr, at: sent.Add(fullSizeProbeCopyOffsets[c]), size: fullSizePingSize(), probe: pathMTUPing, pathMTURound: st.pathMTU.round})
			last := i == fullSizeProbeTries-1 && c == fullSizeProbeCopies-1
			if !last && !st.pathMTU.usable() {
				t.Fatalf("path unusable after try %d copy %d was lost, before the whole round was", i+1, c+1)
			}
		}
	}
	if st.pathMTU.usable() || st.pathMTU.verified != discoPingSize {
		t.Errorf("after a lost confirmation round: usable = %v, verified = %d; want false and what the round carried (%d)", st.pathMTU.usable(), st.pathMTU.verified, discoPingSize)
	}
	if de.bestAddr.epAddr == addr {
		t.Error("path that stopped carrying full-size pings is still bestAddr")
	}
	if de.endpointState[sibling].pathMTU.usable() {
		t.Error("the peer's other path stayed usable without being verified again")
	}
	if got := metricPathMTUBestLostToSibling.Value() - siblingBefore; got != 1 {
		t.Errorf("best_lost_with_other_path rose by %d, want 1", got)
	}

	// It has to pass pathMTURecoverRounds rounds in a row, at the retry back-off, before it's usable again, and a lost round starts over.
	rp := &st.pathMTU
	pass := func(at mono.Time) {
		if !rp.due(at) {
			t.Fatalf("recovering path not due at %v", at)
		}
		rp.sent(at)
		rp.answer(fullSizePingSize(), rp.round, at)
	}
	next := at.Add(time.Hour)
	pass(next)
	next = next.Add(time.Hour)
	loseRound(de, addr, rp, next)
	for i := range pathMTURecoverRounds {
		next = next.Add(time.Hour)
		pass(next)
		if rp.usable() != (i == pathMTURecoverRounds-1) {
			t.Errorf("after %d passed rounds: usable = %v", i+1, rp.usable())
		}
	}
	if rp.due(next.Add(pathMTURetryMin)) {
		t.Error("a recovered path is still on the retry schedule")
	}
}

func TestPathMTUBackupPath(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "true")
	best := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:41641")}
	backup := epAddr{ap: netip.MustParseAddrPort("[2001:db8::1]:41641")}
	start := mono.Now()
	ok := pathMTUProbe{}
	ok.sent(start)
	ok.answer(fullSizePingSize(), ok.round, start)
	de := &endpoint{
		c:             &Conn{logf: t.Logf},
		bestAddr:      addrQuality{epAddr: best},
		endpointState: map[netip.AddrPort]*endpointState{best.ap: {pathMTU: ok}, backup.ap: {pathMTU: ok}},
		debugUpdates:  ringlog.New[EndpointChange](10),
	}
	st := de.endpointState[backup.ap]

	// A backup path verified long ago isn't switched to until it's confirmed again; the path in use doesn't need that.
	stale := start.Add(3 * pathMTUConfirmInterval)
	if !de.fullSizeOKLocked(backup, start.Add(time.Minute)) || de.fullSizeOKLocked(backup, stale) || !de.fullSizeOKLocked(best, stale) {
		t.Errorf("fullSizeOKLocked: recent backup %v, stale backup %v, stale best %v; want true, false, true", de.fullSizeOKLocked(backup, start.Add(time.Minute)), de.fullSizeOKLocked(backup, stale), de.fullSizeOKLocked(best, stale))
	}

	at := start.Add(pathMTUConfirmInterval)
	loseRound(de, backup, &st.pathMTU, at)
	if st.pathMTU.usable() {
		t.Error("backup path still usable after losing its confirmation round")
	}
	if !de.endpointState[best.ap].pathMTU.usable() || de.bestAddr.epAddr != best {
		t.Error("a backup path failing reset the path in use")
	}
}

func TestPathMTUProbeTimeoutKeepsBestAddr(t *testing.T) {
	addr := epAddr{ap: netip.MustParseAddrPort("[2001:db8::1]:41641")}
	for _, tt := range []struct {
		probe pathMTUPingKind
		keep  bool
	}{
		{pathMTUPing, true},     // a lost probe says nothing about whether the path is up
		{notPathMTUPing, false}, // a lost heartbeat after trust lapsed drops the path, as before
	} {
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		txid := stun.NewTxID()
		de := &endpoint{
			c:             &Conn{logf: t.Logf},
			bestAddr:      addrQuality{epAddr: addr},
			sentPing:      map[stun.TxID]sentPing{txid: {to: addr, at: mono.Now(), timer: timer, purpose: pingHeartbeat, size: fullSizePingSize(), probe: tt.probe}},
			endpointState: map[netip.AddrPort]*endpointState{addr.ap: {}},
			debugUpdates:  ringlog.New[EndpointChange](10),
		}
		de.discoPingTimeout(txid) // trustBestAddrUntil is zero, so trust has lapsed
		if kept := de.bestAddr.epAddr == addr; kept != tt.keep {
			t.Errorf("probe kind %v: bestAddr kept = %v, want %v", tt.probe, kept, tt.keep)
		}
	}
}

func TestPathMTUProbePongDoesntPromote(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_PROBE", "true")
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "false")
	best := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:41641")}
	other := epAddr{ap: netip.MustParseAddrPort("192.0.2.2:41641")}
	synctest.Test(t, func(t *testing.T) {
		c := &Conn{logf: t.Logf, peerMap: newPeerMap()}
		c.discoAtomic.Set(key.NewDisco())
		de := &endpoint{
			c:             c,
			sentPing:      make(map[stun.TxID]sentPing),
			endpointState: map[netip.AddrPort]*endpointState{best.ap: {}, other.ap: {}},
			debugUpdates:  ringlog.New[EndpointChange](10),
			bestAddr:      addrQuality{epAddr: best, latency: time.Second},
		}
		de.updateDiscoKey(key.NewDisco().Public())
		di := &discoInfo{discoKey: key.NewDisco().Public(), discoShort: "test"}
		c.mu.Lock()
		defer func() { c.mu.Unlock(); synctest.Wait() }()
		txid := stun.NewTxID()
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		de.mu.Lock()
		de.sentPing[txid] = sentPing{to: other, at: mono.Now(), timer: timer, purpose: pingHeartbeat, size: fullSizePingSize(), probe: pathMTUPing}
		de.mu.Unlock()
		de.handlePongConnLocked(&disco.Pong{TxID: txid, Src: other.ap}, di, other)
		if de.bestAddr.epAddr != best {
			t.Error("a probe pong from another path promoted it in measure-only mode")
		}
	})
}

func TestPathMTURelayPath(t *testing.T) {
	relay := relayAddr("192.0.2.9:7777")
	other := relayAddr("192.0.2.10:7777") // another relay server
	server, otherServer := key.NewDisco().Public(), key.NewDisco().Public()
	full := fullSizePingSize()
	for _, require := range []bool{false, true} {
		t.Run(fmt.Sprintf("require=%v", require), func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_PROBE", "true")
			envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", fmt.Sprint(require))
			de := &endpoint{
				c:             &Conn{logf: t.Logf},
				endpointState: map[netip.AddrPort]*endpointState{},
				debugUpdates:  ringlog.New[EndpointChange](10),
			}
			de.setBestAddrLocked(addrQuality{epAddr: relay, relayServerDisco: server})
			p := de.pathMTUStateLocked(relay)
			if p == nil || de.pathMTUStateLocked(other) != nil {
				t.Fatal("no probe state for the relay path in use, or state for one not in use")
			}
			start := mono.Now()
			p.sent(start)
			p.answer(full, p.round, start)
			if !p.usable() {
				t.Fatal("relay path not usable after a full-size pong")
			}

			// Its confirmation round loses every full-size ping.
			at := start.Add(pathMTUConfirmInterval)
			loseRound(de, relay, p, at)
			if dropped := de.bestAddr.epAddr != relay; dropped != require {
				t.Errorf("relay path dropped = %v, want %v", dropped, require)
			}
			if !require && p.usable() {
				t.Error("measure-only didn't record the lost round")
			}
			if ok := de.fullSizeOKLocked(relay, at); ok == require {
				t.Errorf("fullSizeOKLocked(dropped relay path) = %v with require=%v", ok, require)
			}
			if require {
				// A new handshake with the same relay server, even at its other address, doesn't skip its back-off, and once it's due the path keeps its failure count.
				again := relayAddr("[2001:db8::9]:7777")
				again.vni.Set(9)
				de.udpRelayEndpointReady(addrQuality{epAddr: again, relayServerDisco: server})
				if de.bestAddr.epAddr == again {
					t.Error("a new handshake at the server's other address brought back its dropped path during the back-off")
				}
				de.setBestAddrLocked(addrQuality{epAddr: epAddr{ap: netip.MustParseAddrPort("192.0.2.1:41641")}})
				if !de.relayPathDroppedLocked(server, again, at) {
					t.Error("using a direct path in between reset the relay server's back-off")
				}
				if de.relayPathDroppedLocked(server, again, at.Add(time.Hour)) {
					t.Error("a dropped relay path is still refused after its back-off")
				}
				de.setBestAddrLocked(addrQuality{epAddr: again, relayServerDisco: server})
				if q := de.pathMTUStateLocked(again); q == nil || q.failures != 1 || q.recovering != 0 {
					t.Errorf("the relay server's path should come back with its failure count and the normal confirmation schedule: %+v", q)
				}
			}

			// A path through another relay server starts fresh and is allowed.
			de.setBestAddrLocked(addrQuality{epAddr: other, relayServerDisco: otherServer})
			if q := de.pathMTUStateLocked(other); q == nil || q.usable() || q.failures != 0 {
				t.Errorf("a path through another relay server didn't start fresh: %+v", q)
			}
			if !de.fullSizeOKLocked(other, at) {
				t.Error("a path through another relay server isn't allowed")
			}
		})
	}
}

func TestPathMTUMeasureOnly(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_PROBE", "true")
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "false")
	addr := epAddr{ap: netip.MustParseAddrPort("[2001:db8::1]:41641")}
	de := &endpoint{c: &Conn{logf: t.Logf}, endpointState: map[netip.AddrPort]*endpointState{addr.ap: {}}}
	if !de.fullSizeOKLocked(addr, mono.Now()) {
		t.Error("measure-only made an unverified path unusable")
	}

	// A confirmation round that loses every full-size ping is recorded, but the path stays bestAddr.
	start := mono.Now()
	st := de.endpointState[addr.ap]
	st.pathMTU.sent(start)
	st.pathMTU.answer(fullSizePingSize(), st.pathMTU.round, start)
	de.bestAddr = addrQuality{epAddr: addr}
	at := start.Add(pathMTUConfirmInterval)
	loseRound(de, addr, &st.pathMTU, at)
	if st.pathMTU.usable() || !st.pathMTU.roundLost {
		t.Errorf("lost round not recorded: usable = %v, roundLost = %v", st.pathMTU.usable(), st.pathMTU.roundLost)
	}
	if de.bestAddr.epAddr != addr {
		t.Error("measure-only dropped bestAddr")
	}
	if !de.fullSizeOKLocked(addr, at) {
		t.Error("measure-only stopped using the path")
	}
}

func TestConnPathMTUHint(t *testing.T) {
	// A hint that only knows the remote address, such as ICMP from a socket's error queue, reaches the direct path to it and relay paths in use through a relay server there.
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "true")
	dst := netip.MustParseAddrPort("192.0.2.9:7777")
	relay := epAddr{ap: dst}
	relay.vni.Set(7)
	start := mono.Now()
	usable := func() pathMTUProbe {
		p := freshPathMTUProbe()
		p.sent(start)
		p.answer(fullSizePingSize(), p.round, start)
		return p
	}
	c := &Conn{logf: t.Logf, peerMap: newPeerMap()}
	direct := &endpoint{c: c, publicKey: key.NewNode().Public(), endpointState: map[netip.AddrPort]*endpointState{dst: {pathMTU: usable()}}}
	viaRelay := &endpoint{c: c, publicKey: key.NewNode().Public(), endpointState: map[netip.AddrPort]*endpointState{}, debugUpdates: ringlog.New[EndpointChange](10)}
	viaRelay.setBestAddrLocked(addrQuality{epAddr: relay})
	viaRelay.relayPathMTU = usable()
	other := &endpoint{c: c, publicKey: key.NewNode().Public(), endpointState: map[netip.AddrPort]*endpointState{netip.MustParseAddrPort("192.0.2.10:7777"): {pathMTU: usable()}}}
	for i, de := range []*endpoint{direct, viaRelay, other} {
		de.nodeID = tailcfg.NodeID(i + 1)
		c.peerMap.upsertEndpoint(de, key.DiscoPublic{}, false)
	}

	c.notePathMTUHint(dst)
	if !direct.endpointState[dst].pathMTU.hinted {
		t.Error("direct path to the address not hinted")
	}
	if !viaRelay.relayPathMTU.hinted {
		t.Error("relay path through a relay server at the address not hinted")
	}
	for _, st := range other.endpointState {
		if st.pathMTU.hinted {
			t.Error("a path to another address was hinted")
		}
	}

	// A second hint within a second isn't taken, whatever its address, so a burst can't keep c.mu held across every peer.
	for ap := range other.endpointState {
		c.notePathMTUHint(ap)
		if other.endpointState[ap].pathMTU.hinted {
			t.Error("a hint a moment after another was taken")
		}
	}
}

// loseRound has every full-size ping of a round on p, the probe state for ep, time out, starting at at.
func loseRound(de *endpoint, ep epAddr, p *pathMTUProbe, at mono.Time) {
	for i := range fullSizeProbeTries {
		sent := at.Add(time.Duration(i) * discoPingInterval)
		p.sent(sent)
		p.gateSent += fullSizeProbeCopies // the copies all go out within fullSizeProbeCopyOffsets, long before any times out
		for c := range fullSizeProbeCopies {
			de.noteFullSizeProbeLostLocked(sentPing{to: ep, at: sent.Add(fullSizeProbeCopyOffsets[c]), size: fullSizePingSize(), probe: pathMTUPing, pathMTURound: p.round})
		}
	}
}

func TestPathMTURoundSends(t *testing.T) {
	// With peer MTU discovery and the probe on, a discovery ping stays one unpadded ping, and a round's first try sends the full-size ping and each larger size fullSizeProbeCopies times, on their own timers. There's no socket, so every send fails and counts as lost at once.
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_PROBE", "true")
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "false")
	addr := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:41641")}
	synctest.Test(t, func(t *testing.T) {
		c := &Conn{logf: t.Logf, peerMap: newPeerMap()}
		c.discoAtomic.Set(key.NewDisco())
		c.peerMTUEnabled.Store(true)
		de := &endpoint{
			c:             c,
			sentPing:      make(map[stun.TxID]sentPing),
			endpointState: map[netip.AddrPort]*endpointState{addr.ap: {}},
			debugUpdates:  ringlog.New[EndpointChange](10),
		}
		de.updateDiscoKey(key.NewDisco().Public())
		de.mu.Lock()
		// Without the probe, peer MTU discovery works as before: one discovery ping per size.
		envknob.Setenv("TS_DEBUG_PATH_MTU_PROBE", "false")
		de.startDiscoPingLocked(addr, mono.Now(), pingDiscovery, 0, nil)
		want := 1 // no peer MTU discovery on this platform
		if c.PeerMTUEnabled() {
			want = len(mtuProbePingSizesV4)
		}
		if len(de.sentPing) != want {
			t.Errorf("discovery without the probe sent %d pings, want %d", len(de.sentPing), want)
		}
		envknob.Setenv("TS_DEBUG_PATH_MTU_PROBE", "true")
		before := len(de.sentPing)
		de.startDiscoPingLocked(addr, mono.Now(), pingDiscovery, 0, nil)
		if n := len(de.sentPing) - before; n != 1 {
			t.Errorf("discovery with the probe sent %d pings, want 1", n)
		}
		st := de.endpointState[addr.ap]
		de.startPathMTUProbeLocked(addr, &st.pathMTU, mono.Now())
		de.mu.Unlock()
		time.Sleep(fullSizeProbeCopyOffsets[len(fullSizeProbeCopyOffsets)-1] * 2)
		synctest.Wait()
		de.mu.Lock()
		defer de.mu.Unlock()
		p := &st.pathMTU
		if p.gateSent != fullSizeProbeCopies || p.gateLost != fullSizeProbeCopies || p.roundLost {
			t.Errorf("full size: sent %d, lost %d, roundLost %v; want %d, %d and a round not lost after one try", p.gateSent, p.gateLost, p.roundLost, fullSizeProbeCopies, fullSizeProbeCopies)
		}
		for _, s := range de.pathMTUProbeSizesLocked(addr) {
			if s > fullSizePingSize() && p.searchLost[s] != fullSizeProbeCopies {
				t.Errorf("size %d: %d copies lost, want %d", s, p.searchLost[s], fullSizeProbeCopies)
			}
		}
	})
}

// smallPathHandler is a natlab.PacketHandler that drops UDP payloads over max bytes arriving at its machine, like a path that can't carry a full-size WireGuard packet and sends no Packet Too Big.
type smallPathHandler struct{ max int }

func (h smallPathHandler) HandleIn(p *natlab.Packet, _ *natlab.Interface) *natlab.Packet {
	if len(p.Payload) > h.max {
		return nil
	}
	return p
}

func (smallPathHandler) HandleOut(p *natlab.Packet, _ *natlab.Interface) *natlab.Packet { return p }

func (smallPathHandler) HandleForward(p *natlab.Packet, _, _ *natlab.Interface) *natlab.Packet {
	return p
}

// sizedPing returns an IPv4 ICMP echo request from src to dst that is n bytes long.
func sizedPing(dst, src netip.Addr, n int) []byte {
	pkt := tuntest.Ping(dst, src)
	pkt = append(pkt, make([]byte, n-len(pkt))...)
	binary.BigEndian.PutUint16(pkt[2:], uint16(n))
	sum := func(b []byte) uint16 {
		var v uint32
		for i := 0; i+1 < len(b); i += 2 {
			v += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		for v > 0xffff {
			v = v>>16 + v&0xffff
		}
		return ^uint16(v)
	}
	binary.BigEndian.PutUint16(pkt[10:], 0)
	binary.BigEndian.PutUint16(pkt[10:], sum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[22:], 0)
	binary.BigEndian.PutUint16(pkt[22:], sum(pkt[20:]))
	return pkt
}

/*
TestPathMTUSmallDirectPath runs two stacks over a natlab path that drops UDP payloads over a limit towards m2, like a path with no Packet Too Big (natlab doesn't fragment either). Small disco pings always get through; a full-size WireGuard packet only does if it fits.

With path-mtu-probe, m1 uses a too-small direct path anyway, as it does today, and large packets are lost. With path-mtu-require it stays on DERP and they arrive. With the tunnel MTU raised to 9000, a jumbo path is verified and used, and a 1500-byte one isn't.
*/
func TestPathMTUSmallDirectPath(t *testing.T) {
	tstest.ResourceCheck(t)
	for _, tt := range []struct {
		name       string
		tunMTU     int // 0 for the default
		pathMax    int // largest UDP payload the path carries towards m2
		require    bool
		wantDirect bool
	}{
		{"small/probe", 0, 1300, false, true},
		{"small/require", 0, 1300, true, false},
		{"jumbo-tunnel/jumbo-path/require", 9000, 9100, true, true},
		{"jumbo-tunnel/1500-path/require", 9000, 1500, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_PROBE", "true")
			envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", fmt.Sprint(tt.require))
			pktLen := 1280
			if tt.tunMTU != 0 {
				if tt.tunMTU > tstun.MaxPacketSize {
					t.Skipf("WireGuard here carries at most %d-byte packets", tstun.MaxPacketSize)
				}
				pktLen = tt.tunMTU
				t.Cleanup(func() { fullSizePingSizeCache.Store(0) }) // registered first so it runs after TS_DEBUG_MTU is restored
				envknob.SetenvForTest(t, "TS_DEBUG_MTU", fmt.Sprint(tt.tunMTU))
				fullSizePingSizeCache.Store(0)
			}

			mstun := &natlab.Machine{Name: "stun"}
			mach1 := &natlab.Machine{Name: "m1"}
			mach2 := &natlab.Machine{Name: "m2", PacketHandler: smallPathHandler{max: tt.pathMax}}
			inet := natlab.NewInternet()
			sif := mstun.Attach("eth0", inet)
			mach1.Attach("eth0", inet)
			mach2.Attach("eth0", inet)

			logf, closeLogf := logger.LogfCloser(t.Logf)
			defer closeLogf()
			derpMap, cleanup := runDERPAndStun(t, logf, mstun, sif.V4())
			defer cleanup()
			m1 := newMagicStack(t, logger.WithPrefix(logf, "conn1: "), mach1, derpMap)
			defer m1.Close()
			m2 := newMagicStack(t, logger.WithPrefix(logf, "conn2: "), mach2, derpMap)
			defer m2.Close()
			cleanup = meshStacks(logf, nil, m1, m2)
			defer cleanup()

			// Count what arrives at m2 by size, while m1 keeps the peer active with small pings.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var mu sync.Mutex
			got := map[int]int{}
			go func() {
				for {
					select {
					case p := <-m2.tun.Inbound:
						mu.Lock()
						got[len(p)]++
						mu.Unlock()
					case <-ctx.Done():
						return
					}
				}
			}()
			send := func(n int) {
				select {
				case m1.tun.Outbound <- sizedPing(m2.IP(), m1.IP(), n):
				case <-ctx.Done():
				}
			}
			arrived := func(n int) int {
				mu.Lock()
				defer mu.Unlock()
				return got[n]
			}

			// directUp reports whether m1 has had a pong on its direct path to m2, and whether that path is usable at full size.
			directUp := func() (up, usable bool) {
				m1.conn.mu.Lock()
				de, ok := m1.conn.peerMap.endpointForNodeKey(m2.Public())
				m1.conn.mu.Unlock()
				if !ok {
					return false, false
				}
				de.mu.Lock()
				defer de.mu.Unlock()
				for _, st := range de.endpointState {
					if st.pathMTU.verified > 0 {
						return true, st.pathMTU.usable()
					}
				}
				return false, false
			}

			fits := fullSizePingSize() <= tt.pathMax
			deadline := time.Now().Add(30 * time.Second)
			for {
				send(64)
				up, usable := directUp()
				if usable && !fits {
					t.Fatal("a path that drops full-size packets was verified as carrying them")
				}
				direct := m1.Status().Peer[m2.Public()].CurAddr != ""
				if up && (direct || (tt.require && !fits)) && (usable || !fits) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("no settled path after 30 s: up = %v, usable = %v, direct = %v", up, usable, direct)
				}
				time.Sleep(100 * time.Millisecond)
			}

			// A packet that fills the tunnel MTU needs a full-size WireGuard packet.
			for range 5 {
				send(pktLen)
				time.Sleep(200 * time.Millisecond)
			}
			cur := m1.Status().Peer[m2.Public()].CurAddr
			if (cur != "") != tt.wantDirect {
				t.Errorf("m1 path = %q, want direct = %v", cur, tt.wantDirect)
			}
			if wantArrive := fits || tt.require; (arrived(pktLen) > 0) != wantArrive {
				t.Errorf("%d-byte packets arrived: %d, want arrival = %v", pktLen, arrived(pktLen), wantArrive)
			}
		})
	}
}

/*
TestPathMTUWithPeerMTU runs two stacks over real localhost sockets with peer MTU discovery on, which sets DF on them. With peer MTU alone, wireMTU comes from its own per-size discovery pings, as before; with the probe on too, its rounds send those sizes instead and wireMTU follows the per-path record. Either way the path in use reaches the largest size in [tstun.WireMTUsToProbe], since loopback carries it.
*/
func TestPathMTUWithPeerMTU(t *testing.T) {
	for _, probe := range []bool{false, true} {
		t.Run(fmt.Sprintf("probe=%v", probe), func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_DEBUG_ENABLE_PMTUD", "true")
			envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_PROBE", fmt.Sprint(probe))
			envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "false")
			logf, closeLogf := logger.LogfCloser(t.Logf)
			defer closeLogf()
			derpMap, cleanup := runDERPAndStun(t, logf, localhostListener{}, netaddr.IPv4(127, 0, 0, 1))
			defer cleanup()
			m1 := newMagicStack(t, logger.WithPrefix(logf, "conn1: "), localhostListener{}, derpMap)
			defer m1.Close()
			m2 := newMagicStack(t, logger.WithPrefix(logf, "conn2: "), localhostListener{}, derpMap)
			defer m2.Close()
			m1.conn.UpdatePMTUD()
			m2.conn.UpdatePMTUD()
			if !m1.conn.PeerMTUEnabled() || !m2.conn.PeerMTUEnabled() {
				t.Skip("no peer MTU discovery here")
			}
			cleanup = meshStacks(logf, nil, m1, m2)
			defer cleanup()
			cleanup = newPinger(t, logf, m1, m2)
			defer cleanup()
			mustDirect(t, logf, m1, m2)

			want := slices.Max(tstun.WireMTUsToProbe)
			wireMTU := func() tstun.WireMTU {
				m1.conn.mu.Lock()
				defer m1.conn.mu.Unlock()
				de, ok := m1.conn.peerMap.endpointForNodeKey(m2.Public())
				if !ok {
					return 0
				}
				de.mu.Lock()
				defer de.mu.Unlock()
				return de.bestAddr.wireMTU
			}
			for deadline := time.Now().Add(20 * time.Second); wireMTU() != want; time.Sleep(50 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("wireMTU = %d after 20 s, want %d", wireMTU(), want)
				}
			}
		})
	}
}

func TestPathMTURoundLost(t *testing.T) {
	// A whole round through the real sends and timers, with path-mtu-require: there's no socket, so every full-size ping fails to send and counts as lost. The path in use is dropped after the third try, and the metrics count one round, lost, with no other path to go to.
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "true")
	addr := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:41641")}
	synctest.Test(t, func(t *testing.T) {
		c := &Conn{logf: t.Logf, peerMap: newPeerMap()}
		c.discoAtomic.Set(key.NewDisco())
		de := &endpoint{
			c:             c,
			sentPing:      make(map[stun.TxID]sentPing),
			endpointState: map[netip.AddrPort]*endpointState{addr.ap: {}},
			debugUpdates:  ringlog.New[EndpointChange](10),
		}
		de.updateDiscoKey(key.NewDisco().Public())
		rounds, lost, fallback := metricPathMTURounds.Value(), metricPathMTURoundsLost.Value(), metricPathMTUBestLostToFallback.Value()
		p := &de.endpointState[addr.ap].pathMTU
		de.mu.Lock()
		p.sent(mono.Now())
		p.answer(fullSizePingSize(), p.round, mono.Now())
		de.bestAddr = addrQuality{epAddr: addr}
		de.mu.Unlock()

		time.Sleep(pathMTUConfirmInterval * 2)
		for try := range fullSizeProbeTries {
			de.mu.Lock()
			if !p.due(mono.Now()) {
				t.Fatalf("try %d not due", try+1)
			}
			de.startPathMTUProbeLocked(addr, p, mono.Now())
			de.mu.Unlock()
			time.Sleep(2 * discoPingInterval) // past the try's copies and the retry wait
			synctest.Wait()
		}
		de.mu.Lock()
		defer de.mu.Unlock()
		if de.bestAddr.epAddr == addr || p.usable() {
			t.Errorf("after a lost round: bestAddr = %v, usable = %v; want it dropped", de.bestAddr.epAddr, p.usable())
		}
		if got := metricPathMTURounds.Value() - rounds; got != 2 {
			t.Errorf("rounds rose by %d, want 2: the one that verified the path and the one it lost", got)
		}
		if got := metricPathMTURoundsLost.Value() - lost; got != 1 {
			t.Errorf("rounds_lost rose by %d, want 1", got)
		}
		if got := metricPathMTUBestLostToFallback.Value() - fallback; got != 1 {
			t.Errorf("best_lost_without_other_path rose by %d, want 1", got)
		}
	})
}

func TestPathMTUStaleBackupFailover(t *testing.T) {
	// When a probe pong confirms a backup path again, it's usable at once, so failover to it doesn't wait for the next discovery pong.
	envknob.SetenvForTest(t, "TS_DEBUG_PATH_MTU_REQUIRE", "true")
	best := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:41641")}
	backup := epAddr{ap: netip.MustParseAddrPort("192.0.2.2:41641")}
	synctest.Test(t, func(t *testing.T) {
		c := &Conn{logf: t.Logf, peerMap: newPeerMap()}
		c.discoAtomic.Set(key.NewDisco())
		de := &endpoint{
			c:             c,
			sentPing:      make(map[stun.TxID]sentPing),
			endpointState: map[netip.AddrPort]*endpointState{best.ap: {}, backup.ap: {}},
			debugUpdates:  ringlog.New[EndpointChange](10),
			bestAddr:      addrQuality{epAddr: best},
		}
		de.updateDiscoKey(key.NewDisco().Public())
		p := &de.endpointState[backup.ap].pathMTU
		p.sent(mono.Now())
		p.answer(fullSizePingSize(), p.round, mono.Now())
		time.Sleep(3 * pathMTUConfirmInterval)
		if de.fullSizeOKLocked(backup, mono.Now()) {
			t.Fatal("a backup confirmed long ago may be switched to")
		}

		// The path in use stops answering, so its trust lapses, and the backup's confirmation round gets its full-size pong.
		de.trustBestAddrUntil = mono.Now().Add(-time.Second)
		p.sent(mono.Now())
		txid := stun.NewTxID()
		timer := time.NewTimer(time.Hour)
		timer.Stop()
		de.sentPing[txid] = sentPing{to: backup, at: mono.Now(), timer: timer, purpose: pingHeartbeat, size: fullSizePingSize(), probe: pathMTUPing, pathMTUReset: p.resetID, pathMTURound: p.round}
		c.mu.Lock()
		de.handlePongConnLocked(&disco.Pong{TxID: txid, Src: backup.ap}, &discoInfo{discoKey: key.NewDisco().Public(), discoShort: "test"}, backup)
		c.mu.Unlock()
		if de.bestAddr.epAddr != backup {
			t.Errorf("bestAddr = %v after the backup was confirmed again, want %v", de.bestAddr.epAddr, backup)
		}
	})
}
