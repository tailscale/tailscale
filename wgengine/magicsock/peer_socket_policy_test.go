// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"net/netip"
	"testing"
	"time"
)

func TestReconcilePeerSocketLifecycle(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ap1 := netip.MustParseAddrPort("198.51.100.1:51820")
	ap2 := netip.MustParseAddrPort("198.51.100.2:51821")

	baseIn := func(now time.Time) PeerSocketPolicyInput {
		return PeerSocketPolicyInput{
			PlatformSupported: true,
			BestDirectAddr:    ap1,
			SeedPort:          41641,
			SeedGen:           1,
			Now:               now,
			CooldownDuration:  2 * time.Second,
		}
	}

	var st PeerSocketState

	// 1. Platform unsupported -> stays on seed.
	in := baseIn(t0)
	in.PlatformSupported = false
	next, act := ReconcilePeerSocket(st, in)
	if act != PeerSocketActionNone || next.Phase != PeerSocketSeed {
		t.Fatalf("unsupported: got (%+v, %v), want Seed/None", next, act)
	}

	// 2. Direct path becomes available -> Open.
	st, act = ReconcilePeerSocket(st, baseIn(t0))
	if act != PeerSocketActionOpen || st.Phase != PeerSocketConnected || st.Remote != ap1 || st.LocalPort != 41641 || st.SeedGen != 1 {
		t.Fatalf("open: got (%+v, %v)", st, act)
	}

	// 3. Steady state -> None.
	st, act = ReconcilePeerSocket(st, baseIn(t0.Add(time.Second)))
	if act != PeerSocketActionNone || st.Phase != PeerSocketConnected {
		t.Fatalf("steady: got (%+v, %v)", st, act)
	}

	// 4. Endpoint roaming -> Rotate.
	in = baseIn(t0.Add(2 * time.Second))
	in.BestDirectAddr = ap2
	st, act = ReconcilePeerSocket(st, in)
	if act != PeerSocketActionRotate || st.Phase != PeerSocketConnected || st.Remote != ap2 {
		t.Fatalf("roam: got (%+v, %v)", st, act)
	}

	// 5. Local rebind (SeedGen changes, even on same port) -> Rotate.
	in = baseIn(t0.Add(3 * time.Second))
	in.BestDirectAddr = ap2
	in.SeedGen = 2
	st, act = ReconcilePeerSocket(st, in)
	if act != PeerSocketActionRotate || st.Phase != PeerSocketConnected || st.SeedGen != 2 {
		t.Fatalf("rebind: got (%+v, %v)", st, act)
	}

	// 6. Send error -> Close and enter Cooldown.
	in = baseIn(t0.Add(4 * time.Second))
	in.BestDirectAddr = ap2
	in.SeedGen = 2
	in.SendError = true
	st, act = ReconcilePeerSocket(st, in)
	if act != PeerSocketActionClose || st.Phase != PeerSocketCooldown {
		t.Fatalf("send error: got (%+v, %v)", st, act)
	}

	// 7. During cooldown for same path -> None.
	in = baseIn(t0.Add(5 * time.Second))
	in.BestDirectAddr = ap2
	in.SeedGen = 2
	st, act = ReconcilePeerSocket(st, in)
	if act != PeerSocketActionNone || st.Phase != PeerSocketCooldown {
		t.Fatalf("during cooldown: got (%+v, %v)", st, act)
	}

	// 8. Roaming during cooldown clears cooldown and opens immediately.
	in = baseIn(t0.Add(5 * time.Second))
	in.BestDirectAddr = ap1
	in.SeedGen = 2
	st, act = ReconcilePeerSocket(st, in)
	if act != PeerSocketActionOpen || st.Phase != PeerSocketConnected || st.Remote != ap1 {
		t.Fatalf("roam during cooldown: got (%+v, %v)", st, act)
	}

	// 9. Recv error -> Cooldown, then cooldown expires -> Open.
	in = baseIn(t0.Add(6 * time.Second))
	in.SeedGen = 2
	in.RecvError = true
	st, act = ReconcilePeerSocket(st, in)
	if act != PeerSocketActionClose || st.Phase != PeerSocketCooldown {
		t.Fatalf("recv error: got (%+v, %v)", st, act)
	}
	in = baseIn(t0.Add(8 * time.Second))
	in.SeedGen = 2
	st, act = ReconcilePeerSocket(st, in)
	if act != PeerSocketActionOpen || st.Phase != PeerSocketConnected {
		t.Fatalf("after cooldown: got (%+v, %v)", st, act)
	}

	// 10. DERP fallback (invalid direct addr) -> Close to Seed.
	in = baseIn(t0.Add(9 * time.Second))
	in.BestDirectAddr = netip.AddrPort{}
	in.SeedGen = 2
	st, act = ReconcilePeerSocket(st, in)
	if act != PeerSocketActionClose || st.Phase != PeerSocketSeed {
		t.Fatalf("derp fallback: got (%+v, %v)", st, act)
	}

	// 11. Re-open then idle teardown -> Close to Seed.
	in = baseIn(t0.Add(10 * time.Second))
	in.SeedGen = 2
	st, act = ReconcilePeerSocket(st, in)
	if act != PeerSocketActionOpen {
		t.Fatalf("reopen: got %v", act)
	}
	in = baseIn(t0.Add(45 * time.Second))
	in.SeedGen = 2
	in.Idle = true
	st, act = ReconcilePeerSocket(st, in)
	if act != PeerSocketActionClose || st.Phase != PeerSocketSeed {
		t.Fatalf("idle teardown: got (%+v, %v)", st, act)
	}

	// 12. Peer retired -> Close to Seed and never reopens.
	in = baseIn(t0.Add(46 * time.Second))
	in.SeedGen = 2
	st, _ = ReconcilePeerSocket(st, in)
	in.PeerRetired = true
	st, act = ReconcilePeerSocket(st, in)
	if act != PeerSocketActionClose || st.Phase != PeerSocketSeed {
		t.Fatalf("retired: got (%+v, %v)", st, act)
	}
}

func TestPeerSocketIdle(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if PeerSocketIdle(time.Time{}, t0, 30*time.Second) {
		t.Fatal("zero lastActivity should not be idle")
	}
	if PeerSocketIdle(t0, t0.Add(29*time.Second), 30*time.Second) {
		t.Fatal("should not be idle before timeout")
	}
	if !PeerSocketIdle(t0, t0.Add(30*time.Second), 30*time.Second) {
		t.Fatal("should be idle at timeout")
	}
}
