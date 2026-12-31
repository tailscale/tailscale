// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/ipproto"
)

func TestPeerHandshakePolicySinglePacketNoRetryStorm(t *testing.T) {
	var st PeerHandshakeState
	cfg := PeerHandshakeConfig{}
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// Single packet to a cold peer triggers exactly one initiation.
	dec := st.OnHostTraffic(t0, false, PeerReachabilityEvidence{DirectCandidateCount: 1}, cfg)
	if !dec.Initiate || dec.IsRetry {
		t.Fatalf("first demand: got %+v, want Initiate=true IsRetry=false", dec)
	}
	if dec.ConfirmedUnresponsive || dec.SendICMPUnreachable {
		t.Fatalf("cold start must not confirm unresponsive or emit ICMP: %+v", dec)
	}
	if st.Attempts != 1 {
		t.Fatalf("Attempts = %d, want 1", st.Attempts)
	}
	// If host stops sending traffic, no autonomous retries occur: state stays at 1.
	if got, want := st.NextAttemptAt, t0.Add(5*time.Second); !got.Equal(want) {
		t.Fatalf("NextAttemptAt = %v, want %v", got, want)
	}
}

func TestPeerHandshakePolicyExponentialBackoffAndCap(t *testing.T) {
	var st PeerHandshakeState
	cfg := PeerHandshakeConfig{}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ev := PeerReachabilityEvidence{DirectCandidateCount: 1}

	// Simulate continuous host traffic every 1 second for 120 seconds.
	var initiatedAt []time.Duration
	var retries []bool
	for sec := 0; sec <= 120; sec++ {
		at := now.Add(time.Duration(sec) * time.Second)
		dec := st.OnHostTraffic(at, false, ev, cfg)
		if dec.Initiate {
			initiatedAt = append(initiatedAt, time.Duration(sec)*time.Second)
			retries = append(retries, dec.IsRetry)
		}
	}

	// Expected schedule: 0s (+5s=5s), 5s (+10s=15s), 15s (+20s=35s), 35s (+30s=65s), 65s (+30s=95s).
	wantTimes := []time.Duration{
		0 * time.Second,
		5 * time.Second,
		15 * time.Second,
		35 * time.Second,
		65 * time.Second,
		95 * time.Second,
	}
	if len(initiatedAt) != len(wantTimes) {
		t.Fatalf("initiatedAt = %v, want %v", initiatedAt, wantTimes)
	}
	for i := range wantTimes {
		if initiatedAt[i] != wantTimes[i] {
			t.Fatalf("attempt %d at %v, want %v", i, initiatedAt[i], wantTimes[i])
		}
		wantRetry := i > 0
		if retries[i] != wantRetry {
			t.Fatalf("attempt %d IsRetry = %v, want %v", i, retries[i], wantRetry)
		}
	}
}

func TestPeerHandshakePolicyConfirmationMatrix(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := PeerHandshakeConfig{}

	t.Run("cold_start_never_unresponsive", func(t *testing.T) {
		var st PeerHandshakeState
		ev := PeerReachabilityEvidence{
			HomeDERPPeerGoneAt:   t0,
			DirectCandidateCount: 0,
			FailedDiscoProbes:    5,
			FirstFailedDiscoAt:   t0.Add(-10 * time.Second),
		}
		dec := st.OnHostTraffic(t0, false, ev, cfg)
		if dec.ConfirmedUnresponsive || dec.SendICMPUnreachable {
			t.Fatalf("cold start must not be confirmed unresponsive: %+v", dec)
		}
	})

	t.Run("derp_only_online_no_peergone_never_unresponsive", func(t *testing.T) {
		var st PeerHandshakeState
		st.OnHostTraffic(t0, false, PeerReachabilityEvidence{DirectCandidateCount: 0}, cfg)
		dec := st.OnHostTraffic(t0.Add(20*time.Second), false, PeerReachabilityEvidence{
			DirectCandidateCount: 0,
			FailedDiscoProbes:    10,
			FirstFailedDiscoAt:   t0,
		}, cfg)
		if dec.ConfirmedUnresponsive || dec.SendICMPUnreachable {
			t.Fatalf("DERP-only peer without PeerGone must not be confirmed unresponsive: %+v", dec)
		}
	})

	t.Run("roaming_or_single_probe_loss_never_unresponsive", func(t *testing.T) {
		var st PeerHandshakeState
		st.OnHostTraffic(t0, false, PeerReachabilityEvidence{DirectCandidateCount: 2}, cfg)
		// Only 1 failed probe after 6s: not confirmed yet.
		dec := st.OnHostTraffic(t0.Add(6*time.Second), false, PeerReachabilityEvidence{
			HomeDERPPeerGoneAt:   t0.Add(100 * time.Millisecond),
			DirectCandidateCount: 2,
			FailedDiscoProbes:    1,
			FirstFailedDiscoAt:   t0.Add(5 * time.Second),
		}, cfg)
		if dec.ConfirmedUnresponsive || dec.SendICMPUnreachable {
			t.Fatalf("single failed disco probe must not confirm unresponsive: %+v", dec)
		}
		// 2 failed probes, but before ConfirmWindow (5s): not confirmed yet.
		dec = st.OnHostTraffic(t0.Add(4*time.Second), false, PeerReachabilityEvidence{
			HomeDERPPeerGoneAt:   t0.Add(100 * time.Millisecond),
			DirectCandidateCount: 2,
			FailedDiscoProbes:    2,
			FirstFailedDiscoAt:   t0.Add(1 * time.Second),
		}, cfg)
		if dec.ConfirmedUnresponsive || dec.SendICMPUnreachable {
			t.Fatalf("before ConfirmWindow must not confirm unresponsive: %+v", dec)
		}
	})

	t.Run("trusted_direct_path_never_unresponsive", func(t *testing.T) {
		var st PeerHandshakeState
		st.OnHostTraffic(t0, false, PeerReachabilityEvidence{DirectCandidateCount: 1}, cfg)
		dec := st.OnHostTraffic(t0.Add(10*time.Second), false, PeerReachabilityEvidence{
			HomeDERPPeerGoneAt:   t0.Add(100 * time.Millisecond),
			DirectCandidateCount: 1,
			FailedDiscoProbes:    3,
			FirstFailedDiscoAt:   t0.Add(5 * time.Second),
			HasTrustedDirectPath: true,
		}, cfg)
		if dec.ConfirmedUnresponsive || dec.SendICMPUnreachable {
			t.Fatalf("peer with trusted direct path must not confirm unresponsive: %+v", dec)
		}
	})

	t.Run("stale_peergone_before_initiation_ignored", func(t *testing.T) {
		var st PeerHandshakeState
		st.OnHostTraffic(t0, false, PeerReachabilityEvidence{DirectCandidateCount: 0}, cfg)
		dec := st.OnHostTraffic(t0.Add(10*time.Second), false, PeerReachabilityEvidence{
			HomeDERPPeerGoneAt:   t0.Add(-time.Second),
			DirectCandidateCount: 0,
		}, cfg)
		if dec.ConfirmedUnresponsive || dec.SendICMPUnreachable {
			t.Fatalf("stale PeerGone before FirstAttempt must not confirm unresponsive: %+v", dec)
		}
	})

	t.Run("peergone_plus_zero_direct_candidates_confirms", func(t *testing.T) {
		var st PeerHandshakeState
		st.OnHostTraffic(t0, false, PeerReachabilityEvidence{DirectCandidateCount: 0}, cfg)
		dec := st.OnHostTraffic(t0.Add(time.Second), false, PeerReachabilityEvidence{
			HomeDERPPeerGoneAt:   t0.Add(100 * time.Millisecond),
			DirectCandidateCount: 0,
		}, cfg)
		if !dec.ConfirmedUnresponsive || !dec.SendICMPUnreachable {
			t.Fatalf("PeerGone with zero direct candidates should confirm unresponsive: %+v", dec)
		}
	})

	t.Run("peergone_plus_failing_disco_confirms_and_rate_limits_icmp", func(t *testing.T) {
		var st PeerHandshakeState
		st.OnHostTraffic(t0, false, PeerReachabilityEvidence{DirectCandidateCount: 2}, cfg)
		ev := PeerReachabilityEvidence{
			HomeDERPPeerGoneAt:   t0.Add(100 * time.Millisecond),
			DirectCandidateCount: 2,
			FailedDiscoProbes:    2,
			FirstFailedDiscoAt:   t0.Add(5 * time.Second),
		}
		// At t0+5s: confirmed unresponsive, first ICMP allowed, retry #2 also allowed.
		dec := st.OnHostTraffic(t0.Add(5*time.Second), false, ev, cfg)
		if !dec.ConfirmedUnresponsive || !dec.SendICMPUnreachable || !dec.Initiate || !dec.IsRetry {
			t.Fatalf("at t0+5s: got %+v, want Confirmed+ICMP+Retry", dec)
		}
		// 200ms later: still confirmed, but ICMP rate-limited!
		dec = st.OnHostTraffic(t0.Add(5200*time.Millisecond), false, ev, cfg)
		if !dec.ConfirmedUnresponsive || dec.SendICMPUnreachable || dec.Initiate {
			t.Fatalf("at t0+5.2s: got %+v, want Confirmed=true SendICMP=false Initiate=false", dec)
		}
		// 1s later (t0+6s): ICMP token refilled.
		dec = st.OnHostTraffic(t0.Add(6*time.Second), false, ev, cfg)
		if !dec.ConfirmedUnresponsive || !dec.SendICMPUnreachable || dec.Initiate {
			t.Fatalf("at t0+6s: got %+v, want Confirmed=true SendICMP=true Initiate=false", dec)
		}
		// Slow recovery probe still fires at capped backoff (t0+15s, t0+35s, t0+65s).
		dec = st.OnHostTraffic(t0.Add(15*time.Second), false, ev, cfg)
		if !dec.Initiate || !dec.IsRetry {
			t.Fatalf("at t0+15s: expected slow traffic-driven recovery probe, got %+v", dec)
		}
	})

	t.Run("liveness_resets_backoff_and_unresponsive", func(t *testing.T) {
		var st PeerHandshakeState
		st.OnHostTraffic(t0, false, PeerReachabilityEvidence{DirectCandidateCount: 0}, cfg)
		evGone := PeerReachabilityEvidence{
			HomeDERPPeerGoneAt:   t0.Add(50 * time.Millisecond),
			DirectCandidateCount: 0,
		}
		dec := st.OnHostTraffic(t0.Add(time.Second), false, evGone, cfg)
		if !dec.ConfirmedUnresponsive {
			t.Fatalf("expected ConfirmedUnresponsive")
		}
		// Positive liveness arrives (e.g., PeerPresent / disco pong / netmap update).
		evLive := PeerReachabilityEvidence{
			DirectCandidateCount: 1,
			LastLivenessAt:       t0.Add(2 * time.Second),
		}
		dec = st.OnHostTraffic(t0.Add(2100*time.Millisecond), false, evLive, cfg)
		if dec.ConfirmedUnresponsive || dec.SendICMPUnreachable || !dec.Initiate || dec.IsRetry {
			t.Fatalf("after liveness: got %+v, want immediate fresh initiation and cleared unresponsive", dec)
		}
		if st.Attempts != 1 {
			t.Fatalf("Attempts = %d, want 1", st.Attempts)
		}
	})
}

func verifyIPv4HeaderChecksum(t *testing.T, pkt []byte) {
	t.Helper()
	if len(pkt) < 20 {
		t.Fatalf("short IPv4 packet: %d", len(pkt))
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		t.Fatalf("invalid IHL %d", ihl)
	}
	var sum uint32
	for i := 0; i < ihl; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if uint16(sum) != 0xffff {
		t.Fatalf("invalid IPv4 header checksum: sum=0x%04x", uint16(sum))
	}
}

func verifyICMPv4Checksum(t *testing.T, icmp []byte) {
	t.Helper()
	var sum uint32
	for i := 0; i+1 < len(icmp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp[i : i+2]))
	}
	if len(icmp)%2 == 1 {
		sum += uint32(icmp[len(icmp)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if uint16(sum) != 0xffff {
		t.Fatalf("invalid ICMPv4 checksum: sum=0x%04x", uint16(sum))
	}
}

func verifyICMPv6Checksum(t *testing.T, pkt []byte) {
	t.Helper()
	if len(pkt) < 40+8 {
		t.Fatalf("short IPv6 ICMP packet: %d", len(pkt))
	}
	icmp := pkt[40:]
	var sum uint32
	// IPv6 pseudo-header: src (16) + dst (16) + upper-layer length (4) + next header (4).
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	l := uint32(len(icmp))
	sum += l >> 16
	sum += l & 0xffff
	sum += uint32(ipproto.ICMPv6)
	for i := 0; i+1 < len(icmp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp[i : i+2]))
	}
	if len(icmp)%2 == 1 {
		sum += uint32(icmp[len(icmp)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if uint16(sum) != 0xffff {
		t.Fatalf("invalid ICMPv6 checksum: sum=0x%04x", uint16(sum))
	}
}

func TestSynthesizePeerICMPUnreachable(t *testing.T) {
	src4 := netip.MustParseAddr("100.64.0.1")
	dst4 := netip.MustParseAddr("100.64.0.2")
	src6 := netip.MustParseAddr("fd7a:115c:a1e0::1")
	dst6 := netip.MustParseAddr("fd7a:115c:a1e0::2")

	t.Run("ipv4_udp", func(t *testing.T) {
		invoking := packet.Generate(packet.UDP4Header{
			IP4Header: packet.IP4Header{Src: src4, Dst: dst4},
			SrcPort:   12345,
			DstPort:   443,
		}, bytes.Repeat([]byte("A"), 64))

		got := synthesizePeerICMPUnreachable(invoking)
		if len(got) == 0 {
			t.Fatal("expected ICMPv4 unreachable packet")
		}
		verifyIPv4HeaderChecksum(t, got)
		verifyICMPv4Checksum(t, got[20:])

		var p packet.Parsed
		p.Decode(got)
		if p.IPVersion != 4 || p.IPProto != ipproto.ICMPv4 {
			t.Fatalf("got version=%d proto=%v, want IPv4 ICMPv4", p.IPVersion, p.IPProto)
		}
		if p.Src.Addr() != dst4 || p.Dst.Addr() != src4 {
			t.Fatalf("got %v->%v, want %v->%v", p.Src.Addr(), p.Dst.Addr(), dst4, src4)
		}
		tr := p.Transport()
		if tr[0] != uint8(packet.ICMP4Unreachable) || tr[1] != uint8(packet.ICMP4HostUnreachable) {
			t.Fatalf("got type=%d code=%d, want 3/1", tr[0], tr[1])
		}
		// Quoted header + 8 bytes of payload = 28 bytes after 8-byte ICMP header.
		quoted := tr[8:]
		if !bytes.Equal(quoted, invoking[:28]) {
			t.Fatalf("quoted bytes mismatch: got %d bytes, want 28", len(quoted))
		}
	})

	t.Run("ipv6_udp", func(t *testing.T) {
		invoking := packet.Generate(packet.UDP6Header{
			IP6Header: packet.IP6Header{Src: src6, Dst: dst6},
			SrcPort:   12345,
			DstPort:   443,
		}, bytes.Repeat([]byte("B"), 1400))

		got := synthesizePeerICMPUnreachable(invoking)
		if len(got) == 0 {
			t.Fatal("expected ICMPv6 unreachable packet")
		}
		if len(got) > 1280 {
			t.Fatalf("ICMPv6 packet len=%d exceeds min IPv6 MTU 1280", len(got))
		}
		verifyICMPv6Checksum(t, got)

		var p packet.Parsed
		p.Decode(got)
		if p.IPVersion != 6 || p.IPProto != ipproto.ICMPv6 {
			t.Fatalf("got version=%d proto=%v, want IPv6 ICMPv6", p.IPVersion, p.IPProto)
		}
		if p.Src.Addr() != dst6 || p.Dst.Addr() != src6 {
			t.Fatalf("got %v->%v, want %v->%v", p.Src.Addr(), p.Dst.Addr(), dst6, src6)
		}
		tr := p.Transport()
		if tr[0] != uint8(packet.ICMP6Unreachable) || tr[1] != uint8(packet.ICMP6AddressUnreachable) {
			t.Fatalf("got type=%d code=%d, want 1/3", tr[0], tr[1])
		}
		quoted := tr[8:]
		if !bytes.Equal(quoted, invoking[:len(quoted)]) {
			t.Fatalf("ICMPv6 quoted prefix mismatch")
		}
	})

	t.Run("icmp_echo_request_is_eligible", func(t *testing.T) {
		echo4 := packet.Generate(packet.ICMP4Header{
			IP4Header: packet.IP4Header{Src: src4, Dst: dst4},
			Type:      packet.ICMP4EchoRequest,
			Code:      packet.ICMP4NoCode,
		}, []byte{0, 1, 0, 1, 'h', 'i'})
		if got := synthesizePeerICMPUnreachable(echo4); len(got) == 0 {
			t.Fatal("ICMPv4 echo request should elicit ICMPv4 unreachable")
		}
		echo6 := packet.Generate(packet.ICMP6Header{
			IP6Header: packet.IP6Header{Src: src6, Dst: dst6},
			Type:      packet.ICMP6EchoRequest,
			Code:      packet.ICMP6NoCode,
		}, []byte{0, 1, 0, 1, 'h', 'i'})
		if got := synthesizePeerICMPUnreachable(echo6); len(got) == 0 {
			t.Fatal("ICMPv6 echo request should elicit ICMPv6 unreachable")
		}
	})

	t.Run("never_reply_to_icmp_errors_multicast_broadcast", func(t *testing.T) {
		// ICMPv4 Destination Unreachable -> must return nil.
		err4 := packet.Generate(packet.ICMP4Header{
			IP4Header: packet.IP4Header{Src: src4, Dst: dst4},
			Type:      packet.ICMP4Unreachable,
			Code:      packet.ICMP4HostUnreachable,
		}, make([]byte, 32))
		if got := synthesizePeerICMPUnreachable(err4); got != nil {
			t.Fatalf("must not synthesize ICMP for ICMPv4 error, got %d bytes", len(got))
		}
		// ICMPv4 Redirect (type 5) -> must return nil.
		redir4 := packet.Generate(packet.ICMP4Header{
			IP4Header: packet.IP4Header{Src: src4, Dst: dst4},
			Type:      packet.ICMP4Type(5),
			Code:      0,
		}, make([]byte, 32))
		if got := synthesizePeerICMPUnreachable(redir4); got != nil {
			t.Fatalf("must not synthesize ICMP for ICMPv4 redirect, got %d bytes", len(got))
		}
		// ICMPv6 Destination Unreachable -> must return nil.
		err6 := packet.Generate(packet.ICMP6Header{
			IP6Header: packet.IP6Header{Src: src6, Dst: dst6},
			Type:      packet.ICMP6Unreachable,
			Code:      packet.ICMP6AddressUnreachable,
		}, make([]byte, 32))
		if got := synthesizePeerICMPUnreachable(err6); got != nil {
			t.Fatalf("must not synthesize ICMP for ICMPv6 error, got %d bytes", len(got))
		}
		// Multicast v4 & v6 -> must return nil.
		mcast4 := packet.Generate(packet.UDP4Header{
			IP4Header: packet.IP4Header{Src: src4, Dst: netip.MustParseAddr("224.0.0.1")},
			SrcPort:   1000, DstPort: 1000,
		}, []byte("x"))
		if got := synthesizePeerICMPUnreachable(mcast4); got != nil {
			t.Fatalf("must not synthesize ICMP for IPv4 multicast")
		}
		mcast6 := packet.Generate(packet.UDP6Header{
			IP6Header: packet.IP6Header{Src: src6, Dst: netip.MustParseAddr("ff02::1")},
			SrcPort:   1000, DstPort: 1000,
		}, []byte("x"))
		if got := synthesizePeerICMPUnreachable(mcast6); got != nil {
			t.Fatalf("must not synthesize ICMP for IPv6 multicast")
		}
		// Broadcast v4 -> must return nil.
		bcast4 := packet.Generate(packet.UDP4Header{
			IP4Header: packet.IP4Header{Src: src4, Dst: netip.MustParseAddr("255.255.255.255")},
			SrcPort:   1000, DstPort: 1000,
		}, []byte("x"))
		if got := synthesizePeerICMPUnreachable(bcast4); got != nil {
			t.Fatalf("must not synthesize ICMP for IPv4 broadcast")
		}
	})
}

func TestEndpointReachabilityEvidenceAndDiscoBackoff(t *testing.T) {
	ep := &endpoint{
		derpAddr:      netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1),
		endpointState: map[netip.AddrPort]*endpointState{netip.MustParseAddrPort("198.51.100.1:12345"): {}},
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mNow := mono.Now()

	// PeerGone from wrong DERP region is ignored.
	ep.noteDERPPeerGoneNotHere(2, now)
	if ev := ep.reachabilityEvidence(mNow); !ev.HomeDERPPeerGoneAt.IsZero() {
		t.Fatalf("wrong DERP region should be ignored, got %+v", ev)
	}

	// PeerGone from home DERP region is recorded.
	ep.noteDERPPeerGoneNotHere(1, now)
	ep.mu.Lock()
	ep.failedDiscoProbes = 2
	ep.firstFailedDiscoAt = now
	ep.lastFullPing = mNow
	backoffActive := ep.discoBackoffActiveLocked(mNow.Add(5 * time.Second))
	backoffExpired := ep.discoBackoffActiveLocked(mNow.Add(31 * time.Second))
	ep.mu.Unlock()
	if !backoffActive {
		t.Fatal("expected disco backoff active within 30s after PeerGone + 2 failed probes")
	}
	if backoffExpired {
		t.Fatal("expected disco backoff expired after 30s")
	}

	// PeerPresent from home DERP clears PeerGone and failed disco probes.
	ep.noteDERPPeerPresent(1, now.Add(time.Second))
	ev := ep.reachabilityEvidence(mNow)
	if !ev.HomeDERPPeerGoneAt.IsZero() || ev.FailedDiscoProbes != 0 || ev.LastLivenessAt.IsZero() {
		t.Fatalf("PeerPresent did not clear unreachability evidence: %+v", ev)
	}
}

func TestPeerDatapathNoRetryStormAndICMPUnreachableAndRecovery(t *testing.T) {
	a := newDatapathTestStack(t, 1)
	b := newDatapathTestStack(t, 2)
	a.peerMode = true
	b.peerMode = true

	// Configure A with B as a peer, but point A at an unreachable blackhole
	// endpoint first (do not start B's backend yet).
	configureDatapathTestStack(t, a, []*datapathTestStack{b})
	t.Cleanup(a.closeBackend)

	if err := a.peer.setHandshakeConfig(PeerHandshakeConfig{
		InitialBackoff:       100 * time.Millisecond,
		MaxBackoff:           300 * time.Millisecond,
		ConfirmWindow:        50 * time.Millisecond,
		MinFailedDiscoProbes: 2,
		ICMPRateInterval:     150 * time.Millisecond,
		ICMPBurst:            1,
	}); err != nil {
		t.Fatal(err)
	}

	// Send a SINGLE packet from A to B while B is offline.
	udp4 := packet.Generate(packet.UDP4Header{
		IP4Header: packet.IP4Header{Src: a.ip, Dst: b.ip},
		SrcPort:   40000,
		DstPort:   8080,
	}, []byte("hello-offline"))
	a.tun.out <- [][]byte{udp4}

	// Wait for the initial handshake attempt to be recorded.
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := a.peer.Status()
		if len(st) == 1 && st[0].HandshakeAttempts == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for first handshake attempt; status=%+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Stop sending traffic and wait > 300ms: NO autonomous retry storm!
	time.Sleep(350 * time.Millisecond)
	if st := a.peer.Status(); len(st) != 1 || st[0].HandshakeAttempts != 1 {
		t.Fatalf("expected exactly 1 handshake attempt without traffic, got %+v", st)
	}

	// Now simulate home DERP PeerGoneReasonNotHere + 2 failed direct disco probes.
	h, err := a.conn.PeerHandle(b.key.Public())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	h.ep.mu.Lock()
	h.ep.clearBestAddrLocked()
	h.ep.derpAddr = netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)
	h.ep.homeDERPPeerGoneAt = now
	h.ep.failedDiscoProbes = 2
	h.ep.firstFailedDiscoAt = now
	h.ep.hasUnreachabilityEvidence.Store(true)
	h.ep.mu.Unlock()

	// Send host IPv4 traffic after ConfirmWindow: should synthesize ICMPv4 Host Unreachable.
	time.Sleep(60 * time.Millisecond)
	a.tun.out <- [][]byte{udp4}

	var gotICMP4 []byte
	select {
	case gotICMP4 = <-a.tun.in:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for synthesized ICMPv4 Host Unreachable")
	}
	verifyIPv4HeaderChecksum(t, gotICMP4)
	verifyICMPv4Checksum(t, gotICMP4[20:])
	var p4 packet.Parsed
	p4.Decode(gotICMP4)
	if p4.IPVersion != 4 || p4.IPProto != ipproto.ICMPv4 || p4.Src.Addr() != b.ip || p4.Dst.Addr() != a.ip {
		t.Fatalf("unexpected ICMPv4 packet: v=%d proto=%v %v->%v", p4.IPVersion, p4.IPProto, p4.Src.Addr(), p4.Dst.Addr())
	}
	if tr := p4.Transport(); tr[0] != uint8(packet.ICMP4Unreachable) || tr[1] != uint8(packet.ICMP4HostUnreachable) {
		t.Fatalf("unexpected ICMPv4 type/code: %d/%d", tr[0], tr[1])
	}

	// Wait for ICMP token refill and send IPv6 traffic: should synthesize ICMPv6 Address Unreachable.
	time.Sleep(180 * time.Millisecond)
	udp6 := packet.Generate(packet.UDP6Header{
		IP6Header: packet.IP6Header{Src: a.ip6, Dst: b.ip6},
		SrcPort:   40001,
		DstPort:   8080,
	}, []byte("hello-offline-v6"))
	a.tun.out <- [][]byte{udp6}

	var gotICMP6 []byte
	select {
	case gotICMP6 = <-a.tun.in:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for synthesized ICMPv6 Address Unreachable")
	}
	verifyICMPv6Checksum(t, gotICMP6)
	var p6 packet.Parsed
	p6.Decode(gotICMP6)
	if p6.IPVersion != 6 || p6.IPProto != ipproto.ICMPv6 || p6.Src.Addr() != b.ip6 || p6.Dst.Addr() != a.ip6 {
		t.Fatalf("unexpected ICMPv6 packet: v=%d proto=%v %v->%v", p6.IPVersion, p6.IPProto, p6.Src.Addr(), p6.Dst.Addr())
	}
	if tr := p6.Transport(); tr[0] != uint8(packet.ICMP6Unreachable) || tr[1] != uint8(packet.ICMP6AddressUnreachable) {
		t.Fatalf("unexpected ICMPv6 type/code: %d/%d", tr[0], tr[1])
	}

	// Now bring B online! Notify liveness (simulating PeerPresent / endpoint update)
	// and verify A immediately recovers and establishes a real WireGuard session!
	configureDatapathTestStack(t, b, []*datapathTestStack{a})
	t.Cleanup(b.closeBackend)
	h.ep.noteDERPPeerPresent(1, time.Now())

	// Wait past wireguard-go/peer's RekeyTimeout (5s) or let B initiate to A?
	// Even better: B is online and initiates or A's traffic establishes via B!
	// Send from B to A to confirm instant recovery without waiting 5s RekeyTimeout.
	reply := packet.Generate(packet.UDP4Header{
		IP4Header: packet.IP4Header{Src: b.ip, Dst: a.ip},
		SrcPort:   8080,
		DstPort:   40000,
	}, []byte("peer-is-back"))
	b.tun.out <- [][]byte{reply}

	select {
	case got := <-a.tun.in:
		var pr packet.Parsed
		pr.Decode(got)
		if pr.IPProto != ipproto.UDP || !bytes.Equal(pr.Payload(), []byte("peer-is-back")) {
			t.Fatalf("unexpected recovered packet: proto=%v payload=%q", pr.IPProto, pr.Payload())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for peer recovery after returning online")
	}

	// Verify A can now send plaintext to B over the recovered session.
	followup := packet.Generate(packet.UDP4Header{
		IP4Header: packet.IP4Header{Src: a.ip, Dst: b.ip},
		SrcPort:   40000,
		DstPort:   8080,
	}, []byte("back-online-tx"))
	a.tun.out <- [][]byte{followup}

	select {
	case got := <-b.tun.in:
		var pr packet.Parsed
		pr.Decode(got)
		if pr.IPProto != ipproto.UDP || !bytes.Equal(pr.Payload(), []byte("back-online-tx")) {
			t.Fatalf("unexpected followup packet on B: proto=%v payload=%q", pr.IPProto, pr.Payload())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for followup packet on B")
	}
}
