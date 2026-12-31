// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"net/netip"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
)

const (
	// defaultHandshakeInitialBackoff is the delay after the first unanswered
	// demand-driven handshake initiation before another initiation may be sent
	// on continued host traffic.
	defaultHandshakeInitialBackoff = 5 * time.Second

	// defaultHandshakeMaxBackoff caps exponential backoff for demand-driven
	// handshake retries (5s -> 10s -> 20s -> 30s).
	defaultHandshakeMaxBackoff = 30 * time.Second

	// defaultUnreachableConfirmWindow is the minimum time since the first
	// unanswered initiation attempt before direct UDP disco failures can confirm
	// a peer unresponsive.
	defaultUnreachableConfirmWindow = 5 * time.Second

	// defaultUnreachableMinDiscoFails is the minimum number of failed/timed-out
	// direct UDP disco probes required (alongside home DERP PeerGone) to confirm
	// a peer unresponsive when direct candidate endpoints exist.
	defaultUnreachableMinDiscoFails = 2

	// defaultICMPRateInterval and defaultICMPBurst define the per-peer token
	// bucket rate limit for synthesized ICMP Destination Unreachable errors.
	defaultICMPRateInterval = 1 * time.Second
	defaultICMPBurst        = 1
)

// PeerHandshakeConfig configures demand-driven handshake retry backoff,
// unreachability confirmation, and per-peer ICMP unreachable rate limiting.
// Zero or negative fields use defaults.
type PeerHandshakeConfig struct {
	InitialBackoff       time.Duration
	MaxBackoff           time.Duration
	ConfirmWindow        time.Duration
	MinFailedDiscoProbes int
	ICMPRateInterval     time.Duration
	ICMPBurst            int
}

func (c PeerHandshakeConfig) withDefaults() PeerHandshakeConfig {
	if c.InitialBackoff <= 0 {
		c.InitialBackoff = defaultHandshakeInitialBackoff
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = defaultHandshakeMaxBackoff
	}
	if c.MaxBackoff < c.InitialBackoff {
		c.MaxBackoff = c.InitialBackoff
	}
	if c.ConfirmWindow <= 0 {
		c.ConfirmWindow = defaultUnreachableConfirmWindow
	}
	if c.MinFailedDiscoProbes <= 0 {
		c.MinFailedDiscoProbes = defaultUnreachableMinDiscoFails
	}
	if c.ICMPRateInterval <= 0 {
		c.ICMPRateInterval = defaultICMPRateInterval
	}
	if c.ICMPBurst <= 0 {
		c.ICMPBurst = defaultICMPBurst
	}
	return c
}

// PeerHandshakeState is the pure sans-IO state for one peer's demand-driven
// handshake retry backoff, unreachability confirmation, and ICMP error rate
// limiter.
type PeerHandshakeState struct {
	Attempts              uint32
	FirstAttempt          time.Time
	LastAttempt           time.Time
	NextAttemptAt         time.Time
	ConfirmedUnresponsive bool

	icmpTokens     int
	icmpLastRefill time.Time
}

// PeerHandshakeDecision is the imperative shell action produced by
// [PeerHandshakeState.OnHostTraffic].
type PeerHandshakeDecision struct {
	// Initiate reports whether to send a WireGuard handshake initiation now.
	Initiate bool
	// IsRetry reports whether the initiation is a retry (attempts > 0 prior to
	// this send), so the caller should use RetryInitiation to preserve the
	// hybrid retry hint.
	IsRetry bool
	// SendICMPUnreachable reports whether to synthesize and inject an ICMP
	// Host/Address Unreachable error for the invoking packet.
	SendICMPUnreachable bool
	// ConfirmedUnresponsive reports whether the peer is currently well-confirmed
	// unresponsive.
	ConfirmedUnresponsive bool
}

// handshakeBackoff returns the backoff delay after attempt (1-indexed).
// With default 5s initial and 30s max: 1->5s, 2->10s, 3->20s, 4+->30s.
func handshakeBackoff(attempt uint32, cfg PeerHandshakeConfig) time.Duration {
	if attempt <= 1 {
		return cfg.InitialBackoff
	}
	d := cfg.InitialBackoff
	for i := uint32(1); i < attempt; i++ {
		if d >= cfg.MaxBackoff/2 {
			return cfg.MaxBackoff
		}
		d *= 2
	}
	if d > cfg.MaxBackoff {
		return cfg.MaxBackoff
	}
	return d
}

// OnLiveness resets handshake backoff and confirmed-unresponsive state upon any
// positive liveness signal (inbound WG packet, handshake response, disco pong,
// PeerPresent, or netmap/endpoint update). The ICMP rate-limit token bucket is
// preserved across resets.
func (s *PeerHandshakeState) OnLiveness() {
	s.Attempts = 0
	s.FirstAttempt = time.Time{}
	s.LastAttempt = time.Time{}
	s.NextAttemptAt = time.Time{}
	s.ConfirmedUnresponsive = false
}

// RecordInitiation records a handshake initiation emitted outside OnHostTraffic
// (for example, by HandleWake for Rekey, Silence, or EstablishForKeepalive).
func (s *PeerHandshakeState) RecordInitiation(now time.Time, cfg PeerHandshakeConfig) {
	cfg = cfg.withDefaults()
	s.Attempts++
	if s.FirstAttempt.IsZero() {
		s.FirstAttempt = now
	}
	s.LastAttempt = now
	s.NextAttemptAt = now.Add(handshakeBackoff(s.Attempts, cfg))
}

// OnInitiateRateLimited aligns NextAttemptAt with wireguard-go/peer's shared
// initiation rate guard when an initiation attempt returned ErrRateLimited.
func (s *PeerHandshakeState) OnInitiateRateLimited(retryAt time.Time) {
	if retryAt.After(s.NextAttemptAt) {
		s.NextAttemptAt = retryAt
	}
}

// OnHostTraffic evaluates fresh host outbound demand at now for a peer and
// returns the next state transition decision.
func (s *PeerHandshakeState) OnHostTraffic(now time.Time, hasSession bool, ev PeerReachabilityEvidence, cfg PeerHandshakeConfig) PeerHandshakeDecision {
	cfg = cfg.withDefaults()
	if hasSession {
		s.OnLiveness()
		return PeerHandshakeDecision{}
	}

	// Any positive liveness signal newer than our last attempt resets backoff
	// and unreachability state immediately.
	if !ev.LastLivenessAt.IsZero() &&
		((!s.LastAttempt.IsZero() && ev.LastLivenessAt.After(s.LastAttempt)) ||
			(!s.FirstAttempt.IsZero() && ev.LastLivenessAt.After(s.FirstAttempt))) {
		s.OnLiveness()
	}

	s.ConfirmedUnresponsive = isPeerConfirmedUnresponsive(s, now, ev, cfg)

	var dec PeerHandshakeDecision
	dec.ConfirmedUnresponsive = s.ConfirmedUnresponsive

	if s.Attempts == 0 {
		dec.Initiate = true
		dec.IsRetry = false
		s.Attempts = 1
		s.FirstAttempt = now
		s.LastAttempt = now
		s.NextAttemptAt = now.Add(handshakeBackoff(1, cfg))
	} else if !now.Before(s.NextAttemptAt) {
		dec.Initiate = true
		dec.IsRetry = true
		s.Attempts++
		s.LastAttempt = now
		s.NextAttemptAt = now.Add(handshakeBackoff(s.Attempts, cfg))
	}

	if s.ConfirmedUnresponsive && s.takeICMPToken(now, cfg) {
		dec.SendICMPUnreachable = true
	}

	return dec
}

// NextDemandCheckAt returns the earliest time after now at which further host
// traffic could change the decision (either because handshake backoff elapses
// or because an ICMP token / unreachability check is due).
func (s *PeerHandshakeState) NextDemandCheckAt(now time.Time, cfg PeerHandshakeConfig) time.Time {
	cfg = cfg.withDefaults()
	next := now.Add(cfg.ICMPRateInterval)
	if !s.NextAttemptAt.IsZero() && s.NextAttemptAt.Before(next) {
		next = s.NextAttemptAt
	}
	if next.Before(now) {
		return now
	}
	return next
}

func isPeerConfirmedUnresponsive(s *PeerHandshakeState, now time.Time, ev PeerReachabilityEvidence, cfg PeerHandshakeConfig) bool {
	if ev.HasTrustedDirectPath {
		return false
	}
	// Never confirm unresponsive on cold start before we have actually probed.
	if s.Attempts == 0 || s.FirstAttempt.IsZero() {
		return false
	}
	// Home DERP must have explicitly reported PeerGone (PeerGoneReasonNotHere)
	// at or after our first initiation attempt, and not superseded by liveness.
	if ev.HomeDERPPeerGoneAt.IsZero() || ev.HomeDERPPeerGoneAt.Before(s.FirstAttempt) {
		return false
	}
	if !ev.LastLivenessAt.IsZero() && !ev.HomeDERPPeerGoneAt.After(ev.LastLivenessAt) {
		return false
	}
	// If no direct UDP candidate endpoints exist at all after PeerGone, the
	// peer has no remaining path to probe.
	if ev.DirectCandidateCount == 0 {
		return true
	}
	// Otherwise require direct UDP disco probes to have been failing for at
	// least ConfirmWindow with at least MinFailedDiscoProbes failed probes.
	if ev.FailedDiscoProbes < cfg.MinFailedDiscoProbes {
		return false
	}
	if ev.FirstFailedDiscoAt.IsZero() {
		return false
	}
	return now.Sub(s.FirstAttempt) >= cfg.ConfirmWindow
}

func (s *PeerHandshakeState) takeICMPToken(now time.Time, cfg PeerHandshakeConfig) bool {
	if s.icmpLastRefill.IsZero() {
		s.icmpLastRefill = now
		s.icmpTokens = cfg.ICMPBurst
	} else if elapsed := now.Sub(s.icmpLastRefill); elapsed >= cfg.ICMPRateInterval {
		add := int(elapsed / cfg.ICMPRateInterval)
		s.icmpTokens = min(s.icmpTokens+add, cfg.ICMPBurst)
		s.icmpLastRefill = s.icmpLastRefill.Add(time.Duration(add) * cfg.ICMPRateInterval)
	}
	if s.icmpTokens <= 0 {
		return false
	}
	s.icmpTokens--
	return true
}

var ipv4LimitedBroadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// synthesizePeerICMPUnreachable builds an ICMPv4 Host Unreachable (Type 3,
// Code 1) or ICMPv6 Address Unreachable (Type 1, Code 3) reply for the raw
// invoking IP packet. It returns nil if the invoking packet is malformed,
// multicast/broadcast/unspecified, a non-first fragment, or an ICMP error
// message (per RFC 792, RFC 1812 §4.3.2.7, and RFC 4443 §2.4).
func synthesizePeerICMPUnreachable(raw []byte) []byte {
	if len(raw) == 0 {
		return nil
	}
	var p packet.Parsed
	p.Decode(raw)
	if p.IPVersion != 4 && p.IPVersion != 6 {
		return nil
	}
	if p.IPProto == ipproto.Unknown || p.IPProto == ipproto.Fragment {
		return nil
	}
	src := p.Src.Addr()
	dst := p.Dst.Addr()
	if !src.IsValid() || !dst.IsValid() {
		return nil
	}
	if src.IsMulticast() || dst.IsMulticast() || src.IsUnspecified() || dst.IsUnspecified() {
		return nil
	}
	if dst == ipv4LimitedBroadcast {
		return nil
	}
	if p.IsError() {
		return nil
	}
	// Check additional ICMP error/redirect types not covered by p.IsError().
	transport := p.Transport()
	switch p.IPProto {
	case ipproto.ICMPv4:
		if len(transport) < 1 {
			return nil
		}
		switch transport[0] {
		case 3, 4, 5, 11, 12: // DestUnreachable, SourceQuench, Redirect, TimeExceeded, ParamProblem
			return nil
		}
	case ipproto.ICMPv6:
		if len(transport) < 1 {
			return nil
		}
		// RFC 4443 §2.4(e.1): all ICMPv6 types < 128 are error messages;
		// type 137 is Neighbor Discovery Redirect.
		if transport[0] < 128 || transport[0] == 137 {
			return nil
		}
	}
	return packet.GenerateICMPHostUnreachable(dst, src, &p)
}
