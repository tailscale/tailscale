// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"net/netip"
	"time"
)

const (
	// defaultPeerSocketCooldown is the backoff after a send/recv error on a
	// per-peer connected UDP socket before attempting to reopen it for the
	// same path and seed generation.
	defaultPeerSocketCooldown = 2 * time.Second

	// defaultPeerSocketIdleTimeout is the inactivity duration after which a
	// peer's connected UDP socket (and demand-driven TX worker) is retired.
	defaultPeerSocketIdleTimeout = 30 * time.Second
)

// PeerSocketPhase is the lifecycle phase of one active peer's optional
// connected UDP socket.
type PeerSocketPhase uint8

const (
	// PeerSocketSeed means the peer sends and receives via the shared seed
	// socket (or DERP / relay fallback).
	PeerSocketSeed PeerSocketPhase = iota
	// PeerSocketConnected means the peer owns an independent connected UDP
	// socket bound to LocalPort and connected to Remote for SeedGen.
	PeerSocketConnected
	// PeerSocketCooldown means the peer fell back to the seed socket after an
	// error and will not reopen for the same (Remote, SeedGen) until CooldownUntil.
	PeerSocketCooldown
)

// PeerSocketAction is the imperative shell operation produced by
// ReconcilePeerSocket.
type PeerSocketAction uint8

const (
	PeerSocketActionNone PeerSocketAction = iota
	PeerSocketActionOpen
	PeerSocketActionRotate
	PeerSocketActionClose
)

// PeerSocketState is the pure value state of one peer's connected UDP socket.
type PeerSocketState struct {
	Phase         PeerSocketPhase
	Remote        netip.AddrPort
	LocalPort     uint16
	SeedGen       uint64
	CooldownUntil time.Time
}

// PeerSocketPolicyInput captures the observed environment and path state for
// one peer's connected-socket reconciliation step.
type PeerSocketPolicyInput struct {
	PlatformSupported bool
	PeerRetired       bool
	Idle              bool
	SendError         bool
	RecvError         bool
	BestDirectAddr    netip.AddrPort
	SeedPort          uint16
	SeedGen           uint64
	Now               time.Time
	CooldownDuration  time.Duration // zero uses defaultPeerSocketCooldown
}

// PeerSocketIdle reports whether a peer with lastActivity has been idle for at
// least timeout at now.
func PeerSocketIdle(lastActivity, now time.Time, timeout time.Duration) bool {
	if timeout <= 0 || lastActivity.IsZero() {
		return false
	}
	return !now.Before(lastActivity.Add(timeout))
}

// ReconcilePeerSocket is the pure sans-IO state transition function for a
// per-peer connected UDP socket. Given the current state and observed inputs,
// it returns the next state and the single imperative action to perform.
func ReconcilePeerSocket(state PeerSocketState, in PeerSocketPolicyInput) (PeerSocketState, PeerSocketAction) {
	// Retirement, unsupported platform, idle teardown, or loss of a valid direct
	// UDP target all fall back to the seed socket.
	if in.PeerRetired || !in.PlatformSupported || in.Idle || !in.BestDirectAddr.IsValid() || in.SeedPort == 0 || in.SeedGen == 0 {
		if state.Phase == PeerSocketConnected {
			return PeerSocketState{Phase: PeerSocketSeed}, PeerSocketActionClose
		}
		if in.PeerRetired || !in.PlatformSupported {
			return PeerSocketState{Phase: PeerSocketSeed}, PeerSocketActionNone
		}
		return state, PeerSocketActionNone
	}

	// Send or receive error on the connected socket triggers immediate fallback
	// to the seed socket with a cooldown for this (Remote, SeedGen).
	if in.SendError || in.RecvError {
		if state.Phase == PeerSocketConnected {
			cd := in.CooldownDuration
			if cd <= 0 {
				cd = defaultPeerSocketCooldown
			}
			return PeerSocketState{
				Phase:         PeerSocketCooldown,
				Remote:        state.Remote,
				LocalPort:     state.LocalPort,
				SeedGen:       state.SeedGen,
				CooldownUntil: in.Now.Add(cd),
			}, PeerSocketActionClose
		}
		return state, PeerSocketActionNone
	}

	// During cooldown, remain on the seed socket until the cooldown elapses,
	// unless the peer roamed to a new remote address or the local seed socket
	// rebound to a new generation/port.
	if state.Phase == PeerSocketCooldown {
		samePath := state.Remote == in.BestDirectAddr && state.SeedGen == in.SeedGen && state.LocalPort == in.SeedPort
		if samePath && in.Now.Before(state.CooldownUntil) {
			return state, PeerSocketActionNone
		}
	}

	want := PeerSocketState{
		Phase:     PeerSocketConnected,
		Remote:    in.BestDirectAddr,
		LocalPort: in.SeedPort,
		SeedGen:   in.SeedGen,
	}

	if state.Phase == PeerSocketConnected {
		if state.Remote == want.Remote && state.LocalPort == want.LocalPort && state.SeedGen == want.SeedGen {
			return state, PeerSocketActionNone
		}
		return want, PeerSocketActionRotate
	}

	return want, PeerSocketActionOpen
}
