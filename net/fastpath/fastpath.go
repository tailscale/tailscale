// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package fastpath defines the interface between Tailscale and an external data
// plane that moves the packets of known flows on direct paths without waking Go.
// Go stays the only authority for handshakes, filters, routes and paths. Without
// such a data plane all users see [Disabled] and behave as if this package did
// not exist.
//
// # Rules
//
//   - A flow is only learned from a packet that Go has accepted and not modified.
//   - Every store to state that a verdict depends on (filter, routes, NAT,
//     intercepted ports, allowed IPs) is followed by [device.Offload.Bump], which
//     forgets all learned flows. Whoever learns a flow samples the generation
//     before the first policy read, so a verdict of the old state is never used.
//   - The filter accepts some UDP packets only because it remembers the flow, and
//     it remembers a limited number of flows. So a verdict on a UDP flow expires:
//     the data plane hands one of its packets to Go again after a short time, or
//     earlier if Go sees many other packets.
//   - Code that must see every packet, such as a packet capture, sets a [Block]
//     before it is installed and clears it after it is gone.
//   - The data plane only sends to an address that magicsock trusts, and for no
//     longer than magicsock does. Anything else, DERP included, goes through Go.
package fastpath

import (
	"math"
	"net/netip"
	"syscall"
	"time"

	"github.com/tailscale/wireguard-go/device"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
)

// Block is a reason to hand all packets to Go. The values are a bit set that data
// planes in other languages share, so they must not change.
type Block uint32

const (
	NoKey Block = 1 << iota
	NetDown
	Closing
	CaptureTUN
	CaptureSock
	NetlogTUN
	NetlogSock
	Conn25
)

// Never is the age of something that did not happen.
const Never time.Duration = math.MaxInt64

// Core is the external data plane of a process. No method calls back into its
// caller or needs a lock of Go code, so all may be called with locks held.
type Core interface {
	device.Offload

	// SetBlock sets or clears one reason not to offload. While any is set, all
	// packets go to Go. Every change also bumps the generation. Set it before
	// storing what it stands for, clear it after removing that.
	SetBlock(b Block, on bool)

	// ParkUDP stops (on) or resumes polling of all adopted UDP sockets. What
	// arrived while parked is discarded. It is independent of SetBlock.
	ParkUDP(on bool)

	// IdleFor returns the time since the last fast packet, or [Never].
	IdleFor() time.Duration

	// AdoptUDP takes over c if it is a *net.UDPConn and offload runs; otherwise
	// it returns c unchanged. network is "udp4" or "udp6".
	AdoptUDP(network string, c nettype.PacketConn) nettype.PacketConn

	// OpenPath allows offload for the peer k. It returns nil if offload is not
	// running. sendErr is called on its own goroutine when sending to the
	// address that was set with token failed.
	OpenPath(k key.NodePublic, sendErr func(token uint32, errno syscall.Errno)) Path

	// OnDisable registers f to be called once, on its own goroutine, when
	// offload ends for this process, or at once if it already has.
	OnDisable(f func())
}

// Path is the permission to offload packets of one peer. While it is open the
// data plane receives for the peer, and while an address is set and valid it
// also sends.
type Path interface {
	// Set publishes the trusted direct address for the duration valid.
	Set(ap netip.AddrPort, token uint32, valid time.Duration)
	// Withdraw ends sending. Receiving goes on.
	Withdraw()
	// Stats returns the cumulative statistics.
	Stats() PathStats
	// Close ends sending and receiving for good.
	Close()
}

// PathStats are the packets offloaded on a [Path]. Bytes are UDP payload bytes.
type PathStats struct {
	TxAge, RxAge    time.Duration // since the last packet, or [Never]
	TxPkts, TxBytes uint64

	// Received over IPv4 and IPv6. A peer may send from another family than the
	// one of the address that was set.
	Rx4Pkts, Rx4Bytes uint64
	Rx6Pkts, Rx6Bytes uint64
}

// Disabled is the [Core] that does nothing.
var Disabled Core = disabled{}

type disabled struct{}

func (disabled) Gen() uint64 { return 0 }
func (disabled) Bump()       {}
func (disabled) NewPeer(device.NoisePublicKey, func(device.OffloadEvent)) device.OffloadPeer {
	return nil
}
func (disabled) SetBlock(Block, bool)   {}
func (disabled) ParkUDP(bool)           {}
func (disabled) IdleFor() time.Duration { return Never }
func (disabled) AdoptUDP(_ string, c nettype.PacketConn) nettype.PacketConn {
	return c
}
func (disabled) OpenPath(key.NodePublic, func(uint32, syscall.Errno)) Path { return nil }

// OnDisable does nothing: offload never ran, so there is nothing to fall back from.
func (disabled) OnDisable(func()) {}

// Or returns c, or [Disabled] if c is nil.
func Or(c Core) Core {
	if c == nil {
		return Disabled
	}
	return c
}
