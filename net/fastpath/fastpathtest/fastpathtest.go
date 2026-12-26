// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package fastpathtest provides a fake [fastpath.Core] for tests. It moves no
// packets, but keeps the policy generation, learned flows and paths by the rules
// of the real one, and records the calls.
package fastpathtest

import (
	"fmt"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/tailscale/wireguard-go/device"
	"tailscale.com/net/fastpath"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
)

// Core is a fake [fastpath.Core]. Like the real one it starts blocked with
// [fastpath.NoKey] and not parked.
type Core struct {
	// Adopt, if non-nil, implements AdoptUDP. Set it before use.
	Adopt func(network string, c nettype.PacketConn) nettype.PacketConn

	mu        sync.Mutex
	gen       uint64
	block     fastpath.Block
	parked    bool
	idle      time.Duration
	flows     map[string]bool
	paths     []*Path
	calls     []string
	disabled  bool
	onDisable []func()
}

var _ fastpath.Core = (*Core)(nil)

// New returns a new Core.
func New() *Core {
	return &Core{gen: 1, block: fastpath.NoKey, idle: fastpath.Never, flows: map[string]bool{}}
}

func (c *Core) record(format string, args ...any) {
	c.calls = append(c.calls, fmt.Sprintf(format, args...))
}

// TakeCalls returns the calls of Bump, SetBlock and ParkUDP since the last call.
func (c *Core) TakeCalls() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	calls := c.calls
	c.calls = nil
	return calls
}

// Learn reports whether flow, accepted under gen, was installed.
func (c *Core) Learn(gen uint64, flow string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen == 0 || gen != c.gen || c.block != 0 || c.disabled {
		return false
	}
	c.flows[flow] = true
	return true
}

// Fast reports whether packets of flow would be handled without Go.
func (c *Core) Fast(flow string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.flows[flow]
}

// Blocked returns the block bits.
func (c *Core) Blocked() fastpath.Block {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.block
}

// Parked reports whether the UDP sockets are parked.
func (c *Core) Parked() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.parked
}

// SetIdleFor sets the result of IdleFor.
func (c *Core) SetIdleFor(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.idle = d
}

// Paths returns all paths ever opened for k.
func (c *Core) Paths(k key.NodePublic) []*Path {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ret []*Path
	for _, p := range c.paths {
		if p.Key == k {
			ret = append(ret, p)
		}
	}
	return ret
}

// Disable ends offload for good, runs the OnDisable funcs, each on its own
// goroutine, and waits for them.
// Later calls do nothing.
func (c *Core) Disable() {
	c.mu.Lock()
	c.disabled = true
	clear(c.flows)
	fns := c.onDisable
	c.onDisable = nil
	c.mu.Unlock()
	var wg sync.WaitGroup
	for _, f := range fns {
		wg.Go(f)
	}
	wg.Wait()
}

// Gen implements [device.Offload].
func (c *Core) Gen() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.block != 0 || c.disabled {
		return 0
	}
	return c.gen
}

func (c *Core) bumpLocked() {
	c.gen++
	clear(c.flows)
}

// Bump implements [device.Offload].
func (c *Core) Bump() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.record("bump")
	c.bumpLocked()
}

// NewPeer implements [device.Offload].
func (c *Core) NewPeer(device.NoisePublicKey, func(device.OffloadEvent)) device.OffloadPeer {
	return nil
}

// SetBlock implements [fastpath.Core].
func (c *Core) SetBlock(b fastpath.Block, on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.record("block(%d,%v)", b, on)
	old := c.block
	if on {
		c.block |= b
	} else {
		c.block &^= b
	}
	if c.block != old {
		c.bumpLocked()
	}
}

// ParkUDP implements [fastpath.Core].
func (c *Core) ParkUDP(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.record("park(%v)", on)
	c.parked = on
}

// IdleFor implements [fastpath.Core].
func (c *Core) IdleFor() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.idle
}

// AdoptUDP implements [fastpath.Core].
func (c *Core) AdoptUDP(network string, pc nettype.PacketConn) nettype.PacketConn {
	c.mu.Lock()
	disabled := c.disabled
	c.mu.Unlock()
	if c.Adopt == nil || disabled {
		return pc
	}
	return c.Adopt(network, pc)
}

// OpenPath implements [fastpath.Core].
func (c *Core) OpenPath(k key.NodePublic, sendErr func(token uint32, errno syscall.Errno)) fastpath.Path {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disabled {
		return nil
	}
	p := &Path{Key: k, SendErr: sendErr, stats: fastpath.PathStats{TxAge: fastpath.Never, RxAge: fastpath.Never}}
	c.paths = append(c.paths, p)
	return p
}

// OnDisable implements [fastpath.Core].
func (c *Core) OnDisable(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disabled {
		go f()
		return
	}
	c.onDisable = append(c.onDisable, f)
}

// Path is a fake [fastpath.Path].
type Path struct {
	Key     key.NodePublic
	SendErr func(token uint32, errno syscall.Errno)

	mu    sync.Mutex
	st    PathState
	stats fastpath.PathStats
}

// PathState is what was last published on a [Path].
type PathState struct {
	Addr   netip.AddrPort // invalid if withdrawn
	Token  uint32
	Valid  time.Duration
	Closed bool
	Sets   int // calls of Set
}

// State returns the state of p.
func (p *Path) State() PathState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.st
}

// SetStats sets the result of Stats.
func (p *Path) SetStats(st fastpath.PathStats) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stats = st
}

// Set implements [fastpath.Path].
func (p *Path) Set(ap netip.AddrPort, token uint32, valid time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.st.Addr, p.st.Token, p.st.Valid = ap, token, valid
	p.st.Sets++
}

// Withdraw implements [fastpath.Path].
func (p *Path) Withdraw() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.st.Addr, p.st.Valid = netip.AddrPort{}, 0
}

// Stats implements [fastpath.Path].
func (p *Path) Stats() fastpath.PathStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stats
}

// Close implements [fastpath.Path].
func (p *Path) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.st.Addr, p.st.Closed = netip.AddrPort{}, true
}
