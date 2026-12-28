// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"time"

	"go4.org/netipx"
	"tailscale.com/net/netmon"
	"tailscale.com/net/packet"
	"tailscale.com/net/ping"
	"tailscale.com/net/routelimits"
	"tailscale.com/tsd"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/nettype"
)

// A subnetMapping is one immutable generation of the router's mapping.
// Sessions retain this exact generation, including pending TCP connects.
// Its context ends when the mapping, owner, approval or attached LAN changes.
type subnetMapping struct {
	tsd.SubnetMappingConfig
	lan    netmon.Interface
	local  []netip.Addr // router addresses within the real LAN
	ctx    context.Context
	cancel context.CancelFunc
}

// UpdateSubnetMapping implements tsd.NetstackImpl. LocalBackend serializes
// updates. An inactive alias is still reserved; it must not fall through to
// the host's normal subnet router. It reports whether an active mapping has
// an eligible, directly connected LAN.
func (ns *Impl) UpdateSubnetMapping(cfg tsd.SubnetMappingConfig, state *netmon.State) bool {
	old := ns.subnetMapping.Load()
	var next *subnetMapping
	if cfg.Mapping.Virtual.IsValid() {
		lan, local := mappedLAN(cfg, state)
		if old != nil && cfg == old.SubnetMappingConfig && lan.Equal(old.lan) && slices.Equal(local, old.local) {
			return lan.Interface != nil
		}
		ctx, cancel := context.WithCancel(ns.ctx)
		next = &subnetMapping{cfg, lan, local, ctx, cancel}
	} else if old == nil {
		return false
	}

	// Do not switch mappings between a packet's arrival and admission
	// to the transport forwarder. No socket operations run under this lock.
	ns.subnetAdmission.Lock()
	ns.subnetMapping.Store(next)
	ns.subnetAdmission.Unlock()
	if old != nil {
		old.cancel()
	}
	return next != nil && next.lan.Interface != nil
}

// mappedLAN requires a unique, directly attached LAN. Refuse overlapping
// interfaces, including more specific routes on a second interface. Ignore
// changes unrelated to these prefixes when deciding whether to retire flows.
func mappedLAN(cfg tsd.SubnetMappingConfig, s *netmon.State) (netmon.Interface, []netip.Addr) {
	if s == nil || !cfg.Active {
		return netmon.Interface{}, nil
	}
	var lan netmon.Interface
	var connected bool
	var local []netip.Addr
	for name, addrs := range s.InterfaceIPs {
		iface := s.Interface[name]
		for _, p := range addrs {
			if cfg.Mapping.Real.Contains(p.Addr()) {
				local = append(local, p.Addr())
			}
			if !iface.IsUp() {
				continue
			}
			if p.Overlaps(cfg.Mapping.Virtual) {
				return netmon.Interface{}, nil
			}
			if !p.Overlaps(cfg.Mapping.Real) {
				continue
			}
			if iface.IsLoopback() || iface.Flags&net.FlagPointToPoint != 0 ||
				(lan.Interface != nil && lan.Name != name) {
				return netmon.Interface{}, nil
			}
			// A secondary /32 on the same interface is another local
			// address to exclude, but cannot establish a connected LAN.
			if p.Masked() == cfg.Mapping.Real {
				connected = true
			} else if !p.IsSingleIP() {
				return netmon.Interface{}, nil
			}
			lan = iface
		}
	}
	if !connected {
		return netmon.Interface{}, nil
	}
	slices.SortFunc(local, netip.Addr.Compare)
	return lan, local
}

func (ns *Impl) mappingFor(ip netip.Addr) *subnetMapping {
	if m := ns.subnetMapping.Load(); m != nil && m.Mapping.Virtual.Contains(ip) {
		return m
	}
	return nil
}

// injectMappedInbound runs after the normal packet filter. Unsupported
// protocols must not reach the host or a local gVisor listener.
func (ns *Impl) injectMappedInbound(m *subnetMapping, p *packet.Parsed) {
	dst := p.Dst.Addr()
	if ns.isLocalIP(dst) || ns.isVIPServiceIP(dst) {
		return
	}
	// TCP can reject an unavailable destination with a reset. Other
	// traffic needs no endpoint, socket or ping worker in that case.
	if p.IPProto != ipproto.TCP {
		if _, err := m.resolve(dst); err != nil {
			return
		}
	}
	switch p.IPProto {
	case ipproto.TCP, ipproto.UDP, ipproto.Fragment:
		// Deliver synchronously, including later fragments. The TCP
		// wrapper pins m before gVisor launches the accept goroutine.
		ns.subnetAdmission.RLock()
		defer ns.subnetAdmission.RUnlock()
		if ns.subnetMapping.Load() == m {
			ns.linkEP.injectInbound(p)
		}
	case ipproto.ICMPv4:
		if p.IsEchoRequest() {
			h := p.ICMP4Header()
			h.ToResponse()
			pong := packet.Generate(&h, p.Payload())
			go ns.userPing(dst, pong, userPingDirectionOutbound, m)
		}
	}
}

// target preserves the host bits, including for non-byte-aligned prefixes.
func (m *subnetMapping) target(ip netip.Addr) (netip.Addr, bool) {
	p := m.Mapping.Virtual
	if !p.Contains(ip) || ip == p.Addr() || ip == netipx.PrefixLastIP(p) {
		return netip.Addr{}, false
	}
	a, v, r := ip.As4(), p.Addr().As4(), m.Mapping.Real.Addr().As4()
	for i := range a {
		a[i] = (a[i] ^ v[i]) | r[i]
	}
	target := netip.AddrFrom4(a)
	return target, !routelimits.IsDisallowed(target) && !slices.Contains(m.local, target)
}

// bindSubnetSocket is nil on platforms without enforced on-link dialing.
var bindSubnetSocket func(fd int, iface *net.Interface) error

func (m *subnetMapping) resolve(ip netip.Addr) (netip.Addr, error) {
	if !m.Active || m.lan.Interface == nil || m.ctx.Err() != nil {
		return netip.Addr{}, errors.New("mapped subnet route or LAN unavailable")
	}
	target, ok := m.target(ip)
	if !ok {
		return netip.Addr{}, errors.New("invalid mapped subnet target")
	}
	return target, nil
}

// Binding to the interface and restricting routing to on-link destinations
// also constrains the socket while the OS is updating its routes.
func (m *subnetMapping) control(_, _ string, c syscall.RawConn) error {
	if bindSubnetSocket == nil {
		return errors.New("subnet mapping unavailable on this platform")
	}
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = bindSubnetSocket(int(fd), m.lan.Interface)
	}); err != nil {
		return err
	}
	return sockErr
}

func (ns *Impl) dialMapped(ctx context.Context, m *subnetMapping, network string, dst netip.AddrPort) (net.Conn, error) {
	target, err := m.resolve(dst.Addr())
	if err != nil {
		return nil, err
	}
	dial := ns.forwardDialFunc
	if dial == nil {
		d := net.Dialer{Control: m.control}
		dial = d.DialContext
	}
	c, err := dial(ctx, network, netip.AddrPortFrom(target, dst.Port()).String())
	if err != nil {
		return nil, err
	}
	// The kernel can learn a new local address before netmon reports it.
	if local, ok := c.LocalAddr().(interface{ AddrPort() netip.AddrPort }); ok && local.AddrPort().Addr().Unmap() == target {
		c.Close()
		return nil, errors.New("mapped target is local")
	}
	if m != ns.subnetMapping.Load() || ctx.Err() != nil {
		c.Close()
		return nil, errors.New("mapped subnet changed during dial")
	}
	return c, nil
}

// sendMappedPing runs under userPing's concurrency limit. Do not fall
// back to a ping command that cannot be constrained to the selected LAN.
func (ns *Impl) sendMappedPing(m *subnetMapping, dst netip.Addr, listener ping.ListenPacketer) error {
	target, err := m.resolve(dst)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(m.ctx, 3*time.Second)
	defer cancel()
	p := ping.New(ctx, ns.logf, listener)
	defer p.Close()
	// Include the target so raw sockets probing different hosts cannot
	// mistake each other's replies for success.
	if _, err := p.Send(ctx, &net.IPAddr{IP: target.AsSlice()}, target.AsSlice()); err != nil {
		return err
	}
	return ctx.Err()
}

// forwardMappedUDP uses a connected socket so only the translated peer can
// reply. gVisor keeps the advertised address for the entire session.
func (ns *Impl) forwardMappedUDP(m *subnetMapping, client nettype.ConnPacketConn, src, dst netip.AddrPort) {
	defer ns.removeSubnetAddress(dst.Addr())
	defer client.Close()
	backend, err := ns.dialMapped(m.ctx, m, "udp", dst)
	if err != nil {
		ns.logf("[v2] netstack: cannot forward mapped UDP to %v: %v", dst, err)
		return
	}
	defer backend.Close()
	ctx, cancel := context.WithCancel(m.ctx)
	defer cancel()
	timeout := 2 * time.Minute
	if dst.Port() == 53 {
		timeout = 30 * time.Second
	}
	timer := time.AfterFunc(timeout, cancel)
	defer timer.Stop()
	extend := func() { timer.Reset(timeout) }
	conn := backend.(nettype.ConnPacketConn)
	startPacketCopy(ctx, cancel, client, net.UDPAddrFromAddrPort(src), conn, ns.logf, extend)
	startPacketCopy(ctx, cancel, conn, nil, client, ns.logf, extend)
	<-ctx.Done()
}
