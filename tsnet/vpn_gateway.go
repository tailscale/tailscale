// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
	"tailscale.com/ipn"
	"tailscale.com/net/tsaddr"
	"tailscale.com/util/dnsname"
)

// VPNGateway terminates app TCP/UDP flows from a single OS VPN interface and
// opens independent outbound flows through a ProfileNetwork. No raw IP packets
// or source addresses cross identities. ICMP and unsolicited inbound flows are
// unsupported. It owns neither the device nor the ProfileNetwork.
//
// Device errors are classified rather than treated as fatal. Android replaces
// the VPN interface whenever routes or DNS change, and the old descriptor then
// fails with EBADFD, which wireguard-go reports as os.ErrClosed. Such a packet
// is dropped and counted. The gateway stops only when the device reports it is
// permanently closed (see [VPNGatewayDevice]), or when reads fail continuously
// for longer than a bounded window. The original cause is kept in that case.
type VPNGateway struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	network  *ProfileNetwork
	stack    *stack.Stack
	link     *channel.Endpoint
	slots    chan struct{}
	dnsSlots chan struct{}
	wg       sync.WaitGroup
	flowsMu  sync.Mutex
	flows    map[*vpnFlow]struct{}

	// readFailureWindow bounds how long continuous read failures are retried.
	readFailureWindow time.Duration
	destDiagnostics   atomic.Bool
	serving           atomic.Bool
	counters          vpnGatewayCounters
	errMu             sync.Mutex
	lastWrite         timedError
	lastRead          timedError
	recentFailures    []VPNGatewayFlowFailure // only with destination diagnostics
}

// VPNGatewayDevice is optionally implemented by a replaceable device, such as
// the Android app's multi-descriptor TUN. Done is closed only when the device
// is permanently closed; errors from a replaced descriptor are then transient.
// Without it, os.ErrClosed and io.EOF from Read or Write are terminal.
type VPNGatewayDevice interface {
	Done() <-chan struct{}
}

type timedError struct {
	err string
	at  time.Time
}

type vpnFlow struct {
	cancel context.CancelFunc
	member *networkMember // protected by flowsMu
}

type vpnGatewayCounters struct {
	tcpFlows, udpFlows, dnsFlows, dialFailures, rejected, limitDrops atomic.Uint64
	packetsIn, packetsOut, writeErrors, readErrors                   atomic.Uint64
	active                                                           atomic.Int64
}

// VPNGatewayFlowFailure is a failed outbound dial. It contains a destination,
// so it is recorded only when destination diagnostics are explicitly enabled.
type VPNGatewayFlowFailure struct {
	At          time.Time `json:"at"`
	Proto       string    `json:"proto"`
	Destination string    `json:"destination"`
	Error       string    `json:"error"`
}

// VPNGatewayStats summarizes gateway health without destinations by default.
type VPNGatewayStats struct {
	Serving           bool                    `json:"serving"`
	ActiveFlows       int64                   `json:"activeFlows"`
	TCPFlows          uint64                  `json:"tcpFlows"`
	UDPFlows          uint64                  `json:"udpFlows"`
	DNSFlows          uint64                  `json:"dnsFlows"`
	DialFailures      uint64                  `json:"dialFailures"`
	RejectedFlows     uint64                  `json:"rejectedFlows"`
	LimitDrops        uint64                  `json:"limitDrops"`
	PacketsFromDevice uint64                  `json:"packetsFromDevice"`
	PacketsToDevice   uint64                  `json:"packetsToDevice"`
	WriteErrors       uint64                  `json:"writeErrors"`
	ReadErrors        uint64                  `json:"readErrors"`
	LastWriteError    string                  `json:"lastWriteError,omitempty"`
	LastWriteErrorAt  time.Time               `json:"lastWriteErrorAt,omitzero"`
	LastReadError     string                  `json:"lastReadError,omitempty"`
	LastReadErrorAt   time.Time               `json:"lastReadErrorAt,omitzero"`
	StopCause         string                  `json:"stopCause,omitempty"`
	RecentFailures    []VPNGatewayFlowFailure `json:"recentFailures,omitempty"`
}

const (
	defaultVPNReadFailureWindow = time.Minute
	maxVPNFlowFailures          = 32
)

// SetDestinationDiagnostics enables recording destinations of failed dials.
// Disabling it discards those records.
func (g *VPNGateway) SetDestinationDiagnostics(enabled bool) {
	g.destDiagnostics.Store(enabled)
	if !enabled {
		g.errMu.Lock()
		g.recentFailures = nil
		g.errMu.Unlock()
	}
}

// Stats returns counters, the last device errors, and the stop cause if any.
func (g *VPNGateway) Stats() VPNGatewayStats {
	c := &g.counters
	s := VPNGatewayStats{
		Serving: g.serving.Load(), ActiveFlows: c.active.Load(),
		TCPFlows: c.tcpFlows.Load(), UDPFlows: c.udpFlows.Load(), DNSFlows: c.dnsFlows.Load(),
		DialFailures: c.dialFailures.Load(), RejectedFlows: c.rejected.Load(), LimitDrops: c.limitDrops.Load(),
		PacketsFromDevice: c.packetsIn.Load(), PacketsToDevice: c.packetsOut.Load(),
		WriteErrors: c.writeErrors.Load(), ReadErrors: c.readErrors.Load(),
	}
	g.errMu.Lock()
	s.LastWriteError, s.LastWriteErrorAt = g.lastWrite.err, g.lastWrite.at
	s.LastReadError, s.LastReadErrorAt = g.lastRead.err, g.lastRead.at
	s.RecentFailures = append([]VPNGatewayFlowFailure(nil), g.recentFailures...)
	g.errMu.Unlock()
	if g.ctx.Err() != nil {
		s.StopCause = context.Cause(g.ctx).Error()
	}
	return s
}

func (g *VPNGateway) recordDeviceError(dst *timedError, counter *atomic.Uint64, err error) {
	counter.Add(1)
	g.errMu.Lock()
	*dst = timedError{err.Error(), time.Now()}
	g.errMu.Unlock()
}

// errGatewayClosed is the cause when the owner closes the gateway.
var errGatewayClosed = errors.New("VPN gateway closed")

// deviceClosed reports whether err from dev means it can never work again.
func deviceClosed(dev tun.Device, err error) bool {
	if d, ok := dev.(VPNGatewayDevice); ok {
		select {
		case <-d.Done():
			return true
		default:
			return false
		}
	}
	return errors.Is(err, os.ErrClosed) || errors.Is(err, io.EOF)
}

// NewVPNGateway creates a bounded, userspace-only VPN proxy. Caller must close
// the device before Wait, to unblock its Read. Only TCP/UDP are forwarded.
func NewVPNGateway(ctx context.Context, n *ProfileNetwork) (*VPNGateway, error) {
	if n == nil {
		return nil, errors.New("missing profile network")
	}
	ctx, cancel := context.WithCancelCause(ctx)
	g := &VPNGateway{ctx: ctx, cancel: cancel, network: n, slots: make(chan struct{}, 256), dnsSlots: make(chan struct{}, 64), flows: make(map[*vpnFlow]struct{}), readFailureWindow: defaultVPNReadFailureWindow}
	g.stack = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	g.link = channel.New(256, 1280, "")
	if err := g.stack.CreateNIC(1, g.link); err != nil {
		cancel(errGatewayClosed)
		g.stack.Close()
		return nil, errors.New(err.String())
	}
	g.stack.SetPromiscuousMode(1, true)
	g.stack.SetSpoofing(1, true)
	g.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	tf := tcp.NewForwarder(g.stack, 0, 128, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		slots := g.slots
		if isVPNDNS(id) {
			slots = g.dnsSlots
		}
		select {
		case slots <- struct{}{}:
		default:
			g.counters.limitDrops.Add(1)
			r.Complete(true)
			return
		}
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		r.Complete(err != nil)
		if err != nil {
			<-slots
			return
		}
		c := gonet.NewTCPConn(&wq, ep)
		g.wg.Go(func() { defer func() { <-slots }(); g.forward(c, id, "tcp") })
	})
	uf := udp.NewForwarder(g.stack, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		select {
		case g.slots <- struct{}{}:
		default:
			g.counters.limitDrops.Add(1)
			return true
		}
		var wq waiter.Queue
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			<-g.slots
			return true
		}
		c := gonet.NewUDPConn(&wq, ep)
		g.wg.Go(func() { defer func() { <-g.slots }(); g.forward(c, id, "udp") })
		return true
	})
	g.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	g.stack.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	if err := g.startDNSUDP(); err != nil {
		g.Close()
		return nil, err
	}
	g.wg.Go(func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-g.ctx.Done():
				return
			case <-ticker.C:
				badPrimary := g.network.validateVPN() != nil
				g.flowsMu.Lock()
				for f := range g.flows {
					if badPrimary || (f.member != nil && !f.member.running()) {
						f.cancel()
					}
				}
				g.flowsMu.Unlock()
			}
		}
	})
	return g, nil
}

// Serve runs until the context is canceled or the device fails terminally,
// returning the original cause. The caller closes the device on VPN
// revocation; cancellation immediately closes all active proxy flows.
func (g *VPNGateway) Serve(dev tun.Device) error {
	g.serving.Store(true)
	defer g.serving.Store(false)
	if d, ok := dev.(VPNGatewayDevice); ok {
		g.wg.Go(func() {
			select {
			case <-d.Done():
				g.cancel(fmt.Errorf("VPN device closed: %w", os.ErrClosed))
			case <-g.ctx.Done():
			}
		})
	}
	// Nothing else consumes this device's events, and a replaceable device may
	// block forwarding them. Drain them; the gateway has no MTU/up state to apply.
	g.wg.Go(func() {
		for {
			select {
			case _, ok := <-dev.Events():
				if !ok {
					return
				}
			case <-g.ctx.Done():
				return
			}
		}
	})
	g.wg.Go(func() {
		for {
			p := g.link.ReadContext(g.ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			n, err := dev.Write([][]byte{v.AsSlice()}, 0)
			// Native Linux/Android TUNs return bytes; other devices return
			// packets. Zero means this packet was not accepted in either case.
			if err == nil && n == 0 {
				err = io.ErrShortWrite
			}
			v.Release()
			p.DecRef()
			if err == nil {
				g.counters.packetsOut.Add(1)
				continue
			}
			if deviceClosed(dev, err) {
				g.cancel(fmt.Errorf("VPN device write: %w", err))
				return
			}
			// A packet written during interface replacement is lost; transports
			// retransmit. Keep the cause for diagnostics.
			g.recordDeviceError(&g.lastWrite, &g.counters.writeErrors, err)
		}
	})
	slab := make([]byte, (65536+2*tun.ReadPacketSpacing)*dev.BatchSize())
	packets := make([]tun.ReadPacket, dev.BatchSize())
	var failingSince time.Time
	backoff := 10 * time.Millisecond
	for {
		n, err := dev.Read(slab, packets)
		if g.ctx.Err() != nil {
			return context.Cause(g.ctx)
		}
		if err != nil {
			if deviceClosed(dev, err) {
				err = fmt.Errorf("VPN device read: %w", err)
				g.cancel(err)
				return err
			}
			g.recordDeviceError(&g.lastRead, &g.counters.readErrors, err)
			now := time.Now()
			if failingSince.IsZero() {
				failingSince = now
			} else if now.Sub(failingSince) > g.readFailureWindow {
				err = fmt.Errorf("VPN device reads failed for %v: %w", g.readFailureWindow, err)
				g.cancel(err)
				return err
			}
			select {
			case <-time.After(backoff):
			case <-g.ctx.Done():
				return context.Cause(g.ctx)
			}
			backoff = min(2*backoff, time.Second)
			continue
		}
		failingSince, backoff = time.Time{}, 10*time.Millisecond
		for _, p := range packets[:n] {
			data := slab[p.Offset : p.Offset+p.Size]
			if len(data) == 0 {
				continue
			}
			proto := ipv4.ProtocolNumber
			if data[0]>>4 == 6 {
				proto = ipv6.ProtocolNumber
			} else if data[0]>>4 != 4 {
				continue
			}
			g.counters.packetsIn.Add(1)
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), data...))})
			g.link.InjectInbound(proto, pkt)
			pkt.DecRef()
		}
	}
}

// Close cancels flows and releases stack resources. Close the device first.
func (g *VPNGateway) Close() {
	g.cancel(errGatewayClosed)
	g.stack.Close()
	g.link.Close()
	g.wg.Wait()
	g.stack.Wait()
}

func (g *VPNGateway) forward(c net.Conn, id stack.TransportEndpointID, proto string) {
	defer c.Close()
	if err := g.network.validateVPN(); err != nil {
		g.counters.rejected.Add(1)
		return
	}
	g.counters.active.Add(1)
	defer g.counters.active.Add(-1)
	flowCtx, cancelFlow := context.WithCancel(g.ctx)
	defer cancelFlow()
	f := &vpnFlow{cancel: cancelFlow}
	g.flowsMu.Lock()
	g.flows[f] = struct{}{}
	g.flowsMu.Unlock()
	defer func() { g.flowsMu.Lock(); delete(g.flows, f); g.flowsMu.Unlock() }()
	stop := context.AfterFunc(flowCtx, func() { c.Close() })
	defer stop()
	addr, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	dst := netip.AddrPortFrom(addr.Unmap(), id.LocalPort)
	if proto == "tcp" && isVPNDNS(id) {
		g.counters.dnsFlows.Add(1)
		g.dnsTCP(flowCtx, c)
		return
	}
	if proto == "tcp" {
		g.counters.tcpFlows.Add(1)
	} else {
		g.counters.udpFlows.Add(1)
	}
	ctx, cancel := context.WithTimeout(flowCtx, 15*time.Second)
	out, err := g.network.dial(ctx, proto, dst.String(), func(m *networkMember) {
		g.flowsMu.Lock()
		f.member = m
		g.flowsMu.Unlock()
	})
	cancel()
	if err != nil {
		g.counters.dialFailures.Add(1)
		if g.destDiagnostics.Load() {
			g.errMu.Lock()
			g.recentFailures = append(g.recentFailures, VPNGatewayFlowFailure{time.Now(), proto, dst.String(), err.Error()})
			if len(g.recentFailures) > maxVPNFlowFailures {
				g.recentFailures = g.recentFailures[len(g.recentFailures)-maxVPNFlowFailures:]
			}
			g.errMu.Unlock()
		}
		return
	}
	defer out.Close()
	stopOut := context.AfterFunc(flowCtx, func() { out.Close() })
	defer stopOut()
	if proto == "udp" {
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 65535)
			for {
				out.SetReadDeadline(time.Now().Add(60 * time.Second))
				n, e := out.Read(buf)
				if e != nil {
					return
				}
				if _, e = c.Write(buf[:n]); e != nil {
					return
				}
			}
		}()
		defer func() { out.Close(); <-done }()
		buf := make([]byte, 65535)
		for {
			c.SetReadDeadline(time.Now().Add(60 * time.Second))
			n, e := c.Read(buf)
			if e != nil {
				return
			}
			if _, e = out.Write(buf[:n]); e != nil {
				return
			}
		}
	}
	proxyVPNGatewayTCP(c, out)
}

func proxyVPNGatewayTCP(a, b net.Conn) {
	copyTo := func(dst, src net.Conn) {
		if _, err := io.Copy(dst, src); err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
				return
			}
		}
		// Errors or connections without half-close must unblock the
		// opposite copy. Normal FIN lets it drain until its own FIN.
		dst.Close()
		src.Close()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyTo(a, b)
	}()
	copyTo(b, a)
	<-done
}

var vpnDNSAddress = tcpip.AddrFrom4([4]byte{100, 100, 100, 100})

func isVPNDNS(id stack.TransportEndpointID) bool {
	return id.LocalPort == 53 && id.LocalAddress == vpnDNSAddress
}

// A shared UDP listener releases the query budget as soon as each datagram
// completes. Multiple outstanding queries from one client socket are valid.
func (g *VPNGateway) startDNSUDP() error {
	err := g.stack.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber, AddressWithPrefix: vpnDNSAddress.WithPrefix(),
	}, stack.AddressProperties{})
	if err != nil {
		return errors.New(err.String())
	}
	addr := tcpip.FullAddress{NIC: 1, Addr: vpnDNSAddress, Port: 53}
	c, listenErr := gonet.DialUDP(g.stack, &addr, nil, ipv4.ProtocolNumber)
	if listenErr != nil {
		return listenErr
	}
	stop := context.AfterFunc(g.ctx, func() { c.Close() })
	g.wg.Go(func() {
		defer stop()
		defer c.Close()
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			select {
			case g.dnsSlots <- struct{}{}:
			default:
				g.counters.limitDrops.Add(1)
				continue
			}
			q := append([]byte(nil), buf[:n]...)
			g.wg.Go(func() {
				defer func() { <-g.dnsSlots }()
				g.counters.dnsFlows.Add(1)
				g.counters.active.Add(1)
				defer g.counters.active.Add(-1)
				if reply := g.network.VPNDNSQuery(g.ctx, q); len(reply) != 0 {
					c.WriteTo(reply, from)
				}
			})
		}
	})
	return nil
}

func (g *VPNGateway) dnsTCP(ctx context.Context, c net.Conn) {
	buf := make([]byte, 65535)
	for {
		c.SetReadDeadline(time.Now().Add(15 * time.Second))
		var sz [2]byte
		if _, err := io.ReadFull(c, sz[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(sz[:]))
		if _, err := io.ReadFull(c, buf[:n]); err != nil {
			return
		}
		reply := g.network.VPNDNSQuery(ctx, buf[:n])
		if len(reply) == 0 || len(reply) > 65535 {
			return
		}
		c.SetWriteDeadline(time.Now().Add(3 * time.Second))
		binary.BigEndian.PutUint16(sz[:], uint16(len(reply)))
		if _, err := c.Write(sz[:]); err != nil {
			return
		}
		if _, err := c.Write(reply); err != nil {
			return
		}
	}
}

// VPNDNSQuery preserves DNS ownership and removes addresses which would route
// through another identity. Failure returns SERVFAIL without resolver fallback.
func (p *ProfileNetwork) VPNDNSQuery(ctx context.Context, bs []byte) []byte {
	var q dnsmessage.Message
	if q.Unpack(bs) != nil {
		p.dnsStats.malformed.Add(1)
		return nil
	}
	p.dnsStats.queries.Add(1)
	failure := func() []byte {
		p.dnsStats.failures.Add(1)
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired, RCode: dnsmessage.RCodeServerFailure}, Questions: q.Questions}
		b, _ := m.Pack()
		return b
	}
	if p.validateVPN() != nil {
		return failure()
	}
	if q.Response || q.OpCode != 0 || len(q.Questions) != 1 || q.Questions[0].Class != dnsmessage.ClassINET {
		return failure()
	}
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	n, err := p.source()
	if err != nil {
		return failure()
	}
	name, err := dnsname.ToFQDN(strings.ToLower(q.Questions[0].Name.String()))
	if err != nil {
		return failure()
	}
	owner, err := networkDNSOwner(name, n.policies())
	if err != nil {
		return failure()
	}
	reply, upstream, err := n.queryDNSWithResolvers(ctx, owner, name, q.Questions[0].Type)
	if err != nil {
		return failure()
	}
	var a dnsmessage.Message
	if a.Unpack(reply) != nil {
		return failure()
	}
	// Peer API DNS can cause app connectors to install new routes.
	// Treat this resolution differently from an ordinary public answer.
	viaConnector := false
	for _, rr := range upstream {
		if rr != nil && strings.HasPrefix(rr.Addr, "http://") {
			viaConnector = true
			break
		}
	}
	preferred := n.preferred.Load()
	if viaConnector {
		waitForConnectorAnswers(ctx, n, owner, a.Answers)
	}
	keep := a.Answers[:0]
	pending := false
	keptAddress := false
	for _, rr := range a.Answers {
		if _, unknown := rr.Body.(*dnsmessage.UnknownResource); unknown {
			continue
		}
		if ip := dnsAnswerIP(rr); ip.IsValid() {
			route := n.IPRoute(ip)
			missing := len(route.Candidates) == 0
			connectorPending := viaConnector && (missing || route.Selected.Member != owner)
			if connectorPending || (len(route.Candidates) > 1 && route.Selected.Member != owner) ||
				(missing && (tsaddr.IsTailscaleIP(ip) || (owner != 0 && (ip.IsPrivate() || !ip.IsGlobalUnicast())))) {
				p.dnsStats.suppressed.Add(1)
				pending = pending || connectorPending
				continue
			}
			keptAddress = true
		}
		keep = append(keep, rr)
	}
	if !keptAddress && pending {
		// Let the client retry after route installation without caching NODATA.
		return failure()
	}
	a.Answers = keep
	a.Additionals = nil
	a.AuthenticData = false
	a.ID = q.ID
	a.Questions = q.Questions
	reply, err = a.Pack()
	current, ownershipErr := networkDNSOwner(name, n.policies())
	if err != nil || ownershipErr != nil || current != owner || !n.members[owner].running() ||
		preferred != n.preferred.Load() || n != p.network.Load() || p.ctx.Err() != nil || p.validateVPN() != nil {
		return failure()
	}
	return reply
}

func dnsAnswerIP(rr dnsmessage.Resource) netip.Addr {
	switch b := rr.Body.(type) {
	case *dnsmessage.AResource:
		return netip.AddrFrom4(b.A)
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(b.AAAA).Unmap()
	default:
		return netip.Addr{}
	}
}

// Allow asynchronous route discovery a single bounded window for the whole
// answer. Ordinary split DNS and public DNS answers never wait here.
func waitForConnectorAnswers(ctx context.Context, n *Network, owner int, answers []dnsmessage.Resource) {
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for n.members[owner].running() {
		pending := false
		for _, rr := range answers {
			if ip := dnsAnswerIP(rr); ip.IsValid() {
				route := n.IPRoute(ip)
				pending = len(route.Candidates) == 0
				if pending {
					break
				}
			}
		}
		if !pending {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// VPNRoutes returns accepted non-default routes from every attached identity.
// Offline claims are retained by Network, so they cannot fall through to the
// underlying network. Unsupported exit-node/advertising modes fail closed.
func (p *ProfileNetwork) VPNRoutes() ([]netip.Prefix, error) {
	n, err := p.source()
	if err != nil {
		return nil, err
	}
	var routes []netip.Prefix
	if err := p.validateVPN(); err != nil {
		return nil, err
	}
	n.Overlaps()
	for _, m := range n.members {
		m.mu.Lock()
		for _, r := range m.routes {
			if r.Bits() > 0 {
				routes = append(routes, r)
			}
		}
		m.mu.Unlock()
	}
	return routes, nil
}

func (p *ProfileNetwork) validateVPN() error {
	n, err := p.source()
	if err != nil {
		return err
	}
	primary := n.members[0].server
	if primary.lb.State() != ipn.Running {
		return errors.New("primary profile is not running")
	}
	return vpnPrefsError(primary)
}

func vpnPrefsError(s *Server) error {
	if err := vpnUnsupportedPrefs(s.lb.Prefs()); err != nil {
		return err
	}
	for _, addr := range VPNLocalAddresses() {
		if route, ok := s.lb.PeerForIP(addr.Addr()); ok && route.Route.Bits() > 0 {
			return errors.New("accepted route overlaps a VPN gateway interface address")
		}
	}
	return nil
}

// ValidateAppProfilePrefs checks whether a saved account supports the composed
// userspace VPN. Apps use it before interrupting a working connection to switch
// accounts. The live gateway repeats the check when forwarding.
func ValidateAppProfilePrefs(prefs ipn.PrefsView) error {
	return vpnUnsupportedPrefs(prefs)
}

func vpnUnsupportedPrefs(prefs ipn.PrefsView) error {
	if !prefs.Valid() {
		return errors.New("VPN profile preferences are unavailable")
	}
	if prefs.ExitNodeID() != "" || prefs.ExitNodeIP().IsValid() || prefs.AdvertiseRoutes().Len() != 0 || prefs.AppConnector().Advertise || !prefs.CorpDNS() {
		return errors.New("VPN composition requires DNS enabled, no exit node or advertised routes")
	}
	return nil
}

// NotifyNetworkChange wakes every identity's interface monitor after the app
// publishes a physical network change. Android has no native interface event
// source for these engines; their fallback poll can otherwise take ten minutes.
// Each engine then updates its routes, rebinds and runs discovery as necessary.
// It reports whether the borrowed primary was notified; callers must handle
// the primary themselves if teardown already released it.
func (p *ProfileNetwork) NotifyNetworkChange() bool {
	primaryNotified := false
	for i, s := range p.transportServers() {
		if s.shutdownCtx.Err() == nil {
			s.sys.NetMon.Get().InjectEvent()
			primaryNotified = primaryNotified || i == 0
		}
	}
	return primaryNotified
}

// transportServers snapshots live engines, including pending interactive logins.
// Never invoke backend or monitor methods while holding the membership lock.
func (p *ProfileNetwork) transportServers() []*Server {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return nil
	}
	servers := []*Server{p.primary}
	for _, child := range p.children {
		servers = append(servers, child.server)
	}
	for id, attempt := range p.pending {
		if attempt.child != nil && p.children[id] == nil {
			servers = append(servers, attempt.child.server)
		}
	}
	return servers
}

// Rebind refreshes protected transport sockets for every attached identity after
// Android installs a VPN service or replaces a network on the same interface.
// It reports whether the borrowed primary was rebound.
func (p *ProfileNetwork) Rebind() bool {
	primaryRebound := false
	for i, s := range p.transportServers() {
		if s.shutdownCtx.Err() == nil {
			s.lb.DebugRebind()
			// Rebind resets endpoint paths but does not start discovery.
			s.lb.DebugReSTUN()
			primaryRebound = primaryRebound || i == 0
		}
	}
	return primaryRebound
}

// VPNSearchDomains returns control-discovered search domains in primary-first
// order. Android applies one global list; DNS ownership still uses suffixes.
func (p *ProfileNetwork) VPNSearchDomains() []dnsname.FQDN {
	n, err := p.source()
	if err != nil {
		return nil
	}
	var out []dnsname.FQDN
	seen := map[dnsname.FQDN]bool{}
	for _, policy := range n.policies() {
		for _, d := range policy.search {
			if !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	return out
}

// VPNLocalAddresses are transport-only interface addresses, never Tailscale
// identity addresses. Claims overlapping them make composition unsupported.
func VPNLocalAddresses() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("192.0.0.8/32"), netip.MustParsePrefix("fd00:7a11:5ca1:e000::1/128")}
}

type vpnDNSCounters struct {
	queries, failures, suppressed, malformed atomic.Uint64
}

// VPNDNSStats counts VPN DNS queries without recording names or answers.
type VPNDNSStats struct {
	Queries uint64 `json:"queries"`
	// Failures are SERVFAIL replies: unsupported mode, unowned or failed lookups.
	Failures uint64 `json:"failures"`
	// SuppressedAnswers are addresses removed because they would route to
	// another identity under the current preference.
	SuppressedAnswers uint64 `json:"suppressedAnswers"`
	Malformed         uint64 `json:"malformed"`
}

// VPNDNSStats returns counters for [ProfileNetwork.VPNDNSQuery].
func (p *ProfileNetwork) VPNDNSStats() VPNDNSStats {
	return VPNDNSStats{p.dnsStats.queries.Load(), p.dnsStats.failures.Load(), p.dnsStats.suppressed.Load(), p.dnsStats.malformed.Load()}
}
