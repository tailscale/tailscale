// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"context"
	"errors"
	"net/netip"

	"tailscale.com/envknob"
	"tailscale.com/net/flowtrack"
	"tailscale.com/net/packet"
	"tailscale.com/net/packet/checksum"
	"tailscale.com/net/tstun"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

var (
	ErrUnmappedMagicIP = errors.New("unmapped magic IP")

	// ErrTransitIPNotRoutable is returned when a Magic IP is mapped to a
	// Transit IP, but that Transit IP has not yet been registered with its
	// connector and installed in WireGuard, so packets sent to it would be dropped.
	ErrTransitIPNotRoutable = errors.New("transit IP not yet routable")

	ErrUnmappedSrcAndTransitIP = errors.New("unmapped src and transit IP")

	// ErrGrantDenied is returned when a peer has a mapping for the Transit IP
	// it addressed, but the grant it holds for that app does not permit the
	// packet's protocol and destination port.
	ErrGrantDenied = errors.New("app grant does not permit this traffic")
)

// Conn25Datapath is the interface for the surface of [*Conn25] that the datapath
// handler needs. It provides methods for address mapping to help the datapath handler
// implement DNAT/SNAT, and flow lifecycle handlers so that *Conn25 can keep address
// assignments active for active flows.
//
// [*Conn25] is the only production implementation; the interface exists to let
// datapath tests substitute a lightweight fake.
type Conn25Datapath interface {
	// ConnectorRealIPForTransitIPConnection returns a real destination IP for p, a
	// packet from a peer to a Transit IP on a connector. If the Transit IP is within
	// a configured Transit IP range for an app on the connector, but not mapped to
	// the client that sent p, implementations should return
	// [ErrUnmappedSrcAndTransitIP]. If it is mapped, but the grant the client holds
	// for the app does not permit p, implementations should return [ErrGrantDenied].
	// If the Transit IP is not within a configured
	// Transit IP range, i.e. it is not actually a Transit IP, implementations should return
	// a nil error, and a zero-value [netip.Addr] to indicate this is potentially valid,
	// non-app-connector traffic.
	//
	// It is called only for packets the datapath has no flow installed for, so implementations
	// enforcing a grant enforce it once per flow rather than once per packet.
	ConnectorRealIPForTransitIPConnection(p *packet.Parsed) (netip.Addr, error)

	// ClientPrepareNewFlowForMagicIP is called before a client-side flow to
	// magicIP is installed in the client flow table. It reports whether it
	// counted the flow against an address assignment, and if so returns the
	// reference that names the Transit IP to forward that flow to and keeps
	// that address from being reclaimed.
	//
	// When ok is true, the caller must call Release on the reference exactly
	// once: when the flow is removed, or right away if it ends up installing no
	// flow at all. Implementations must count nothing and return ok false and
	// the zero [ClientFlowRef] otherwise, including whenever they return a
	// non-nil error, since the caller does not release on those paths.
	//
	// If magicIP is within a configured Magic IP range for an app on the client,
	// but not mapped to an active Transit IP, implementations should return
	// [ErrUnmappedMagicIP]. If it is mapped to a Transit IP, but that Transit IP
	// is not yet usable because WireGuard has not been told to route it to the
	// connector, implementations should return [ErrTransitIPNotRoutable]. If
	// magicIP is not within a configured Magic IP range, i.e. it is not actually
	// a Magic IP, implementations should report ok false with a nil error to
	// indicate this potentially valid, non-app-connector traffic.
	ClientPrepareNewFlowForMagicIP(magicIP netip.Addr) (ref ClientFlowRef, ok bool, err error)
}

// datapathHandler handles packets from the datapath,
// performing appropriate NAT operations to support Connectors 2025.
// It maintains [FlowTable] caches for fast lookups of established flows.
//
// When hooked into the main datapath filter chain in [tstun], the datapathHandler
// will see every packet on the node, regardless of whether it is relevant to
// app connector operations. In the common case of non-connector traffic, it
// passes the packet through unmodified.
//
// It classifies each packet based on the presence of special Magic IPs or
// Transit IPs, and determines whether the packet is flowing through a "client"
// (the node with the application that starts the connection), or a "connector"
// (the node that connects to the internet-hosted destination). On the client,
// outbound connections are DNATed from Magic IP to Transit IP, and return
// traffic is SNATed from Transit IP to Magic IP. On the connector, outbound
// connections are DNATed from Transit IP to real IP, and return traffic is
// SNATed from real IP to Transit IP.
//
// There are two exposed methods, one for handling packets from the tun device,
// and one for handling packets from WireGuard, but through the use of flow tables,
// we can handle four cases: client outbound, client return, connector outbound,
// connector return. The first packet goes through [Conn25Datapath], which is where
// Connectors 2025 authoritative state is stored. For valid packets relevant to connectors,
// a bidirectional flow entry is installed, so that subsequent packets (and all return traffic)
// hit that cache. Only outbound (towards internet) packets create new flows; return (from internet)
// packets either match a cached entry or pass through.
//
// We check the cache before [Conn25Datapath] both for performance, and so that existing flows
// stay alive even if address mappings change mid-flow.
type datapathHandler struct {
	conn25 Conn25Datapath

	// Flow caches. One for the client, and one for the connector.
	clientFlowTable    *FlowTable
	connectorFlowTable *FlowTable

	logf         logger.Logf
	debugLogging bool
}

const (
	maxClientFlows    = 10_000
	maxConnectorFlows = 100_000
)

func newDatapathHandler(conn25 Conn25Datapath, logf logger.Logf) *datapathHandler {
	return &datapathHandler{
		conn25:             conn25,
		clientFlowTable:    NewFlowTable(maxClientFlows),
		connectorFlowTable: NewFlowTable(maxConnectorFlows),
		logf:               logf,
		debugLogging:       envknob.Bool("TS_CONN25_DATAPATH_DEBUG"),
	}
}

// StartFlowExpirySweepers starts the sweepers that remove expired flows
// for both the client and connector flow tables. Each sweeper runs in
// its own new goroutine.
func (dh *datapathHandler) StartFlowExpirySweepers(ctx context.Context) {
	go dh.clientFlowTable.StartExpiredSweeper(ctx)
	go dh.connectorFlowTable.StartExpiredSweeper(ctx)
}

// isSupportedProtocol reports whether the datapath can map proto between a
// transit IP and a destination. Anything else it passes through untouched, so
// [connector.ingressAllow] refuses it rather than admitting a packet nothing
// downstream will act on.
func isSupportedProtocol(proto ipproto.Proto) bool {
	return proto == ipproto.TCP || proto == ipproto.UDP || proto == ipproto.ICMPv4 || proto == ipproto.ICMPv6
}

// HandlePacketFromWireGuard inspects packets coming from WireGuard, and performs
// appropriate DNAT or SNAT actions for Connectors 2025. Returning [filter.Accept] signals
// that the packet should pass through subsequent stages of the datapath pipeline.
// Returning [filter.Drop] signals the packet should be dropped. This method handles all
// packets coming from WireGuard, on both connectors, and clients of connectors.
func (dh *datapathHandler) HandlePacketFromWireGuard(p *packet.Parsed, tun *tstun.Wrapper) filter.Response {
	if !isSupportedProtocol(p.IPProto) {
		return filter.Accept
	}

	// Check if this is an existing (return) flow on a client.
	// If found, perform the action for the existing client flow and return.
	action, ok := dh.clientFlowTable.LookupFromWireGuard(flowtrack.MakeTuple(p.IPProto, p.Src, p.Dst))
	if ok {
		action(p)
		return filter.Accept
	}

	// Check if this is an existing connector outbound flow.
	// If found, perform the action for the existing connector outbound flow and return.
	action, ok = dh.connectorFlowTable.LookupFromWireGuard(flowtrack.MakeTuple(p.IPProto, p.Src, p.Dst))
	if ok {
		action(p)
		return filter.Accept
	}

	// The flow was not found in either flow table. Since the packet came in
	// from WireGuard, it can only be a new flow on the connector,
	// other (non-app-connector) traffic, or broken app-connector traffic
	// that needs to be re-established by a new outbound packet.
	transitIP := p.Dst.Addr()
	realIP, err := dh.conn25.ConnectorRealIPForTransitIPConnection(p)
	if err != nil {
		if errors.Is(err, ErrGrantDenied) {
			// The peer's grant for the app does not permit this protocol and
			// port, so tell it the packet was dropped by policy.
			dh.rejectFlow(p, tun, packet.RejectedDueToACLs)
			return filter.Drop
		}
		if errors.Is(err, ErrUnmappedSrcAndTransitIP) {
			dh.rejectFlow(p, tun, packet.RejectedDueToUnknownAppConnectorTransitIP)
			return filter.Drop
		}
		dh.debugLogf("error mapping src and transit IP, passing packet unmodified: %v", err)
		return filter.Accept
	}

	// If this is normal non-app-connector traffic, forward it along unmodified.
	if !realIP.IsValid() {
		return filter.Accept
	}

	// This is a new outbound flow on a connector. Install a DNAT TransitIP-to-RealIP action
	// for the outgoing direction, and an SNAT RealIP-to-TransitIP action for the
	// return direction.
	outgoing := TupleAndAction{
		Tuple:  flowtrack.MakeTuple(p.IPProto, p.Src, p.Dst),
		Action: dh.dnatAction(realIP),
	}
	incoming := TupleAndAction{
		Tuple:  flowtrack.MakeTuple(p.IPProto, netip.AddrPortFrom(realIP, p.Dst.Port()), p.Src),
		Action: dh.snatAction(transitIP),
	}
	dh.connectorFlowTable.NewFlow(FlowData{
		FromTun: incoming,
		FromWG:  outgoing,
	})
	outgoing.Action(p)
	return filter.Accept
}

// rejectFlow tells the sender of p, via TSMP, that we dropped it, and why. Their
// host networking stack can translate the rejection into ICMP or whatnot as
// required, and notably their GUI or tailscale CLI can show them a rejection
// history with reasons.
func (dh *datapathHandler) rejectFlow(p *packet.Parsed, tun *tstun.Wrapper, reason packet.TailscaleRejectReason) {
	rj := packet.TailscaleRejectedHeader{
		IPSrc:  p.Dst.Addr(),
		IPDst:  p.Src.Addr(),
		Src:    p.Src,
		Dst:    p.Dst,
		Proto:  p.IPProto,
		Reason: reason,
	}
	// Queue-full drops are expected under saturation and are already
	// counted in the outbound usermetric; only log the rest.
	// (On platforms that define it, the error also matches
	// syscall.ENOBUFS; tstun.ErrInjectionQueueFull is the portable
	// form for code that builds where that errno is absent.)
	if err := tun.TryInjectOutbound(packet.Generate(rj, nil)); err != nil &&
		!errors.Is(err, tstun.ErrClosed) && !errors.Is(err, tstun.ErrInjectionQueueFull) {
		dh.debugLogf("error sending TSMP flow rejection packet (%v): %v", reason, err)
	}
}

// HandlePacketFromTunDevice inspects packets coming from the tun device, and performs
// appropriate DNAT or SNAT actions for Connectors 2025. Returning [filter.Accept] signals
// that the packet should pass through subsequent stages of the datapath pipeline.
// Returning [filter.Drop] signals the packet should be dropped. This method handles all
// packets coming from the tun device, on both connectors, and clients of connectors.
func (dh *datapathHandler) HandlePacketFromTunDevice(p *packet.Parsed, tun *tstun.Wrapper) filter.Response {
	if !isSupportedProtocol(p.IPProto) {
		return filter.Accept
	}

	// Check if this is an existing client outbound flow.
	// If found, perform the action for the existing client flow and return.
	action, ok := dh.clientFlowTable.LookupFromTunDevice(flowtrack.MakeTuple(p.IPProto, p.Src, p.Dst))
	if ok {
		action(p)
		return filter.Accept
	}

	// Check if this is an existing connector return flow.
	// If found, perform the action for the existing connector return flow and return.
	action, ok = dh.connectorFlowTable.LookupFromTunDevice(flowtrack.MakeTuple(p.IPProto, p.Src, p.Dst))
	if ok {
		action(p)
		return filter.Accept
	}

	// The flow was not found in either flow table. Since the packet came in on the
	// tun device, it can only be a new client flow, other (non-app-connector) traffic,
	// or broken return app-connector traffic on a connector, which needs to be re-established
	// with a new outbound packet.
	//
	// Resolve the Magic IP and notify Conn25 that a flow for it is being
	// established, before installing that flow in the flow table. Resolving and
	// counting together keeps the assignment from expiring out from under the
	// flow in between, and guarantees that ClientPrepareNewFlowForMagicIP for
	// this flow precedes the cleanup that fires when it is removed.
	magicIP := p.Dst.Addr()
	ref, ok, err := dh.conn25.ClientPrepareNewFlowForMagicIP(magicIP)
	if err != nil {
		// No reference to release: an error means nothing was counted.
		switch {
		case errors.Is(err, ErrUnmappedMagicIP):
			// There's no mapping, so tell the local application the host is
			// unreachable so it can recover quickly instead of blackholing.
			dh.sendICMPHostUnreachable(p, tun)
			return filter.Drop
		case errors.Is(err, ErrTransitIPNotRoutable):
			// There is a mapping, but it can't carry traffic yet. Drop the
			// packet silently: the registration is normally still in flight,
			// and an ICMP error would make the application give up on a
			// connection that a retransmit would complete.
			return filter.Drop
		}
		dh.debugLogf("error mapping magic IP, passing packet unmodified: %v", err)
		return filter.Accept
	}
	if !ok {
		// This is normal non-app-connector traffic; forward it along
		// unmodified. No reference to release: nothing was counted.
		return filter.Accept
	}
	transitIP := ref.TransitIP()
	if !transitIP.IsValid() || transitIP.Is4() != magicIP.Is4() {
		// Defense in depth: implementations must not report ok with a Transit IP
		// that is invalid or in a different family than the Magic IP it replaces.
		dh.logf("[Unexpected] counted flow for magic IP %v has an unusable transit IP %v, dropping packet",
			magicIP, transitIP)
		ref.Release()
		dh.sendICMPHostUnreachable(p, tun)
		return filter.Drop
	}

	// This is a new outbound client flow. Install a DNAT MagicIP-to-TransitIP action
	// for the outgoing direction, and an SNAT TransitIP-to-MagicIP action for the
	// return direction.
	outgoing := TupleAndAction{
		Tuple:  flowtrack.MakeTuple(p.IPProto, p.Src, p.Dst),
		Action: dh.dnatAction(transitIP),
	}
	incoming := TupleAndAction{
		Tuple:  flowtrack.MakeTuple(p.IPProto, netip.AddrPortFrom(transitIP, p.Dst.Port()), p.Src),
		Action: dh.snatAction(magicIP),
	}

	dh.clientFlowTable.NewFlow(FlowData{
		FromTun:  outgoing,
		FromWG:   incoming,
		OnRemove: ref.Release,
	})
	outgoing.Action(p)
	return filter.Accept
}

// sendICMPHostUnreachable injects an ICMP "host unreachable" error (or its IPv6
// equivalent, "address unreachable") back to the local host in response to the
// tun-device packet p. The error is delivered inbound so the local
// application that sent p sees it, giving it the chance to recover.
func (dh *datapathHandler) sendICMPHostUnreachable(p *packet.Parsed, tun *tstun.Wrapper) {
	// The error appears to come from the unreachable Magic IP, addressed back to
	// the sender, and embeds data from the invoking packet.
	errPkt := packet.GenerateICMPHostUnreachable(p.Dst.Addr(), p.Src.Addr(), p)
	if errPkt == nil {
		return
	}
	if err := tun.InjectInboundCopy(errPkt); err != nil {
		dh.debugLogf("error injecting ICMP host unreachable packet: %v", err)
	}
}

func (dh *datapathHandler) dnatAction(to netip.Addr) PacketAction {
	return PacketAction(func(p *packet.Parsed) { checksum.UpdateDstAddr(p, to) })
}

func (dh *datapathHandler) snatAction(to netip.Addr) PacketAction {
	return PacketAction(func(p *packet.Parsed) { checksum.UpdateSrcAddr(p, to) })
}

func (dh *datapathHandler) debugLogf(msg string, args ...any) {
	if dh.debugLogging {
		dh.logf(msg, args...)
	}
}

// ClearAllActiveFlows removes all active flows from the datapath handler. This
// is useful when all active flows lose meaning; for example, when switching
// tailnets.
func (dh *datapathHandler) ClearAllActiveFlows() {
	dh.clientFlowTable.Clear()
	dh.connectorFlowTable.Clear()
}
