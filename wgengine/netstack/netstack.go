// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package netstack wires up gVisor's netstack into Tailscale.
package netstack

import (
	"bytes"
	"context"
	"errors"
	"expvar"
	"fmt"
	"math"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/tun"
	"gvisor.dev/gvisor/pkg/refs"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
	"tailscale.com/envknob"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/metrics"
	"tailscale.com/net/dns"
	"tailscale.com/net/ipset"
	"tailscale.com/net/netaddr"
	"tailscale.com/net/netx"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
	"tailscale.com/net/tstun"
	"tailscale.com/proxymap"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/types/nettype"
	"tailscale.com/types/views"
	"tailscale.com/util/clientmetric"
	"tailscale.com/util/pipetcp"
	"tailscale.com/util/set"
	"tailscale.com/util/usermetric"
	"tailscale.com/version"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/magicsock"
	"tailscale.com/wgengine/netstack/gro"
)

const debugPackets = false

// If non-zero, these override the values returned from the corresponding
// functions, below. They are accessed atomically because background
// goroutines in the gVisor TCP stack read them while test cleanup
// goroutines may be restoring them concurrently.
var (
	maxInFlightConnectionAttemptsForTest          atomic.Int32
	maxInFlightConnectionAttemptsPerClientForTest atomic.Int32
)

// maxInFlightConnectionAttempts returns the global number of in-flight
// connection attempts that we allow for a single netstack Impl. Any new
// forwarded TCP connections that are opened after the limit has been hit are
// rejected until the number of in-flight connections drops below the limit
// again.
//
// Each in-flight connection attempt is a new goroutine and an open TCP
// connection, so we want to ensure that we don't allow an unbounded number of
// connections.
func maxInFlightConnectionAttempts() int {
	if n := maxInFlightConnectionAttemptsForTest.Load(); n > 0 {
		return int(n)
	}

	if version.IsMobile() {
		return 1024 // previous global value
	}
	switch version.OS() {
	case "linux":
		// On the assumption that most subnet routers deployed in
		// production are running on Linux, we return a higher value.
		//
		// TODO(andrew-d): tune this based on the amount of system
		// memory instead of a fixed limit.
		return 8192
	default:
		// On all other platforms, return a reasonably high value that
		// most users won't hit.
		return 2048
	}
}

// maxInFlightConnectionAttemptsPerClient is the same as
// maxInFlightConnectionAttempts, but applies on a per-client basis
// (i.e. keyed by the remote Tailscale IP).
func maxInFlightConnectionAttemptsPerClient() int {
	if n := maxInFlightConnectionAttemptsPerClientForTest.Load(); n > 0 {
		return int(n)
	}

	// For now, allow each individual client at most 2/3rds of the global
	// limit. On all platforms except mobile, this won't be a visible
	// change for users since this limit was added at the same time as we
	// bumped the global limit, above.
	return maxInFlightConnectionAttempts() * 2 / 3
}

var debugNetstack = envknob.RegisterBool("TS_DEBUG_NETSTACK")

// netstackKeepaliveIdle overrides the netstack default (~2h) TCP keepalive
// idle time for forwarded connections. When a tailnet peer goes away without
// closing its connections (pod deleted, peer removed from netmap, silent
// network partition), the forwardTCP io.Copy goroutines block until keepalive
// fires. Under high-churn forwarding — many short-lived peers, or peers
// holding thousands of proxied connections that drop at once — the 2h default
// lets stuck goroutines accumulate faster than they clear. Value is a Go
// duration, e.g. "60s". See tailscale/tailscale#4522.
var netstackKeepaliveIdle = envknob.RegisterDuration("TS_NETSTACK_KEEPALIVE_IDLE")

// netstackKeepaliveInterval overrides the netstack default (75s) TCP keepalive
// probe interval for forwarded connections. Independent of
// netstackKeepaliveIdle; setting one without the other leaves the unset knob
// at the netstack default. Value is a Go duration, e.g. "15s".
var netstackKeepaliveInterval = envknob.RegisterDuration("TS_NETSTACK_KEEPALIVE_INTERVAL")

// netstackEnableRACK overrides whether netstack's TCP uses RACK-TLP loss
// detection (RFC 8985). RACK remains enabled by default; only explicitly
// setting TS_NETSTACK_ENABLE_RACK=false disables it. When false, TCP falls
// back to RFC 6675 SACK loss recovery, as netstack did from 1.82 through 1.102.
//
// Why: until go.mod has google/gvisor#15432 and google/gvisor#16081, RACK's
// loss marks do not reduce the SACK recovery pipe, and after an RTO, RACK
// starts fast recovery for the same flight with a cwnd of 5. After a burst
// loss the sender can then retransmit about two segments per RTO for seconds
// to tens of seconds (tailscale/tailscale#21946). RACK off is in turn slower
// on paths that reorder packets (tailscale/tailscale#20893), so unset keeps
// gVisor's default.
var netstackEnableRACK = envknob.RegisterOptBool("TS_NETSTACK_ENABLE_RACK")

var (
	serviceIP   = tsaddr.TailscaleServiceIP()
	serviceIPv6 = tsaddr.TailscaleServiceIPv6()
)

func init() {
	mode := envknob.String("TS_DEBUG_NETSTACK_LEAK_MODE")
	if mode == "" {
		return
	}
	var lm refs.LeakMode
	if err := lm.Set(mode); err != nil {
		panic(err)
	}
	refs.SetLeakMode(lm)
}

// Impl contains the state for the netstack implementation,
// and implements wgengine.FakeImpl to act as a userspace network
// stack when Tailscale is running in fake mode.
type Impl struct {
	// GetTCPHandlerForFlow conditionally handles an incoming TCP flow for the
	// provided (src/port, dst/port) 4-tuple.
	//
	// A nil value is equivalent to a func returning (nil, false).
	//
	// If func returns intercept=false, the default forwarding behavior (if
	// ProcessLocalIPs and/or ProcesssSubnetIPs) takes place.
	//
	// When intercept=true, the behavior depends on whether the returned handler
	// is non-nil: if nil, the connection is rejected. If non-nil, handler takes
	// over the TCP conn.
	GetTCPHandlerForFlow func(src, dst netip.AddrPort) (handler func(net.Conn), intercept bool)

	// GetUDPHandlerForFlow conditionally handles an incoming UDP flow for the
	// provided (src/port, dst/port) 4-tuple.
	//
	// A nil value is equivalent to a func returning (nil, false).
	//
	// If func returns intercept=false, the default forwarding behavior (if
	// ProcessLocalIPs and/or ProcesssSubnetIPs) takes place.
	//
	// When intercept=true, the behavior depends on whether the returned handler
	// is non-nil: if nil, the connection is rejected. If non-nil, handler takes
	// over the UDP flow.
	GetUDPHandlerForFlow func(src, dst netip.AddrPort) (handler func(nettype.ConnPacketConn), intercept bool)

	// CheckLocalTransportEndpoints, if true, causes netstack to check if gVisor
	// has a registered endpoint for incoming packets to local IPs. This is used
	// by tsnet to intercept packets for registered listeners and outbound
	// connections when ProcessLocalIPs is false (i.e., when using a TUN).
	// It can only be set before calling Start.
	// TODO(raggi): refactor the way we handle both CheckLocalTransportEndpoints
	// and the earlier netstack registrations for serve, funnel, peerAPI and so
	// on. Currently this optimizes away cost for tailscaled in TUN mode, while
	// enabling extension support when using tsnet in TUN mode. See #18423.
	CheckLocalTransportEndpoints bool

	// ProcessLocalIPs is whether netstack should handle incoming
	// traffic directed at the Node.Addresses (local IPs).
	// It can only be set before calling Start.
	ProcessLocalIPs bool

	// ProcessSubnets is whether netstack should handle incoming
	// traffic destined to non-local IPs (i.e. whether it should
	// be a subnet router).
	// It can only be set before calling Start.
	ProcessSubnets bool

	ipstack   *stack.Stack
	linkEP    *linkEndpoint
	tundev    *tstun.Wrapper
	e         wgengine.Engine
	pm        *proxymap.Mapper
	mc        *magicsock.Conn
	logf      logger.Logf
	dialer    *tsdial.Dialer
	ctx       context.Context        // alive until Close
	ctxCancel context.CancelFunc     // called on Close
	injectWG  sync.WaitGroup         // wait for the inject goroutines
	lb        *ipnlocal.LocalBackend // or nil
	dns       *dns.Manager

	// Before Start is called, there can IPv6 Neighbor Discovery from the
	// OS landing on netstack. We need to drop those packets until Start.
	ready atomic.Bool // set to true once Start has been called

	// loopbackPort, if non-nil, will enable Impl to loop back (dnat to
	// <address-family-loopback>:loopbackPort) TCP & UDP flows originally
	// destined to serviceIP{v6}:loopbackPort.
	loopbackPort *int

	peerapiPort4Atomic atomic.Uint32 // uint16 port number for IPv4 peerapi
	peerapiPort6Atomic atomic.Uint32 // uint16 port number for IPv6 peerapi

	// atomicIsLocalIPFunc holds a func that reports whether an IP
	// is a local (non-subnet) Tailscale IP address of this
	// machine. It's always a non-nil func. It's changed on netmap
	// updates.
	atomicIsLocalIPFunc syncs.AtomicValue[func(netip.Addr) bool]

	atomicIsVIPServiceIPFunc syncs.AtomicValue[func(netip.Addr) bool]

	// atomicIsDirectEgressIPFunc, if it holds a non-nil func, reports
	// whether TCP connections from this machine to an IP are proxied
	// outside the tunnel. See [Impl.SetDirectEgressIPFunc].
	atomicIsDirectEgressIPFunc syncs.AtomicValue[func(netip.Addr) bool]

	// atomicOnDirectEgressConnFunc, if it holds a non-nil func, is called
	// with the destination of each connection proxied outside the tunnel.
	atomicOnDirectEgressConnFunc syncs.AtomicValue[func(netip.AddrPort) (onClose func())]

	atomicIPVIPServiceMap syncs.AtomicValue[netmap.IPServiceMappings]
	// make this a set of strings for faster lookup
	atomicActiveVIPServices syncs.AtomicValue[set.Set[tailcfg.ServiceName]]

	// forwardDialFunc, if non-nil, is the net.Dialer.DialContext-style
	// function that is used to make outgoing connections when forwarding a
	// TCP connection to another host (e.g. in subnet router mode).
	//
	// This is currently only used in tests.
	forwardDialFunc netx.DialFunc

	// forwardInFlightPerClientDropped is a metric that tracks how many
	// in-flight TCP forward requests were dropped due to the per-client
	// limit.
	forwardInFlightPerClientDropped expvar.Int

	mu sync.Mutex
	// directEgressConns are the connections proxied outside the tunnel.
	// See [Impl.SetDirectEgressIPFunc].
	directEgressConns set.Set[*directEgressConn]
	// directEgressFlows counts, by remote address, the connections in
	// directEgressConns and those closed within directEgressLinger.
	// Packets to and from these addresses are still handled by netstack
	// after an address is no longer reported, so that both ends see the
	// connection close.
	directEgressFlows map[netip.Addr]int
	// numDirectEgressFlows is len(directEgressFlows), readable without mu.
	numDirectEgressFlows atomic.Int32
	// connsOpenBySubnetIP keeps track of number of connections open
	// for each subnet IP temporarily registered on netstack for active
	// TCP connections, so they can be unregistered when connections are
	// closed.
	connsOpenBySubnetIP map[netip.Addr]int
	// connsInFlightByClient keeps track of the number of in-flight
	// connections by the client ("Tailscale") IP. This is used to apply a
	// per-client limit on in-flight connections that's smaller than the
	// global limit, preventing a misbehaving client from starving the
	// global limit.
	connsInFlightByClient map[netip.Addr]int
	// packetsInFlight tracks whether we're already handling a packet by
	// the given endpoint ID; clients can send repeated SYN packets while
	// trying to establish a connection (and while we're dialing the
	// upstream address). If we don't deduplicate based on the endpoint,
	// each SYN retransmit results in us incrementing
	// connsInFlightByClient, and not decrementing them because the
	// underlying TCP forwarder returns 'true' to indicate that the packet
	// is handled but never actually launches our acceptTCP function.
	//
	// This mimics the 'inFlight' map in the TCP forwarder; it's
	// unfortunate that we have to track this all twice, but thankfully the
	// map only holds pending (in-flight) packets, and it's reasonably cheap.
	packetsInFlight map[stack.TransportEndpointID]struct{}
}

const nicID = 1

// maxUDPPacketSize is the maximum size of a UDP packet we copy in
// startPacketCopy when relaying UDP packets. The user can configure
// the tailscale MTU to anything up to this size so we can potentially
// have a UDP packet as big as the MTU.
const maxUDPPacketSize = tstun.MaxPacketSize

func setTCPBufSizes(ipstack *stack.Stack) error {
	// tcpip.TCP{Receive,Send}BufferSizeRangeOption is gVisor's version of
	// Linux's tcp_{r,w}mem. Application within gVisor differs as some Linux
	// features are not (yet) implemented, and socket buffer memory is not
	// controlled within gVisor, e.g. we allocate *stack.PacketBuffer's for the
	// write path within Tailscale. Therefore, we loosen our understanding of
	// the relationship between these Linux and gVisor tunables. The chosen
	// values are biased towards higher throughput on high bandwidth-delay
	// product paths, except on memory-constrained platforms.
	tcpRXBufOpt := tcpip.TCPReceiveBufferSizeRangeOption{
		// Min is unused by gVisor at the time of writing, but partially plumbed
		// for application by the TCP_WINDOW_CLAMP socket option.
		Min: tcpRXBufMinSize,
		// Default is used by gVisor at socket creation.
		Default: tcpRXBufDefSize,
		// Max is used by gVisor to cap the advertised receive window post-read.
		// (tcp_moderate_rcvbuf=true, the default).
		Max: tcpRXBufMaxSize,
	}
	tcpipErr := ipstack.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpRXBufOpt)
	if tcpipErr != nil {
		return fmt.Errorf("could not set TCP RX buf size: %v", tcpipErr)
	}
	tcpTXBufOpt := tcpip.TCPSendBufferSizeRangeOption{
		// Min in unused by gVisor at the time of writing.
		Min: tcpTXBufMinSize,
		// Default is used by gVisor at socket creation.
		Default: tcpTXBufDefSize,
		// Max is used by gVisor to cap the send window.
		Max: tcpTXBufMaxSize,
	}
	tcpipErr = ipstack.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpTXBufOpt)
	if tcpipErr != nil {
		return fmt.Errorf("could not set TCP TX buf size: %v", tcpipErr)
	}
	return nil
}

// Create creates and populates a new Impl.
func Create(logf logger.Logf, tundev *tstun.Wrapper, e wgengine.Engine, mc *magicsock.Conn, dialer *tsdial.Dialer, dns *dns.Manager, pm *proxymap.Mapper) (*Impl, error) {
	if mc == nil {
		return nil, errors.New("nil magicsock.Conn")
	}
	if tundev == nil {
		return nil, errors.New("nil tundev")
	}
	if logf == nil {
		return nil, errors.New("nil logger")
	}
	if e == nil {
		return nil, errors.New("nil Engine")
	}
	if pm == nil {
		return nil, errors.New("nil proxymap.Mapper")
	}
	if dialer == nil {
		return nil, errors.New("nil Dialer")
	}
	// construct [Impl] before [linkEndpoint], as [linkEndpoint] construction
	// requires [Impl.outboundQueueForPacket] and non-nil ip lookup funcs.
	ns := &Impl{
		logf:                  logf,
		tundev:                tundev,
		e:                     e,
		pm:                    pm,
		mc:                    mc,
		dialer:                dialer,
		connsOpenBySubnetIP:   make(map[netip.Addr]int),
		connsInFlightByClient: make(map[netip.Addr]int),
		packetsInFlight:       make(map[stack.TransportEndpointID]struct{}),
		dns:                   dns,
	}
	loopbackPort, ok := envknob.LookupInt("TS_DEBUG_NETSTACK_LOOPBACK_PORT")
	if ok && loopbackPort >= 0 && loopbackPort <= math.MaxUint16 {
		ns.loopbackPort = &loopbackPort
	}
	ns.ctx, ns.ctxCancel = context.WithCancel(context.Background())
	ns.atomicIsLocalIPFunc.Store(ipset.FalseContainsIPFunc())
	ns.atomicIsVIPServiceIPFunc.Store(ipset.FalseContainsIPFunc())
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
	}
	if runtime.GOOS == "windows" {
		// Windows monotonic clocks commonly update in 500us steps. RACK's loss
		// detection compensates for this quantization when configured with an
		// upper bound on the clock resolution, otherwise timestamp quantization
		// alone can cause spurious loss declarations and retransmissions.
		opts.ClockResolution = 500 * time.Microsecond
	}
	ns.ipstack = stack.New(opts)
	// CUBIC is the default congestion control on Linux, and is more
	// appropriate for Tailscale's high-BDP paths than reno. Netstack
	// previously suffered from an int overflow in CUBIC sender cwnd
	// arithmetic (https://github.com/google/gvisor/issues/11632), which is
	// why reno was pinned here; the CUBIC implementation has since been
	// reworked to use float arithmetic with RFC 9438 target clamping.
	cubicOpt := tcpip.CongestionControlOption("cubic")
	tcpipErr := ns.ipstack.SetTransportProtocolOption(tcp.ProtocolNumber, &cubicOpt)
	if tcpipErr != nil {
		return nil, fmt.Errorf("could not set cubic congestion control: %v", tcpipErr)
	}

	// Disable RACK by default (again), the conditions under which it performs
	// poorly are too common still. See google/gvisor#16670, #21946, #18714.
	recovery := tcpip.TCPRecovery(0)
	if rack, ok := netstackEnableRACK().Get(); ok && rack {
		recovery = tcpip.TCPRACKLossDetection
	}
	tcpipErr = ns.ipstack.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery)
	if tcpipErr != nil {
		return nil, fmt.Errorf("could not set TCP loss recovery: %v", tcpipErr)
	}

	err := setTCPBufSizes(ns.ipstack)
	if err != nil {
		return nil, err
	}
	supportedGSOKind := stack.GSONotSupported
	supportedGROKind := groNotSupported
	if runtime.GOOS == "linux" && buildfeatures.HasGRO {
		// TODO(jwhited): add Windows support https://github.com/tailscale/corp/issues/21874
		supportedGROKind = tcpGROSupported
		supportedGSOKind = stack.HostGSOSupported
	}
	ns.linkEP = newLinkEndpoint(512, uint32(tstun.DefaultTUNMTU()), "", supportedGROKind, ns.outboundQueueForPacket)
	ns.linkEP.SupportedGSOKind = supportedGSOKind
	if tcpipProblem := ns.ipstack.CreateNIC(nicID, ns.linkEP); tcpipProblem != nil {
		return nil, fmt.Errorf("could not create netstack NIC: %v", tcpipProblem)
	}
	// By default the netstack NIC will only accept packets for the IPs
	// registered to it. Since in some cases we dynamically register IPs
	// based on the packets that arrive, the NIC needs to accept all
	// incoming packets. The NIC won't receive anything it isn't meant to
	// since WireGuard will only send us packets that are meant for us.
	ns.ipstack.SetPromiscuousMode(nicID, true)
	// Add IPv4 and IPv6 default routes, so all incoming packets from the Tailscale side
	// are handled by the one fake NIC we use.
	ipv4Subnet, err := tcpip.NewSubnet(tcpip.AddrFromSlice(make([]byte, 4)), tcpip.MaskFromBytes(make([]byte, 4)))
	if err != nil {
		return nil, fmt.Errorf("could not create IPv4 subnet: %v", err)
	}
	ipv6Subnet, err := tcpip.NewSubnet(tcpip.AddrFromSlice(make([]byte, 16)), tcpip.MaskFromBytes(make([]byte, 16)))
	if err != nil {
		return nil, fmt.Errorf("could not create IPv6 subnet: %v", err)
	}
	ns.ipstack.SetRouteTable([]tcpip.Route{
		{
			Destination: ipv4Subnet,
			NIC:         nicID,
		},
		{
			Destination: ipv6Subnet,
			NIC:         nicID,
		},
	})
	ns.tundev.PostFilterPacketInboundFromWireGuard = ns.injectInbound
	ns.tundev.PreFilterPacketOutboundToWireGuardNetstackIntercept = ns.handleLocalPackets
	stacksForMetrics.Store(ns, struct{}{})
	return ns, nil
}

// SetMetricsRegistry registers netstack's user-facing metrics with r, which
// should be the registry used by ns's [tstun.Wrapper].
func (ns *Impl) SetMetricsRegistry(r *usermetric.Registry) {
	// Only WireGuard-bound packets are sent to other peers. Host and loopback
	// drops are node-local, so they are reported only in debug and client metrics.
	ns.linkEP.outboundDropped.Store(r.DroppedPacketsOutbound())
}

func (ns *Impl) Close() error {
	stacksForMetrics.Delete(ns)
	// Cancel before closing the queues so consumers expect nil reads.
	// Close linkEP before aborting endpoints that can generate replies.
	ns.ctxCancel()
	ns.linkEP.Close()
	ns.ipstack.Close()
	ns.ipstack.Wait()
	ns.injectWG.Wait()
	return nil
}

// SetTransportProtocolOption forwards to the underlying
// [stack.Stack.SetTransportProtocolOption]. Callers are responsible for
// ensuring that the options are valid, compatible and appropriate for their use
// case. Compatibility may change at any version.
func (ns *Impl) SetTransportProtocolOption(transport tcpip.TransportProtocolNumber, option tcpip.SettableTransportProtocolOption) tcpip.Error {
	return ns.ipstack.SetTransportProtocolOption(transport, option)
}

// A single process might have several netstacks running at the same time.
// Exported clientmetric counters will have a sum of counters of all of them.
var stacksForMetrics syncs.Map[*Impl, struct{}]

func init() {
	// Please take care to avoid exporting clientmetrics with the same metric
	// names as the ones used by Impl.ExpVar. Both get exposed via the same HTTP
	// endpoint, and name collisions will result in Prometheus scraping errors.
	clientmetric.NewCounterFunc("netstack_outbound_queue_full_dropped_packets", func() int64 {
		var total int64
		for ns := range stacksForMetrics.Keys() {
			v := ns.linkEP.queueFullDroppedTotal()
			if v > math.MaxInt64-total {
				return math.MaxInt64
			}
			total += v
		}
		return total
	})
	clientmetric.NewCounterFunc("netstack_tcp_forward_dropped_attempts", func() int64 {
		var total uint64
		for ns := range stacksForMetrics.Keys() {
			delta := ns.ipstack.Stats().TCP.ForwardMaxInFlightDrop.Value()
			if total+delta > math.MaxInt64 {
				total = math.MaxInt64
				break
			}
			total += delta
		}
		return int64(total)
	})
}

type protocolHandlerFunc func(stack.TransportEndpointID, *stack.PacketBuffer) bool

// wrapUDPProtocolHandler wraps the protocol handler we pass to netstack for UDP.
func (ns *Impl) wrapUDPProtocolHandler(h protocolHandlerFunc) protocolHandlerFunc {
	return func(tei stack.TransportEndpointID, pb *stack.PacketBuffer) bool {
		addr := tei.LocalAddress
		ip, ok := netip.AddrFromSlice(addr.AsSlice())
		if !ok {
			ns.logf("netstack: could not parse local address for incoming connection")
			return false
		}

		// Dynamically reconfigure ns's subnet addresses as needed for
		// outbound traffic.
		ip = ip.Unmap()
		if !ns.isLocalIP(ip) {
			ns.addSubnetAddress(ip)
		}
		return h(tei, pb)
	}
}

var (
	metricPerClientForwardLimit = clientmetric.NewCounter("netstack_tcp_forward_dropped_attempts_per_client")
)

// wrapTCPProtocolHandler wraps the protocol handler we pass to netstack for TCP.
func (ns *Impl) wrapTCPProtocolHandler(h protocolHandlerFunc) protocolHandlerFunc {
	// 'handled' is whether the packet should be accepted by netstack; if
	// true, then the TCP connection is accepted by the transport layer and
	// passes through our acceptTCP handler/etc. If false, then the packet
	// is dropped and the TCP connection is rejected (typically with an
	// ICMP Port Unreachable or ICMP Protocol Unreachable message).
	return func(tei stack.TransportEndpointID, pb *stack.PacketBuffer) (handled bool) {
		localIP, ok := netip.AddrFromSlice(tei.LocalAddress.AsSlice())
		if !ok {
			ns.logf("netstack: could not parse local address for incoming connection")
			return false
		}
		localIP = localIP.Unmap()

		remoteIP, ok := netip.AddrFromSlice(tei.RemoteAddress.AsSlice())
		if !ok {
			ns.logf("netstack: could not parse remote address for incoming connection")
			return false
		}

		// If we have too many in-flight connections for this client, abort
		// early and don't open a new one.
		//
		// NOTE: the counter is decremented in
		// decrementInFlightTCPForward, called from the acceptTCP
		// function, below.

		ns.mu.Lock()
		if _, ok := ns.packetsInFlight[tei]; ok {
			// We're already handling this packet; just bail early
			// (this is also what would happen in the TCP
			// forwarder).
			ns.mu.Unlock()
			return true
		}

		// Check the per-client limit.
		inFlight := ns.connsInFlightByClient[remoteIP]
		tooManyInFlight := inFlight >= maxInFlightConnectionAttemptsPerClient()
		if !tooManyInFlight {
			ns.connsInFlightByClient[remoteIP]++
		}

		// We're handling this packet now; see the comment on the
		// packetsInFlight field for more details.
		ns.packetsInFlight[tei] = struct{}{}
		ns.mu.Unlock()

		if debugNetstack() {
			ns.logf("[v2] netstack: in-flight connections for client %v: %d", remoteIP, inFlight)
		}
		if tooManyInFlight {
			ns.logf("netstack: ignoring a new TCP connection from %v to %v because the client already has %d in-flight connections", localIP, remoteIP, inFlight)
			metricPerClientForwardLimit.Add(1)
			ns.forwardInFlightPerClientDropped.Add(1)
			return false // unhandled
		}

		// On return, if this packet isn't handled by the inner handler
		// we're wrapping (`h`), we need to decrement the per-client
		// in-flight count and remove the ID from our tracking map.
		// This can happen if the underlying forwarder's limit has been
		// reached, at which point it will return false to indicate
		// that it's not handling the packet, and it will not run
		// acceptTCP.  If we don't decrement here, then we would
		// eventually increment the per-client counter up to the limit
		// and never decrement because we'd never hit the codepath in
		// acceptTCP, below, or just drop all packets from the same
		// endpoint due to the packetsInFlight check.
		defer func() {
			if !handled {
				ns.mu.Lock()
				delete(ns.packetsInFlight, tei)
				ns.connsInFlightByClient[remoteIP]--
				new := ns.connsInFlightByClient[remoteIP]
				ns.mu.Unlock()
				ns.logf("netstack: decrementing connsInFlightByClient[%v] because the packet was not handled; new value is %d", remoteIP, new)
			}
		}()

		// Dynamically reconfigure ns's subnet addresses as needed for
		// outbound traffic.
		if !ns.isLocalIP(localIP) && !ns.isVIPServiceIP(localIP) {
			ns.addSubnetAddress(localIP)
		}

		return h(tei, pb)
	}
}

func (ns *Impl) decrementInFlightTCPForward(tei stack.TransportEndpointID, remoteAddr netip.Addr) {
	ns.mu.Lock()
	defer ns.mu.Unlock()

	// Remove this packet so future SYNs from this address will be handled.
	delete(ns.packetsInFlight, tei)

	was := ns.connsInFlightByClient[remoteAddr]
	newVal := was - 1
	if newVal == 0 {
		delete(ns.connsInFlightByClient, remoteAddr) // free up space in the map
	} else {
		ns.connsInFlightByClient[remoteAddr] = newVal
	}
}

// LocalBackend is a fake name for *ipnlocal.LocalBackend to avoid an import cycle.
type LocalBackend = any

// Start sets up all the handlers so netstack can start working. Implements
// wgengine.FakeImpl.
//
// The provided LocalBackend interface can be either nil, for special case users
// of netstack that don't have a LocalBackend, or a non-nil
// *ipnlocal.LocalBackend. Any other type will cause Start to panic.
//
// Start currently (2026-03-11) never returns a non-nil error, but maybe it did
// in the past and maybe it will in the future.
func (ns *Impl) Start(b LocalBackend) error {
	switch b := b.(type) {
	case nil:
		// No backend, so just continue with ns.lb unset.
	case *ipnlocal.LocalBackend:
		if b == nil {
			panic("nil LocalBackend")
		}
		ns.lb = b
	default:
		panic(fmt.Sprintf("unexpected type for LocalBackend: %T", b))
	}
	tcpFwd := tcp.NewForwarder(ns.ipstack, tcpRXBufDefSize, maxInFlightConnectionAttempts(), ns.acceptTCP)
	udpFwd := udp.NewForwarder(ns.ipstack, ns.acceptUDPNoICMP)
	ns.ipstack.SetTransportProtocolHandler(tcp.ProtocolNumber, ns.wrapTCPProtocolHandler(tcpFwd.HandlePacket))
	ns.ipstack.SetTransportProtocolHandler(udp.ProtocolNumber, ns.wrapUDPProtocolHandler(udpFwd.HandlePacket))
	ns.injectWG.Go(ns.injectToHost)
	ns.injectWG.Go(ns.injectToWireGuard)
	ns.injectWG.Go(ns.injectLoopback)
	if ns.ready.Swap(true) {
		panic("already started")
	}
	return nil
}

func (ns *Impl) addSubnetAddress(ip netip.Addr) {
	ns.mu.Lock()
	ns.connsOpenBySubnetIP[ip]++
	needAdd := ns.connsOpenBySubnetIP[ip] == 1
	ns.mu.Unlock()
	// Only register address into netstack for first concurrent connection.
	if needAdd {
		pa := tcpip.ProtocolAddress{
			AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix(),
		}
		if ip.Is4() {
			pa.Protocol = ipv4.ProtocolNumber
		} else if ip.Is6() {
			pa.Protocol = ipv6.ProtocolNumber
		}
		ns.ipstack.AddProtocolAddress(nicID, pa, stack.AddressProperties{
			PEB:        stack.CanBePrimaryEndpoint, // zero value default
			ConfigType: stack.AddressConfigStatic,  // zero value default
		})
	}
}

func (ns *Impl) removeSubnetAddress(ip netip.Addr) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.connsOpenBySubnetIP[ip]--
	// Only unregister address from netstack after last concurrent connection.
	if ns.connsOpenBySubnetIP[ip] == 0 {
		ns.ipstack.RemoveAddress(nicID, tcpip.AddrFromSlice(ip.AsSlice()))
		delete(ns.connsOpenBySubnetIP, ip)
	}
}

func ipPrefixToAddressWithPrefix(ipp netip.Prefix) tcpip.AddressWithPrefix {
	return tcpip.AddressWithPrefix{
		Address:   tcpip.AddrFromSlice(ipp.Addr().AsSlice()),
		PrefixLen: int(ipp.Bits()),
	}
}

var v4broadcast = netaddr.IPv4(255, 255, 255, 255)

// UpdateNetstackIPs updates the set of local IPs that netstack should handle
// from nm.
//
// TODO(bradfitz): don't pass the whole netmap here; just pass the two
// address slice views.
func (ns *Impl) UpdateNetstackIPs(nm *netmap.NetworkMap) {
	var selfNode tailcfg.NodeView
	var serviceAddrSet set.Set[netip.Addr]
	if nm != nil {
		ns.atomicIsLocalIPFunc.Store(ipset.NewContainsIPFunc(nm.GetAddresses()))
		if buildfeatures.HasServe {
			vipServiceIPMap := nm.GetVIPServiceIPMap()
			serviceAddrSet = make(set.Set[netip.Addr], len(vipServiceIPMap)*2)
			for _, addrs := range vipServiceIPMap {
				serviceAddrSet.AddSlice(addrs)
			}
			ns.atomicIsVIPServiceIPFunc.Store(serviceAddrSet.Contains)
		}
		selfNode = nm.SelfNode
	} else {
		ns.atomicIsLocalIPFunc.Store(ipset.FalseContainsIPFunc())
		ns.atomicIsVIPServiceIPFunc.Store(ipset.FalseContainsIPFunc())
	}

	oldPfx := make(map[netip.Prefix]bool)
	for _, protocolAddr := range ns.ipstack.AllAddresses()[nicID] {
		ap := protocolAddr.AddressWithPrefix
		ip := netaddrIPFromNetstackIP(ap.Address)
		if ip == v4broadcast && ap.PrefixLen == 32 {
			// Don't add 255.255.255.255/32 to oldIPs so we don't
			// delete it later. We didn't install it, so it's not
			// ours to delete.
			continue
		}
		p := netip.PrefixFrom(ip, ap.PrefixLen)
		oldPfx[p] = true
	}
	newPfx := make(map[netip.Prefix]bool)

	if selfNode.Valid() {
		for _, p := range selfNode.Addresses().All() {
			newPfx[p] = true
		}
		if ns.ProcessSubnets {
			for _, p := range selfNode.AllowedIPs().All() {
				newPfx[p] = true
			}
		}
	}

	for addr := range serviceAddrSet {
		p := netip.PrefixFrom(addr, addr.BitLen())
		newPfx[p] = true
	}

	pfxToAdd := make(map[netip.Prefix]bool)
	for p := range newPfx {
		if !oldPfx[p] {
			pfxToAdd[p] = true
		}
	}
	pfxToRemove := make(map[netip.Prefix]bool)
	for p := range oldPfx {
		if !newPfx[p] {
			pfxToRemove[p] = true
		}
	}
	ns.mu.Lock()
	for ip := range ns.connsOpenBySubnetIP {
		// TODO(maisem): this looks like a bug, remove or document. It seems as
		// though we might end up either leaking the address on the netstack
		// NIC, or where we do accounting for connsOpenBySubnetIP from 1 to 0,
		// we might end up removing the address from the netstack NIC that was
		// still being advertised.
		delete(pfxToRemove, netip.PrefixFrom(ip, ip.BitLen()))
	}
	ns.mu.Unlock()

	for p := range pfxToRemove {
		err := ns.ipstack.RemoveAddress(nicID, tcpip.AddrFromSlice(p.Addr().AsSlice()))
		if err != nil {
			ns.logf("netstack: could not deregister IP %s: %v", p, err)
		} else {
			ns.logf("[v2] netstack: deregistered IP %s", p)
		}
	}
	for p := range pfxToAdd {
		if !p.IsValid() {
			ns.logf("netstack: [unexpected] skipping invalid IP (%v/%v)", p.Addr(), p.Bits())
			continue
		}
		tcpAddr := tcpip.ProtocolAddress{
			AddressWithPrefix: ipPrefixToAddressWithPrefix(p),
		}
		if p.Addr().Is6() {
			tcpAddr.Protocol = ipv6.ProtocolNumber
		} else {
			tcpAddr.Protocol = ipv4.ProtocolNumber
		}
		var tcpErr tcpip.Error // not error
		tcpErr = ns.ipstack.AddProtocolAddress(nicID, tcpAddr, stack.AddressProperties{
			PEB:        stack.CanBePrimaryEndpoint, // zero value default
			ConfigType: stack.AddressConfigStatic,  // zero value default
		})
		if tcpErr != nil {
			ns.logf("netstack: could not register IP %s: %v", p, tcpErr)
		} else {
			ns.logf("[v2] netstack: registered IP %s", p)
		}
	}
}

// UpdateIPServiceMappings updates the IPServiceMappings when there is a change
// in this value in localbackend. This is usually triggered from a netmap update.
func (ns *Impl) UpdateIPServiceMappings(mappings netmap.IPServiceMappings) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.atomicIPVIPServiceMap.Store(mappings)
}

// UpdateActiveVIPServices updates the set of active VIP services names.
func (ns *Impl) UpdateActiveVIPServices(activeServices views.Slice[string]) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	activeServicesSet := make(set.Set[tailcfg.ServiceName], activeServices.Len())
	for _, s := range activeServices.All() {
		activeServicesSet.Add(tailcfg.AsServiceName(s))
	}
	ns.atomicActiveVIPServices.Store(activeServicesSet)
}

func (ns *Impl) isLoopbackPort(port uint16) bool {
	if ns.loopbackPort != nil && int(port) == *ns.loopbackPort {
		return true
	}
	return false
}

// handleLocalPackets is hooked into the tun datapath for packets leaving
// the host and arriving at tailscaled. This method returns filter.DropSilently
// to intercept a packet for handling, for instance traffic to quad-100.
// Caution: can be called before Start
func (ns *Impl) handleLocalPackets(p *packet.Parsed, t *tstun.Wrapper, gro *gro.GRO) (filter.Response, *gro.GRO) {
	if !ns.ready.Load() || ns.ctx.Err() != nil {
		return filter.DropSilently, gro
	}

	// Determine if we care about this local packet.
	dst := p.Dst.Addr()
	serviceName, isVIPServiceIP := ns.atomicIPVIPServiceMap.Load()[dst]
	switch {
	case dst == serviceIP || dst == serviceIPv6:
		// Traffic to the Tailscale service IP (100.100.100.100 /
		// fd7a:115c:a1e0::53) is always terminated locally on this
		// node; it must never be forwarded out over WireGuard to a
		// peer. Netstack's TCP/UDP acceptors handle the ports we
		// actually serve (UDP 53 MagicDNS, TCP 53/80/8080 for DNS,
		// the web client, and Taildrive, plus any debug loopback
		// port). Other ports are rejected cleanly by netstack: UDP
		// closes the endpoint in acceptUDP, and TCP is RST'd by
		// acceptTCP's hittingServiceIP guard.
		//
		// Previously we returned filter.Accept for TCP/UDP on any
		// other port, which let the packet fall through to the ACL
		// filter and ultimately wireguard-go, where no peer owns the
		// quad-100 AllowedIP. That produced noisy "open-conn-track:
		// timeout opening ...; no associated peer node" log lines
		// (e.g. for stray traffic to 100.100.100.100:853 / DoT) and
		// leaked quad-100 packets onto the tailnet.
		//
		// We now unconditionally absorb quad-100 into netstack here,
		// regardless of IP protocol or port, so such traffic never
		// reaches the conntrack / peer-routing layers.
	case isVIPServiceIP:
		// returns all active VIP services in a set, since the IPVIPServiceMap
		// contains inactive service IPs when node hosts the service, we need to
		// check the service is active or not before dropping the packet.
		activeServices := ns.atomicActiveVIPServices.Load()
		if !activeServices.Contains(serviceName) {
			// Other host might have the service active, so we let the packet go through.
			return filter.Accept, gro
		}
		if p.IPProto != ipproto.TCP {
			// We currenly only support VIP services over TCP. If service is in Tun mode,
			// it's up to the service host to set up local packet handling which shouldn't
			// arrive here.
			return filter.DropSilently, gro
		}
		if debugNetstack() {
			ns.logf("netstack: intercepting local VIP service packet: proto=%v dst=%v src=%v",
				p.IPProto, p.Dst, p.Src)
		}
	case p.IPProto == ipproto.TCP && ns.isLocalIP(p.Src.Addr()) &&
		(ns.isDirectEgressIP(dst) || (p.TCPFlags&packet.TCPSyn == 0 && ns.hasDirectEgressFlow(dst))):
		if debugNetstack() {
			ns.logf("netstack: intercepting local direct egress packet: dst=%v src=%v", p.Dst, p.Src)
		}
	case viaRange.Contains(dst):
		// We need to handle 4via6 packets leaving the host if the via
		// route is for this host; otherwise the packet will be dropped
		// because nothing will translate it.
		var shouldHandle bool
		if p.IPVersion == 6 && !ns.isLocalIP(dst) {
			shouldHandle = ns.lb != nil && ns.lb.ShouldHandleViaIP(dst)
		}
		if !shouldHandle {
			// Unhandled means that we let the regular processing
			// occur without doing anything ourselves.
			return filter.Accept, gro
		}

		if debugNetstack() {
			ns.logf("netstack: handling local 4via6 packet: version=%d proto=%v dst=%v src=%v",
				p.IPVersion, p.IPProto, p.Dst, p.Src)
		}

		// If this is a ping message, handle it and don't pass to
		// netstack.
		pingIP, handlePing := ns.shouldHandlePing(p)
		if handlePing {
			ns.logf("netstack: handling local 4via6 ping: dst=%v pingIP=%v", dst, pingIP)

			var pong []byte // the reply to the ping, if our relayed ping works
			if dst.Is4() {
				h := p.ICMP4Header()
				h.ToResponse()
				pong = packet.Generate(&h, p.Payload())
			} else if dst.Is6() {
				h := p.ICMP6Header()
				h.ToResponse()
				pong = packet.Generate(&h, p.Payload())
			}

			go ns.userPing(pingIP, pong, userPingDirectionInbound)
			return filter.DropSilently, gro
		}

		// Fall through to writing inbound so netstack handles the
		// 4via6 via connection.

	default:
		// Not traffic to the service IP or a 4via6 IP, so we don't
		// care about the packet; resume processing.
		return filter.Accept, gro
	}
	if debugPackets {
		ns.logf("[v2] service packet in (from %v): % x", p.Src, p.Buffer())
	}

	gro = ns.linkEP.gro(p, gro)
	return filter.DropSilently, gro
}

func (ns *Impl) DialContextTCP(ctx context.Context, ipp netip.AddrPort) (*gonet.TCPConn, error) {
	remoteAddress := tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(ipp.Addr().AsSlice()),
		Port: ipp.Port(),
	}
	var ipType tcpip.NetworkProtocolNumber
	if ipp.Addr().Is4() {
		ipType = ipv4.ProtocolNumber
	} else {
		ipType = ipv6.ProtocolNumber
	}

	return gonet.DialContextTCP(ctx, ns.ipstack, remoteAddress, ipType)
}

// DialContextTCPWithBind creates a new gonet.TCPConn connected to the specified
// remoteAddress with its local address bound to localAddr on an available port.
func (ns *Impl) DialContextTCPWithBind(ctx context.Context, localAddr netip.Addr, remoteAddr netip.AddrPort) (*gonet.TCPConn, error) {
	remoteAddress := tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(remoteAddr.Addr().AsSlice()),
		Port: remoteAddr.Port(),
	}
	localAddress := tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(localAddr.AsSlice()),
	}
	var ipType tcpip.NetworkProtocolNumber
	if remoteAddr.Addr().Is4() {
		ipType = ipv4.ProtocolNumber
	} else {
		ipType = ipv6.ProtocolNumber
	}
	return gonet.DialTCPWithBind(ctx, ns.ipstack, localAddress, remoteAddress, ipType)
}

func (ns *Impl) DialContextUDP(ctx context.Context, ipp netip.AddrPort) (*gonet.UDPConn, error) {
	remoteAddress := &tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(ipp.Addr().AsSlice()),
		Port: ipp.Port(),
	}
	var ipType tcpip.NetworkProtocolNumber
	if ipp.Addr().Is4() {
		ipType = ipv4.ProtocolNumber
	} else {
		ipType = ipv6.ProtocolNumber
	}

	return gonet.DialUDP(ns.ipstack, nil, remoteAddress, ipType)
}

// DialContextUDPWithBind creates a new gonet.UDPConn. Connected to remoteAddr.
// With its local address bound to localAddr on an available port.
func (ns *Impl) DialContextUDPWithBind(ctx context.Context, localAddr netip.Addr, remoteAddr netip.AddrPort) (*gonet.UDPConn, error) {
	remoteAddress := &tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(remoteAddr.Addr().AsSlice()),
		Port: remoteAddr.Port(),
	}
	localAddress := &tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(localAddr.AsSlice()),
	}
	var ipType tcpip.NetworkProtocolNumber
	if remoteAddr.Addr().Is4() {
		ipType = ipv4.ProtocolNumber
	} else {
		ipType = ipv6.ProtocolNumber
	}

	return gonet.DialUDP(ns.ipstack, localAddress, remoteAddress, ipType)
}

// outboundQueueForPacket is the [outboundQueueRouter] used by [linkEndpoint].
func (ns *Impl) outboundQueueForPacket(pkt *stack.PacketBuffer) outboundQueue {
	switch {
	case ns.shouldSendToHost(pkt):
		return outboundToHost
	case ns.isSelfDst(pkt):
		// Self-addressed packet: deliver back into gVisor directly
		// via the link endpoint's dispatcher, but only if the packet is not
		// earmarked for the host. Neither the inbound path (fakeTUN Write is a
		// no-op) nor the outbound path (WireGuard has no peer for our own IP)
		// can handle these.
		return outboundLoopback
	default:
		return outboundToWireGuard
	}
}

// injectToWireGuard reads packets from the [outboundToWireGuard] [linkEndpoint]
// queue and injects them into tstun for eventual delivery to wireguard-go via
// [tun.Device.Read].
func (ns *Impl) injectToWireGuard() {
	for {
		// TODO(jwhited): read-ahead and deliver a vector of packets to tstun
		// for improved performance.
		pkt := ns.linkEP.ReadContext(ns.ctx, outboundToWireGuard)
		if pkt == nil {
			if ns.ctx.Err() != nil {
				return
			}
			panic("linkEndpoint.ReadContext returned nil with active context")
		}
		if debugPackets {
			ns.logf("[v2] injectToWireGuard: % x",
				stack.PayloadSince(pkt.NetworkHeader()).AsSlice())
		}
		if err := ns.tundev.InjectOutboundPacketBufferContext(ns.ctx, pkt); err != nil {
			if ns.ctx.Err() != nil || errors.Is(err, tstun.ErrClosed) {
				return
			}
			ns.logf("netstack injectToWireGuard err: %v", err)
			// A per-packet error must not terminate this long-lived pump:
			// nothing manages or restarts a failed injectToWireGuard.
			continue
		}
	}
}

// getInjectInboundPacketSlab returns packet memory and related descriptors to
// be used when calling [tstun.Wrapper.InjectInboundPacketBuffer]. The returned
// elements are sized with consideration for MTU and GSO support on [Impl.linkEP],
// and inter-packet spacing requirements of [tun.GSOSplit]. It should be recycled
// across subsequent inbound packet injection calls.
func (ns *Impl) getInjectInboundPacketSlab() (slab []byte, packets []tun.ReadPacket, writeBufs [][]byte) {
	payloadLen := int(tstun.DefaultTUNMTU())
	packetCount := 1
	if ns.linkEP.SupportedGSO() == stack.HostGSOSupported {
		payloadLen = 2 * int(ns.linkEP.GSOMaxSize())
		packetCount = conn.IdealBatchSize
	}
	return make([]byte, tstun.WritePacketStartOffset+payloadLen+tstun.WritePacketStartOffset),
		make([]tun.ReadPacket, packetCount),
		make([][]byte, packetCount)
}

// injectToHost reads packets from the [outboundToHost] [linkEndpoint] queue and
// injects them into tstun for eventual delivery to the host networking stack
// via [tun.Device.Write]. MagicDNS flows are one example of packets that are
// routed over this path.
func (ns *Impl) injectToHost() {
	inboundSlab, packets, writeBufs := ns.getInjectInboundPacketSlab()
	for {
		pkt := ns.linkEP.ReadContext(ns.ctx, outboundToHost)
		if pkt == nil {
			if ns.ctx.Err() != nil {
				return
			}
			panic("linkEndpoint.ReadContext returned nil with active context")
		}
		if debugPackets {
			ns.logf("[v2] injectToHost: % x",
				stack.PayloadSince(pkt.NetworkHeader()).AsSlice())
		}
		if err := ns.tundev.InjectInboundPacketBuffer(pkt, inboundSlab, packets, writeBufs); err != nil {
			ns.logf("netstack injectToHost err: %v", err)
			// When failing to inject an outbound packet buffer, log the error, but
			// continue serving the ReadContext for sending subsequent packets, as
			// nothing manages or restarts a failed injectToHost. An error here
			// only applies to the current packet and should not terminate the long-lived
			// packet pump.
			// The exception to this is if the context has ended, indicating a shutdown.
			if ns.ctx.Err() != nil {
				return
			}
			continue
		}
	}
}

// injectLoopback reads packets from the [outboundLoopback] [linkEndpoint]
// queue and writes them back towards gVisor. [tsnet.Server] flows towards self
// Tailscale addresses are one example of packets that flow on this path.
func (ns *Impl) injectLoopback() {
	for {
		pkt := ns.linkEP.ReadContext(ns.ctx, outboundLoopback)
		if pkt == nil {
			if ns.ctx.Err() != nil {
				return
			}
			panic("linkEndpoint.ReadContext returned nil with active context")
		}
		if debugPackets {
			ns.logf("[v2] injectLoopback: % x",
				stack.PayloadSince(pkt.NetworkHeader()).AsSlice())
		}
		ns.linkEP.DeliverLoopback(pkt)
	}
}

// shouldSendToHost determines if the provided packet should be sent to the
// host (i.e the current machine running Tailscale), in which case it will
// return true. It will return false if the packet should be sent outbound, for
// transit via WireGuard to another Tailscale node.
func (ns *Impl) shouldSendToHost(pkt *stack.PacketBuffer) bool {
	// Determine if the packet is from a service IP (100.100.100.100 or the
	// IPv6 variant), in which case it needs to go back into the machine's
	// network (inbound) instead of out.
	hdr := pkt.Network()
	switch v := hdr.(type) {
	case header.IPv4:
		srcIP := netip.AddrFrom4(v.SourceAddress().As4())
		if serviceIP == srcIP {
			return true
		}

		if ns.isVIPServiceIP(srcIP) {
			dstIP := netip.AddrFrom4(v.DestinationAddress().As4())
			if ns.isLocalIP(dstIP) {
				if debugNetstack() {
					ns.logf("netstack: sending VIP service packet to host: src=%v dst=%v", srcIP, dstIP)
				}
				return true
			}
		}

		if (ns.isDirectEgressIP(srcIP) || ns.hasDirectEgressFlow(srcIP)) && ns.isLocalIP(netip.AddrFrom4(v.DestinationAddress().As4())) {
			return true
		}

	case header.IPv6:
		srcIP := netip.AddrFrom16(v.SourceAddress().As16())
		if srcIP == serviceIPv6 {
			return true
		}

		if ns.isVIPServiceIP(srcIP) {
			dstIP := netip.AddrFrom16(v.DestinationAddress().As16())
			if ns.isLocalIP(dstIP) {
				if debugNetstack() {
					ns.logf("netstack: sending VIP service packet to host: src=%v dst=%v", srcIP, dstIP)
				}
				return true
			}
		}

		if (ns.isDirectEgressIP(srcIP) || ns.hasDirectEgressFlow(srcIP)) && ns.isLocalIP(netip.AddrFrom16(v.DestinationAddress().As16())) {
			return true
		}

		if viaRange.Contains(srcIP) {
			// Only send to the host if this 4via6 route is
			// something this node handles.
			if ns.lb != nil && ns.lb.ShouldHandleViaIP(srcIP) {
				dstIP := netip.AddrFrom16(v.DestinationAddress().As16())
				// Also, only forward to the host if the packet
				// is destined for a local IP; otherwise, we'd
				// send traffic that's intended for another
				// peer from the local 4via6 address to the
				// host instead of outbound to WireGuard. See:
				//     https://github.com/tailscale/tailscale/issues/12448
				if ns.isLocalIP(dstIP) {
					return true
				}
				if debugNetstack() {
					ns.logf("netstack: sending 4via6 packet to host: src=%v dst=%v", srcIP, dstIP)
				}
			}
		}
	default:
		// unknown; don't forward to host
		if debugNetstack() {
			ns.logf("netstack: unexpected packet in shouldSendToHost: %T", v)
		}
	}

	return false
}

// isSelfDst reports whether pkt's destination IP is a local Tailscale IP
// assigned to this node. This is used by outboundQueueForPacket() to detect
// self-addressed packets that need loopback delivery.
func (ns *Impl) isSelfDst(pkt *stack.PacketBuffer) bool {
	hdr := pkt.Network()
	switch v := hdr.(type) {
	case header.IPv4:
		return ns.isLocalIP(netip.AddrFrom4(v.DestinationAddress().As4()))
	case header.IPv6:
		return ns.isLocalIP(netip.AddrFrom16(v.DestinationAddress().As16()))
	}
	return false
}

// isLocalIP reports whether ip is a Tailscale IP assigned to this
// node directly (but not a subnet-routed IP).
func (ns *Impl) isLocalIP(ip netip.Addr) bool {
	return ns.atomicIsLocalIPFunc.Load()(ip)
}

// isVIPServiceIP reports whether ip is an IP address that's
// assigned to a VIP service.
// isDirectEgressIP reports whether TCP connections from this machine to ip
// are proxied outside the tunnel. See [Impl.SetDirectEgressIPFunc].
func (ns *Impl) isDirectEgressIP(ip netip.Addr) bool {
	f := ns.atomicIsDirectEgressIPFunc.Load()
	return f != nil && f(ip)
}

// directEgressLinger is how long packets of a closed direct egress
// connection are still handled by netstack. See [Impl.hasDirectEgressFlow].
const directEgressLinger = 5 * time.Second

// hasDirectEgressFlow reports whether a connection to ip is being proxied
// outside the tunnel, or was until [directEgressLinger] ago. The packets of
// such a connection are handled by netstack even if ip is no longer a direct
// egress IP, or the closing of the connection wouldn't reach this machine.
func (ns *Impl) hasDirectEgressFlow(ip netip.Addr) bool {
	if ns.numDirectEgressFlows.Load() == 0 {
		return false
	}
	ns.mu.Lock()
	defer ns.mu.Unlock()
	return ns.directEgressFlows[ip] > 0
}

// SetDirectEgressIPFunc sets the func that reports whether TCP connections
// from this machine to an IP address, which the OS routes into the tunnel,
// are instead terminated in netstack and proxied to that address outside
// the tunnel. It is used to reach a captive portal while an exit node or a
// subnet route covers its address. A nil f turns this off.
//
// If onConn is non-nil, it is called with the destination of each
// connection once it is being proxied, and the func it returns, if non-nil,
// once the connection is closed. Neither may block.
//
// Connections proxied to the addresses that f doesn't report are closed.
// The others stay open, and their onClose funcs are still called.
func (ns *Impl) SetDirectEgressIPFunc(f func(netip.Addr) bool, onConn func(dst netip.AddrPort) (onClose func())) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.atomicIsDirectEgressIPFunc.Store(f)
	ns.atomicOnDirectEgressConnFunc.Store(onConn)
	for c := range ns.directEgressConns {
		if f == nil || !f(c.dst.Addr()) {
			c.close()
		}
	}
}

// directEgressConn is a connection proxied outside the tunnel.
type directEgressConn struct {
	dst   netip.AddrPort
	close func() // stops proxying it; doesn't block
}

// addDirectEgressConn tracks c until the returned func is called.
// It reports false if c's destination is no longer reached outside the tunnel.
func (ns *Impl) addDirectEgressConn(c *directEgressConn) (remove func(), ok bool) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	if !ns.isDirectEgressIP(c.dst.Addr()) {
		return nil, false
	}
	ns.directEgressConns.Make()
	ns.directEgressConns.Add(c)
	ip := c.dst.Addr()
	if ns.directEgressFlows == nil {
		ns.directEgressFlows = make(map[netip.Addr]int)
	}
	ns.directEgressFlows[ip]++
	ns.numDirectEgressFlows.Store(int32(len(ns.directEgressFlows)))
	return func() {
		ns.mu.Lock()
		defer ns.mu.Unlock()
		ns.directEgressConns.Delete(c)
		time.AfterFunc(directEgressLinger, func() {
			ns.mu.Lock()
			defer ns.mu.Unlock()
			if ns.directEgressFlows[ip]--; ns.directEgressFlows[ip] <= 0 {
				delete(ns.directEgressFlows, ip)
			}
			ns.numDirectEgressFlows.Store(int32(len(ns.directEgressFlows)))
		})
	}, true
}

func (ns *Impl) isVIPServiceIP(ip netip.Addr) bool {
	if !buildfeatures.HasServe {
		return false
	}
	return ns.atomicIsVIPServiceIPFunc.Load()(ip)
}

func (ns *Impl) peerAPIPortAtomic(ip netip.Addr) *atomic.Uint32 {
	if ip.Is4() {
		return &ns.peerapiPort4Atomic
	} else {
		return &ns.peerapiPort6Atomic
	}
}

var viaRange = tsaddr.TailscaleViaRange()

// shouldProcessInbound reports whether an inbound packet (a packet from a
// WireGuard peer) should be handled by netstack.
func (ns *Impl) shouldProcessInbound(p *packet.Parsed, t *tstun.Wrapper) bool {
	// Handle incoming peerapi connections in netstack.
	dstIP := p.Dst.Addr()
	isLocal := ns.isLocalIP(dstIP)
	isService := ns.isVIPServiceIP(dstIP)

	// Handle TCP connection to the Tailscale IP(s) in some cases:
	if ns.lb != nil && p.IPProto == ipproto.TCP && isLocal {
		var peerAPIPort uint16

		if p.TCPFlags&packet.TCPSynAck == packet.TCPSyn {
			if port, ok := ns.lb.GetPeerAPIPort(dstIP); ok {
				peerAPIPort = port
				ns.peerAPIPortAtomic(dstIP).Store(uint32(port))
			}
		} else {
			peerAPIPort = uint16(ns.peerAPIPortAtomic(dstIP).Load())
		}
		dport := p.Dst.Port()
		if dport == peerAPIPort {
			return true
		}
		// Also handle SSH connections, webserver, etc, if enabled:
		if ns.lb.ShouldInterceptTCPPort(dport) {
			return true
		}
	}
	if buildfeatures.HasServe && isService {
		if p.IsEchoRequest() {
			return true
		}
		if ns.lb != nil && p.IPProto == ipproto.TCP {
			// An assumption holds for this to work: when tun mode is on for a service,
			// its tcp and web are not set. This is enforced in b.setServeConfigLocked.
			if ns.lb.ShouldInterceptVIPServiceTCPPort(p.Dst) {
				return true
			}
		}
		// check if there's a registered UDP endpoint for this service VIP
		// This allows userspace UDP listeners (e.g., via tsnet.ListenPacket) to
		// receive traffic on service VIP addresses.
		if p.IPProto == ipproto.UDP {
			var netProto tcpip.NetworkProtocolNumber
			var id stack.TransportEndpointID
			if p.Dst.Addr().Is4() {
				netProto = ipv4.ProtocolNumber
				id = stack.TransportEndpointID{
					LocalAddress:  tcpip.AddrFrom4(p.Dst.Addr().As4()),
					LocalPort:     p.Dst.Port(),
					RemoteAddress: tcpip.AddrFrom4(p.Src.Addr().As4()),
					RemotePort:    p.Src.Port(),
				}
			} else {
				netProto = ipv6.ProtocolNumber
				id = stack.TransportEndpointID{
					LocalAddress:  tcpip.AddrFrom16(p.Dst.Addr().As16()),
					LocalPort:     p.Dst.Port(),
					RemoteAddress: tcpip.AddrFrom16(p.Src.Addr().As16()),
					RemotePort:    p.Src.Port(),
				}
			}
			ep := ns.ipstack.FindTransportEndpoint(netProto, udp.ProtocolNumber, id, nicID)
			if ep != nil {
				return true
			}
		}
		return false
	}
	if p.IPVersion == 6 && !isLocal && viaRange.Contains(dstIP) {
		return ns.lb != nil && ns.lb.ShouldHandleViaIP(dstIP)
	}
	if ns.ProcessLocalIPs && isLocal {
		return true
	}
	if ns.ProcessSubnets && !isLocal {
		return true
	}
	if isLocal && ns.CheckLocalTransportEndpoints {
		// Handle packets to registered listeners and replies to outbound
		// connections by checking if gVisor has a registered endpoint.
		// This covers TCP listeners, UDP listeners, and outbound TCP replies.
		if p.IPProto == ipproto.TCP || p.IPProto == ipproto.UDP {
			var netProto tcpip.NetworkProtocolNumber
			var id stack.TransportEndpointID
			if p.Dst.Addr().Is4() {
				netProto = ipv4.ProtocolNumber
				id = stack.TransportEndpointID{
					LocalAddress:  tcpip.AddrFrom4(p.Dst.Addr().As4()),
					LocalPort:     p.Dst.Port(),
					RemoteAddress: tcpip.AddrFrom4(p.Src.Addr().As4()),
					RemotePort:    p.Src.Port(),
				}
			} else {
				netProto = ipv6.ProtocolNumber
				id = stack.TransportEndpointID{
					LocalAddress:  tcpip.AddrFrom16(p.Dst.Addr().As16()),
					LocalPort:     p.Dst.Port(),
					RemoteAddress: tcpip.AddrFrom16(p.Src.Addr().As16()),
					RemotePort:    p.Src.Port(),
				}
			}
			var transProto tcpip.TransportProtocolNumber
			if p.IPProto == ipproto.TCP {
				transProto = tcp.ProtocolNumber
			} else {
				transProto = udp.ProtocolNumber
			}
			ep := ns.ipstack.FindTransportEndpoint(netProto, transProto, id, nicID)
			if debugNetstack() {
				ns.logf("[v2] FindTransportEndpoint: id=%+v found=%v", id, ep != nil)
			}
			if ep != nil {
				return true
			}
		}
	}
	return false
}

var userPingSem = syncs.NewSemaphore(20) // 20 child ping processes at once

type userPingDirection int

const (
	// userPingDirectionOutbound is used when the pong packet is to be sent
	// "outbound"–i.e. from this node to a peer via WireGuard.
	userPingDirectionOutbound userPingDirection = iota
	// userPingDirectionInbound is used when the pong packet is to be sent
	// "inbound"–i.e. from Tailscale to another process on this host.
	userPingDirectionInbound
)

// userPing tried to ping dstIP and if it succeeds, injects pingResPkt
// into the tundev.
//
// It's used in userspace/netstack mode when we don't have kernel
// support or raw socket access. As such, this does the dumbest thing
// that can work: runs the ping command. It's not super efficient, so
// it bounds the number of pings going on at once. The idea is that
// people only use ping occasionally to see if their internet's working
// so this doesn't need to be great.
// On Apple platforms, this function doesn't run the ping command. Instead,
// it sends a non-privileged ping.
//
// The 'direction' parameter is used to determine where the response "pong"
// packet should be written, if the ping succeeds. See the documentation on the
// constants for more details.
//
// TODO(bradfitz): when we're running on Windows as the system user, use
// raw socket APIs instead of ping child processes.
func (ns *Impl) userPing(dstIP netip.Addr, pingResPkt []byte, direction userPingDirection) {
	if !userPingSem.TryAcquire() {
		return
	}
	defer userPingSem.Release()

	t0 := time.Now()
	err := ns.sendOutboundUserPing(dstIP, 3*time.Second)
	d := time.Since(t0)
	if err != nil {
		if d < time.Second/2 {
			// If it failed quicker than the 3 second
			// timeout we gave above (500 ms is a
			// reasonable threshold), then assume the ping
			// failed for problems finding/running
			// ping. We don't want to log if the host is
			// just down.
			ns.logf("exec ping of %v failed in %v: %v", dstIP, d, err)
		}
		return
	}
	if debugNetstack() {
		ns.logf("exec pinged %v in %v", dstIP, time.Since(t0))
	}
	if direction == userPingDirectionOutbound {
		if err := ns.tundev.InjectOutboundContext(ns.ctx, pingResPkt); err != nil && ns.ctx.Err() == nil && !errors.Is(err, tstun.ErrClosed) {
			ns.logf("InjectOutbound ping response: %v", err)
		}
	} else if direction == userPingDirectionInbound {
		if err := ns.tundev.InjectInboundCopy(pingResPkt); err != nil {
			ns.logf("InjectInboundCopy ping response: %v", err)
		}
	}
}

// injectInbound is installed as a packet hook on the 'inbound' (from a
// WireGuard peer) path. Returning filter.Accept releases the packet to
// continue normally (typically being delivered to the host networking stack),
// whereas returning filter.DropSilently is done when netstack intercepts the
// packet and no further processing towards to host should be done.
// Caution: can be called before Start
func (ns *Impl) injectInbound(p *packet.Parsed, t *tstun.Wrapper, gro *gro.GRO) (filter.Response, *gro.GRO) {
	if !ns.ready.Load() || ns.ctx.Err() != nil {
		return filter.DropSilently, gro
	}

	if !ns.shouldProcessInbound(p, t) {
		// Let the host network stack (if any) deal with it.
		return filter.Accept, gro
	}

	destIP := p.Dst.Addr()

	// If this is an echo request and we're a subnet router, handle pings
	// ourselves instead of forwarding the packet on.
	pingIP, handlePing := ns.shouldHandlePing(p)
	if handlePing {
		var pong []byte // the reply to the ping, if our relayed ping works
		if destIP.Is4() {
			h := p.ICMP4Header()
			h.ToResponse()
			pong = packet.Generate(&h, p.Payload())
		} else if destIP.Is6() {
			h := p.ICMP6Header()
			h.ToResponse()
			pong = packet.Generate(&h, p.Payload())
		}
		go ns.userPing(pingIP, pong, userPingDirectionOutbound)
		return filter.DropSilently, gro
	}

	if debugPackets {
		ns.logf("[v2] packet in (from %v): % x", p.Src, p.Buffer())
	}
	gro = ns.linkEP.gro(p, gro)

	// We've now delivered this to netstack, so we're done.
	// Instead of returning a filter.Accept here (which would also
	// potentially deliver it to the host OS), and instead of
	// filter.Drop (which would log about rejected traffic),
	// instead return filter.DropSilently which just quietly stops
	// processing it in the tstun TUN wrapper.
	return filter.DropSilently, gro
}

// metricViaHostScopedDrop counts refused 4via6 forwards to host-scoped targets.
var metricViaHostScopedDrop = clientmetric.NewCounter("netstack_via_host_scoped_dropped")

// Connections proxied outside the tunnel. See [Impl.SetDirectEgressIPFunc].
var (
	metricDirectEgressConn      = clientmetric.NewCounter("netstack_direct_egress_conns")
	metricDirectEgressDialError = clientmetric.NewCounter("netstack_direct_egress_dial_errors")
	metricDirectEgressNoRoute   = clientmetric.NewCounter("netstack_direct_egress_no_route")
)

// shouldForwardToVia reports whether a flow to the 4via6 destination via may
// be forwarded to the embedded IPv4 target. The packet filter only sees the
// outer via address, so this is the sole check on the embedded target.
func (ns *Impl) shouldForwardToVia(via netip.Addr) bool {
	return ns.lb != nil && ns.lb.ShouldForwardToVia(via)
}

// shouldHandlePing returns whether or not netstack should handle an incoming
// ICMP echo request packet, and the IP address that should be pinged from this
// process. The IP address can be different from the destination in the packet
// if the destination is a 4via6 address.
func (ns *Impl) shouldHandlePing(p *packet.Parsed) (_ netip.Addr, ok bool) {
	if !p.IsEchoRequest() {
		return netip.Addr{}, false
	}

	destIP := p.Dst.Addr()

	// We need to handle pings for all 4via6 addresses, even if this
	// netstack instance normally isn't responsible for processing subnets.
	//
	// For example, on Linux, subnet router traffic could be handled via
	// tun+iptables rules for most packets, but we still need to handle
	// ICMP echo requests over 4via6 since the host networking stack
	// doesn't know what to do with a 4via6 address.
	//
	// shouldProcessInbound returns 'true' to say that we should process
	// all IPv6 packets with a destination address in the 'via' range, so
	// check before we check the "ProcessSubnets" boolean below.
	if viaRange.Contains(destIP) {
		// The input echo request was to a 4via6 address, which we cannot
		// simply ping as-is from this process. Translate the destination to an
		// IPv4 address, so that our relayed ping (in userPing) is pinging the
		// underlying destination IP.
		//
		// ICMPv4 and ICMPv6 are different protocols with different on-the-wire
		// representations, so normally you can't send an ICMPv6 message over
		// IPv4 and expect to get a useful result. However, in this specific
		// case things are safe because the 'userPing' function doesn't make
		// use of the input packet.
		unmapped := tsaddr.UnmapVia(destIP)
		if !ns.shouldForwardToVia(destIP) {
			// Don't relay pings to host-scoped targets: a relayed reply
			// would reveal which LAN addresses are reachable from this
			// node, aiding network reconnaissance.
			metricViaHostScopedDrop.Add(1)
			return netip.Addr{}, false
		}
		return unmapped, true
	}

	// If we get here, we don't do anything unless this netstack instance
	// is responsible for processing subnet traffic.
	if !ns.ProcessSubnets {
		return netip.Addr{}, false
	}

	// For non-4via6 addresses, we don't handle pings if they're destined
	// for a Tailscale IP.
	if tsaddr.IsTailscaleIP(destIP) {
		return netip.Addr{}, false
	}

	// This netstack instance is processing subnet traffic, so handle the
	// ping ourselves.
	return destIP, true
}

func netaddrIPFromNetstackIP(s tcpip.Address) netip.Addr {
	switch s.Len() {
	case 4:
		return netip.AddrFrom4(s.As4())
	case 16:
		return netip.AddrFrom16(s.As16()).Unmap()
	}
	return netip.Addr{}
}

var (
	ipv4Loopback = netip.MustParseAddr("127.0.0.1")
	ipv6Loopback = netip.MustParseAddr("::1")
)

func (ns *Impl) acceptTCP(r *tcp.ForwarderRequest) {
	reqDetails := r.ID()
	if debugNetstack() {
		ns.logf("[v2] TCP ForwarderRequest: %s", stringifyTEI(reqDetails))
	}
	clientRemoteIP := netaddrIPFromNetstackIP(reqDetails.RemoteAddress)
	if !clientRemoteIP.IsValid() {
		ns.logf("invalid RemoteAddress in TCP ForwarderRequest: %s", stringifyTEI(reqDetails))
		r.Complete(true) // sends a RST
		return
	}

	// After we've returned from this function or have otherwise reached a
	// non-pending state, decrement the per-client in-flight count and
	// remove this endpoint from our packet tracking map so future TCP
	// connections aren't dropped.
	inFlightCompleted := false
	tei := r.ID()
	defer func() {
		if !inFlightCompleted {
			ns.decrementInFlightTCPForward(tei, clientRemoteIP)
		}
	}()

	clientRemotePort := reqDetails.RemotePort
	clientRemoteAddrPort := netip.AddrPortFrom(clientRemoteIP, clientRemotePort)

	dialIP := netaddrIPFromNetstackIP(reqDetails.LocalAddress)
	isTailscaleIP := tsaddr.IsTailscaleIP(dialIP)
	isLocal := ns.isLocalIP(dialIP) // i.e. not a subnet routed or 4via6 target

	dstAddrPort := netip.AddrPortFrom(dialIP, reqDetails.LocalPort)

	isVia := viaRange.Contains(dialIP)
	var viaIP netip.Addr
	if isVia {
		isTailscaleIP = false
		viaIP = dialIP
		dialIP = tsaddr.UnmapVia(dialIP)
	}

	defer func() {
		if !isTailscaleIP {
			// if this is a subnet IP, we added this in before the TCP handshake
			// so netstack is happy TCP-handshaking as a subnet IP
			ns.removeSubnetAddress(dialIP)
		}
	}()

	if isVia && !ns.shouldForwardToVia(viaIP) {
		// Refuse host-scoped 4via6 targets with a RST
		metricViaHostScopedDrop.Add(1)
		ns.logf("netstack: rejecting TCP connection to host-scoped 4via6 target %v from %v",
			netip.AddrPortFrom(dialIP, reqDetails.LocalPort), clientRemoteAddrPort)
		r.Complete(true) // sends a RST
		return
	}

	var wq waiter.Queue

	// We can't actually create the endpoint or complete the inbound
	// request until we're sure that the connection can be handled by this
	// endpoint. This function sets up the TCP connection and should be
	// called immediately before a connection is handled.
	getConnOrReset := func(opts ...tcpip.SettableSocketOption) *gonet.TCPConn {
		ep, err := r.CreateEndpoint(&wq)
		if err != nil {
			ns.logf("CreateEndpoint error for %s: %v", stringifyTEI(reqDetails), err)
			r.Complete(true) // sends a RST
			return nil
		}
		r.Complete(false)
		for _, opt := range opts {
			ep.SetSockOpt(opt)
		}
		// SetKeepAlive so that idle connections to peers that have forgotten about
		// the connection or gone completely offline eventually time out.
		// Applications might be setting this on a forwarded connection, but from
		// userspace we can not see those, so the best we can do is to always
		// perform them with conservative timing.
		// Netstack defaults match the Linux defaults and result in a little over
		// two hours before the socket is closed due to keepalive. Operators can
		// shorten the timers with TS_NETSTACK_KEEPALIVE_IDLE and
		// TS_NETSTACK_KEEPALIVE_INTERVAL (see netstackKeepaliveIdle); the
		// defaults are left unchanged because the long timers are low-impact for
		// battery-powered peers and this has broad implications in userspace
		// mode (lingering connections to fork-style daemons, etc). See
		// tailscale/tailscale#4522.
		if d := netstackKeepaliveIdle(); d > 0 {
			idle := tcpip.KeepaliveIdleOption(d)
			if err := ep.SetSockOpt(&idle); err != nil {
				ns.logf("netstack: SetSockOpt(KeepaliveIdle=%v) failed: %v", d, err)
			}
		}
		if d := netstackKeepaliveInterval(); d > 0 {
			intvl := tcpip.KeepaliveIntervalOption(d)
			if err := ep.SetSockOpt(&intvl); err != nil {
				ns.logf("netstack: SetSockOpt(KeepaliveInterval=%v) failed: %v", d, err)
			}
		}
		ep.SocketOptions().SetKeepAlive(true)

		// This function is called when we're ready to use the
		// underlying connection, and thus it's no longer in a
		// "in-flight" state; decrement our per-client limit right now,
		// and tell the defer in acceptTCP that it doesn't need to do
		// so upon return.
		ns.decrementInFlightTCPForward(tei, clientRemoteIP)
		inFlightCompleted = true

		// The ForwarderRequest.CreateEndpoint above asynchronously
		// starts the TCP handshake. Note that the gonet.TCPConn
		// methods c.RemoteAddr() and c.LocalAddr() will return nil
		// until the handshake actually completes. But we have the
		// remote address in reqDetails instead, so we don't use
		// gonet.TCPConn.RemoteAddr. The byte copies in both
		// directions to/from the gonet.TCPConn in forwardTCP will
		// block until the TCP handshake is complete.
		return gonet.NewTCPConn(&wq, ep)
	}

	// Local Services (DNS and WebDAV)
	hittingServiceIP := dialIP == serviceIP || dialIP == serviceIPv6
	hittingDNS := hittingServiceIP && reqDetails.LocalPort == 53
	if hittingDNS {
		c := getConnOrReset()
		if c == nil {
			return
		}
		addrPort := netip.AddrPortFrom(clientRemoteIP, reqDetails.RemotePort)
		go ns.dns.HandleTCPConn(c, addrPort)
		return
	}

	if ns.lb != nil {
		handler, opts := ns.lb.TCPHandlerForDst(clientRemoteAddrPort, dstAddrPort)
		if handler != nil {
			c := getConnOrReset(opts...) // will send a RST if it fails
			if c == nil {
				return
			}
			handler(c)
			return
		}
	}

	if ns.GetTCPHandlerForFlow != nil {
		handler, ok := ns.GetTCPHandlerForFlow(clientRemoteAddrPort, dstAddrPort)
		if ok {
			if handler == nil {
				r.Complete(true)
				return
			}
			c := getConnOrReset() // will send a RST if it fails
			if c == nil {
				return
			}
			handler(c)
			return
		}
	}
	switch {
	case hittingServiceIP && ns.isLoopbackPort(reqDetails.LocalPort):
		if dialIP == serviceIPv6 {
			dialIP = ipv6Loopback
		} else {
			dialIP = ipv4Loopback
		}
	case hittingServiceIP:
		// TCP to the Tailscale service IP on a port we don't serve
		// (anything other than DNS/53, web client/80, Taildrive/8080,
		// or the debug loopback port handled above). handleLocalPackets
		// absorbs all quad-100 traffic into netstack to prevent it
		// from leaking to WireGuard peers as noisy "open-conn-track:
		// timeout opening ...; no associated peer node" log lines
		// (see the comment there).
		//
		// Without this explicit guard, execution would fall through
		// to the isTailscaleIP case below (quad-100 is in the
		// tailscale IP range), rewriting the dial target to
		// 127.0.0.1:<port> and forwardTCP'ing the connection onto
		// whatever random service happens to be listening on the
		// host's loopback at that port. Reject cleanly with a RST
		// here instead.
		r.Complete(true) // sends a RST
		return
	case ns.isVIPServiceIP(dialIP):
		// TCP to a VIP service IP on a port the service does not serve. A served
		// port returns early above (TCPHandlerForDst is non-nil), so reaching here
		// means this node has no serve handler for this port. Don't fall through
		// to the isTailscaleIP case below (a VIP is in the Tailscale IP range),
		// which would rewrite the dial target to 127.0.0.1:<port> and forwardTCP
		// the connection onto whatever unrelated service happens to be listening
		// on the host's loopback at that port — reachable via the service IP by
		// any peer, even one granted access only to the service. Reject with a RST.
		r.Complete(true) // sends a RST
		return
	case isTailscaleIP:
		dialIP = ipv4Loopback
	}
	dialAddr := netip.AddrPortFrom(dialIP, uint16(reqDetails.LocalPort))

	// Only this machine's own connections are proxied outside the tunnel.
	directEgress := ns.isLocalIP(clientRemoteIP) && ns.isDirectEgressIP(dialIP)

	if !ns.forwardTCP(getConnOrReset, clientRemoteIP, &wq, dialAddr, isLocal, directEgress) {
		r.Complete(true) // sends a RST
	}
}

func (ns *Impl) forwardTCP(getClient func(...tcpip.SettableSocketOption) *gonet.TCPConn, clientRemoteIP netip.Addr, wq *waiter.Queue, dialAddr netip.AddrPort, isLocal, directEgress bool) (handled bool) {
	dialAddrStr := dialAddr.String()
	if debugNetstack() {
		ns.logf("[v2] netstack: forwarding incoming connection to %s", dialAddrStr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.EventHUp) // TODO(bradfitz): right EventMask?
	wq.EventRegister(&waitEntry)
	defer wq.EventUnregister(&waitEntry)
	done := make(chan bool)
	// netstack doesn't close the notification channel automatically if there was no
	// hup signal, so we close done after we're done to not leak the goroutine below.
	defer close(done)
	go func() {
		select {
		case <-notifyCh:
			if debugNetstack() {
				ns.logf("[v2] netstack: forwardTCP notifyCh fired; canceling context for %s", dialAddrStr)
			}
		case <-done:
		}
		cancel()
	}()

	// Attempt to dial the outbound connection before we accept the inbound one.
	var dialFunc netx.DialFunc
	switch {
	case ns.forwardDialFunc != nil:
		dialFunc = ns.forwardDialFunc
	case directEgress:
		if !ns.canDialOutsideTunnel(ctx, dialAddr) {
			metricDirectEgressNoRoute.Add(1)
			ns.logf("[v1] netstack: not proxying connection to %v: no route outside the tunnel", dialAddr)
			return false
		}
		// A plain socket would follow the OS routes back into the tunnel.
		dialFunc = ns.dialer.SystemDial
	default:
		var stdDialer net.Dialer
		dialFunc = stdDialer.DialContext
	}
	// closeConns, once set, closes both ends of a direct egress connection.
	var closeConns syncs.AtomicValue[func()]
	if directEgress {
		remove, ok := ns.addDirectEgressConn(&directEgressConn{
			dst: dialAddr,
			close: func() {
				cancel()
				if f := closeConns.Load(); f != nil {
					go f()
				}
			},
		})
		if !ok {
			return false
		}
		defer remove()
	}

	// TODO: this is racy, dialing before we register our local address. See
	// https://github.com/tailscale/tailscale/issues/1616.
	backend, err := dialFunc(ctx, "tcp", dialAddrStr)
	if err != nil {
		if directEgress {
			metricDirectEgressDialError.Add(1)
		}
		ns.logf("netstack: could not connect to local backend server at %s: %v", dialAddr.String(), err)
		return
	}
	defer backend.Close()
	if directEgress {
		metricDirectEgressConn.Add(1)
		if onConn := ns.atomicOnDirectEgressConnFunc.Load(); onConn != nil {
			if onClose := onConn(dialAddr); onClose != nil {
				defer onClose()
			}
		}
	}

	backendLocalAddr := backend.LocalAddr().(*net.TCPAddr)
	backendLocalIPPort := netaddr.Unmap(backendLocalAddr.AddrPort())
	if isLocal {
		if err := ns.pm.RegisterIPPortIdentity("tcp", backendLocalIPPort, clientRemoteIP); err != nil {
			ns.logf("netstack: could not register TCP mapping %s: %v", backendLocalIPPort, err)
			return
		}
		defer ns.pm.UnregisterIPPortIdentity("tcp", backendLocalIPPort)
	}

	// If we get here, either the getClient call below will succeed and
	// return something we can Close, or it will fail and will properly
	// respond to the client with a RST. Either way, the caller no longer
	// needs to clean up the client connection.
	handled = true

	// We dialed the connection; we can complete the client's TCP handshake.
	client := getClient()
	if client == nil {
		return
	}
	defer client.Close()
	if directEgress {
		closeConns.Store(func() {
			backend.Close()
			client.Close()
		})
		if ctx.Err() != nil {
			// Closed before closeConns was set.
			return
		}
	}

	// [pipetcp.Pipe] requires its destination to support TCP half-closing.
	// As of 2025-07-03, backend is always either a net.TCPConn
	// from stdDialer.DialContext (which has the requisite functions),
	// or nil from hangDialer in tests (in which case we would have
	// errored out by now), so if we get here, backend should support
	// half-closing.
	// client is a [*gonet.TCPConn], which supports half-closing.
	err = pipetcp.Pipe(backend, client)
	if err != nil {
		ns.logf("proxy connection closed with error: %v", err)
	}
	ns.logf("[v2] netstack: forwarder connection to %s closed", dialAddrStr)
	return
}

// canDialOutsideTunnel reports whether a tailscaled socket to dst is routed
// outside the tunnel. It isn't if this machine has no other route to dst,
// such as to an IPv6 address on an IPv4-only network: the socket is then
// left unbound, and its packets would come back to be proxied again.
func (ns *Impl) canDialOutsideTunnel(ctx context.Context, dst netip.AddrPort) bool {
	// Connecting a UDP socket picks its route and source address
	// without sending anything.
	c, err := ns.dialer.SystemDial(ctx, "udp", dst.String())
	if err != nil {
		return false
	}
	defer c.Close()
	src, ok := c.LocalAddr().(*net.UDPAddr)
	return ok && !ns.isLocalIP(src.AddrPort().Addr().Unmap())
}

// ListenPacket listens for incoming packets for the given network and address.
// Address must be of the form "ip:port" or "[ip]:port".
//
// As of 2024-05-18, only udp4 and udp6 are supported.
func (ns *Impl) ListenPacket(network, address string) (net.PacketConn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, fmt.Errorf("netstack: ParseAddrPort(%q): %w", address, err)
	}

	var networkProto tcpip.NetworkProtocolNumber
	switch network {
	case "udp":
		return nil, fmt.Errorf("netstack: udp not supported; use udp4 or udp6")
	case "udp4":
		networkProto = ipv4.ProtocolNumber
		if !ap.Addr().Is4() {
			return nil, fmt.Errorf("netstack: udp4 requires an IPv4 address")
		}
	case "udp6":
		networkProto = ipv6.ProtocolNumber
		if !ap.Addr().Is6() {
			return nil, fmt.Errorf("netstack: udp6 requires an IPv6 address")
		}
	default:
		return nil, fmt.Errorf("netstack: unsupported network %q", network)
	}
	var wq waiter.Queue
	ep, nserr := ns.ipstack.NewEndpoint(udp.ProtocolNumber, networkProto, &wq)
	if nserr != nil {
		return nil, fmt.Errorf("netstack: NewEndpoint: %v", nserr)
	}
	localAddress := tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()),
		Port: ap.Port(),
	}
	if err := ep.Bind(localAddress); err != nil {
		ep.Close()
		return nil, fmt.Errorf("netstack: Bind(%v): %v", localAddress, err)
	}
	return gonet.NewUDPConn(&wq, ep), nil
}

// ListenTCP listens for TCP connections on the given address.
func (ns *Impl) ListenTCP(network, address string) (*gonet.TCPListener, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return nil, fmt.Errorf("netstack: ParseAddrPort(%q): %w", address, err)
	}

	var networkProto tcpip.NetworkProtocolNumber
	switch network {
	case "tcp4":
		networkProto = ipv4.ProtocolNumber
		if ap.Addr().IsValid() && !ap.Addr().Is4() {
			return nil, fmt.Errorf("netstack: tcp4 requires an IPv4 address")
		}
	case "tcp6":
		networkProto = ipv6.ProtocolNumber
		if ap.Addr().IsValid() && !ap.Addr().Is6() {
			return nil, fmt.Errorf("netstack: tcp6 requires an IPv6 address")
		}
	default:
		return nil, fmt.Errorf("netstack: unsupported network %q", network)
	}

	localAddress := tcpip.FullAddress{
		NIC:  nicID,
		Port: ap.Port(),
	}
	if ap.Addr().IsValid() && !ap.Addr().IsUnspecified() {
		localAddress.Addr = tcpip.AddrFromSlice(ap.Addr().AsSlice())
	}

	return gonet.ListenTCP(ns.ipstack, localAddress, networkProto)
}

// acceptUDPNoICMP wraps acceptUDP to satisfy udp.ForwarderHandler.
// A gvisor bump from 9414b50a to 573d5e71 on 2026-02-27 changed
// udp.ForwarderHandler from func(*ForwarderRequest) to
// func(*ForwarderRequest) bool, where returning false means unhandled
// and causes gvisor to send an ICMP port unreachable. Previously there
// was no such distinction and all packets were implicitly treated as
// handled. Always returning true preserves the old behavior of silently
// dropping packets we don't service rather than sending ICMP errors.
func (ns *Impl) acceptUDPNoICMP(r *udp.ForwarderRequest) bool {
	ns.acceptUDP(r)
	return true
}

func (ns *Impl) acceptUDP(r *udp.ForwarderRequest) {
	sess := r.ID()
	if debugNetstack() {
		ns.logf("[v2] UDP ForwarderRequest: %v", stringifyTEI(sess))
	}
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		ns.logf("acceptUDP: could not create endpoint: %v", err)
		return
	}
	dstAddr, ok := ipPortOfNetstackAddr(sess.LocalAddress, sess.LocalPort)
	if !ok {
		ep.Close()
		return
	}
	srcAddr, ok := ipPortOfNetstackAddr(sess.RemoteAddress, sess.RemotePort)
	if !ok {
		ep.Close()
		return
	}

	// Handle magicDNS and loopback traffic (via UDP) here.
	if dst := dstAddr.Addr(); dst == serviceIP || dst == serviceIPv6 {
		switch {
		case dstAddr.Port() == 53:
			c := gonet.NewUDPConn(&wq, ep)
			go ns.handleMagicDNSUDP(srcAddr, c)
			return
		case ns.isLoopbackPort(dstAddr.Port()):
			if dst == serviceIPv6 {
				dstAddr = netip.AddrPortFrom(ipv6Loopback, dstAddr.Port())
			} else {
				dstAddr = netip.AddrPortFrom(ipv4Loopback, dstAddr.Port())
			}
		default:
			ep.Close()
			return // Only MagicDNS and loopback traffic runs on the service IPs for now.
		}
	}

	if get := ns.GetUDPHandlerForFlow; get != nil {
		h, intercept := get(srcAddr, dstAddr)
		if intercept {
			if h == nil {
				ep.Close()
				return
			}
			go h(gonet.NewUDPConn(&wq, ep))
			return
		}
	}

	c := gonet.NewUDPConn(&wq, ep)
	go ns.forwardUDP(c, srcAddr, dstAddr)
}

// Buffer pool for forwarding UDP packets. Implementations are advised not to
// exceed 512 bytes per DNS request due to fragmenting but in reality can and do
// send much larger packets, so use the maximum possible UDP packet size.
var udpBufPool = &sync.Pool{
	New: func() any {
		b := make([]byte, maxUDPPacketSize)
		return &b
	},
}

func (ns *Impl) handleMagicDNSUDP(srcAddr netip.AddrPort, c *gonet.UDPConn) {
	// Packets are being generated by the local host, so there should be
	// very, very little latency. 150ms was chosen as something of an upper
	// bound on resource usage, while hopefully still being long enough for
	// a heavily loaded system.
	const readDeadline = 150 * time.Millisecond

	defer c.Close()

	bufp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bufp)
	q := *bufp

	// libresolv from glibc is quite adamant that transmitting multiple DNS
	// requests down the same UDP socket is valid. To support this, we read
	// in a loop (with a tight deadline so we don't chew too many resources).
	//
	// See: https://github.com/bminor/glibc/blob/f7fbb99652eceb1b6b55e4be931649df5946497c/resolv/res_send.c#L995
	for {
		c.SetReadDeadline(time.Now().Add(readDeadline))
		n, _, err := c.ReadFrom(q)
		if err != nil {
			if oe, ok := err.(*net.OpError); !(ok && oe.Timeout()) {
				ns.logf("dns udp read: %v", err) // log non-timeout errors
			}
			return
		}
		resp, err := ns.dns.Query(context.Background(), q[:n], "udp", srcAddr)
		if err != nil {
			ns.logf("dns udp query: %v", err)
			return
		}
		c.Write(resp)
	}
}

// forwardUDP proxies between client (with addr clientAddr) and dstAddr.
//
// dstAddr may be either a local Tailscale IP, in which we case we proxy to
// 127.0.0.1, or any other IP (from an advertised subnet), in which case we
// proxy to it directly.
func (ns *Impl) forwardUDP(client *gonet.UDPConn, clientAddr, dstAddr netip.AddrPort) {
	port, srcPort := dstAddr.Port(), clientAddr.Port()
	if debugNetstack() {
		ns.logf("[v2] netstack: forwarding incoming UDP connection on port %v", port)
	}

	var backendListenAddr *net.UDPAddr
	var backendRemoteAddr *net.UDPAddr
	isLocal := ns.isLocalIP(dstAddr.Addr())
	isLoopback := dstAddr.Addr() == ipv4Loopback || dstAddr.Addr() == ipv6Loopback
	if isLocal {
		backendRemoteAddr = &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(port)}
		backendListenAddr = &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(srcPort)}
	} else if isLoopback {
		ip := net.IP(ipv4Loopback.AsSlice())
		if dstAddr.Addr() == ipv6Loopback {
			ip = ipv6Loopback.AsSlice()
		}
		backendRemoteAddr = &net.UDPAddr{IP: ip, Port: int(port)}
		backendListenAddr = &net.UDPAddr{IP: ip, Port: int(srcPort)}
	} else {
		if dstIP := dstAddr.Addr(); viaRange.Contains(dstIP) {
			if !ns.shouldForwardToVia(dstIP) {
				// Close the client endpoint: the guard is attacker-triggerable
				// per packet, so a bare return would leak gVisor endpoints.
				metricViaHostScopedDrop.Add(1)
				ns.logf("netstack: dropping UDP flow to host-scoped 4via6 target %v from %v",
					netip.AddrPortFrom(tsaddr.UnmapVia(dstIP), dstAddr.Port()), clientAddr)
				client.Close()
				return
			}
			dstAddr = netip.AddrPortFrom(tsaddr.UnmapVia(dstIP), dstAddr.Port())
		}
		backendRemoteAddr = net.UDPAddrFromAddrPort(dstAddr)
		if dstAddr.Addr().Is4() {
			backendListenAddr = &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: int(srcPort)}
		} else {
			backendListenAddr = &net.UDPAddr{IP: net.ParseIP("::"), Port: int(srcPort)}
		}
	}

	backendConn, err := net.ListenUDP("udp", backendListenAddr)
	if err != nil {
		ns.logf("netstack: could not bind local port %v: %v, trying again with random port", backendListenAddr.Port, err)
		backendListenAddr.Port = 0
		backendConn, err = net.ListenUDP("udp", backendListenAddr)
		if err != nil {
			ns.logf("netstack: could not create UDP socket, preventing forwarding to %v: %v", dstAddr, err)
			return
		}
	}
	backendLocalAddr := backendConn.LocalAddr().(*net.UDPAddr)

	backendLocalIPPort := netip.AddrPortFrom(backendListenAddr.AddrPort().Addr().Unmap().WithZone(backendLocalAddr.Zone), backendLocalAddr.AddrPort().Port())
	if !backendLocalIPPort.IsValid() {
		ns.logf("could not get backend local IP:port from %v:%v", backendLocalAddr.IP, backendLocalAddr.Port)
	}
	if isLocal {
		if err := ns.pm.RegisterIPPortIdentity("udp", backendLocalIPPort, clientAddr.Addr()); err != nil {
			ns.logf("netstack: could not register UDP mapping %s: %v", backendLocalIPPort, err)
			return
		}
	}
	ctx, cancel := context.WithCancel(context.Background())

	idleTimeout := 2 * time.Minute
	if port == 53 {
		// Make DNS packet copies time out much sooner.
		//
		// TODO(bradfitz): make DNS queries over UDP forwarding even
		// cheaper by adding an additional idleTimeout post-DNS-reply.
		// For instance, after the DNS response goes back out, then only
		// wait a few seconds (or zero, really)
		idleTimeout = 30 * time.Second
	}
	timer := time.AfterFunc(idleTimeout, func() {
		if isLocal {
			ns.pm.UnregisterIPPortIdentity("udp", backendLocalIPPort)
		}
		ns.logf("netstack: UDP session between %s and %s timed out", backendListenAddr, backendRemoteAddr)
		cancel()
		client.Close()
		backendConn.Close()
	})
	extend := func() {
		timer.Reset(idleTimeout)
	}
	startPacketCopy(ctx, cancel, client, net.UDPAddrFromAddrPort(clientAddr), backendConn, ns.logf, extend)
	startPacketCopy(ctx, cancel, backendConn, backendRemoteAddr, client, ns.logf, extend)
	if isLocal {
		// Wait for the copies to be done before decrementing the
		// subnet address count to potentially remove the route.
		<-ctx.Done()
		ns.removeSubnetAddress(dstAddr.Addr())
	}
}

func startPacketCopy(ctx context.Context, cancel context.CancelFunc, dst net.PacketConn, dstAddr net.Addr, src net.PacketConn, logf logger.Logf, extend func()) {
	if debugNetstack() {
		logf("[v2] netstack: startPacketCopy to %v (%T) from %T", dstAddr, dst, src)
	}
	go func() {
		defer cancel() // tear down the other direction's copy

		bufp := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufp)
		pkt := *bufp

		for {
			select {
			case <-ctx.Done():
				return
			default:
				n, srcAddr, err := src.ReadFrom(pkt)
				if err != nil {
					if ctx.Err() == nil {
						logf("read packet from %s failed: %v", srcAddr, err)
					}
					return
				}
				_, err = dst.WriteTo(pkt[:n], dstAddr)
				if err != nil {
					if ctx.Err() == nil {
						logf("write packet to %s failed: %v", dstAddr, err)
					}
					return
				}
				if debugNetstack() {
					logf("[v2] wrote UDP packet %s -> %s", srcAddr, dstAddr)
				}
				extend()
			}
		}
	}()
}

func stringifyTEI(tei stack.TransportEndpointID) string {
	localHostPort := net.JoinHostPort(tei.LocalAddress.String(), strconv.Itoa(int(tei.LocalPort)))
	remoteHostPort := net.JoinHostPort(tei.RemoteAddress.String(), strconv.Itoa(int(tei.RemotePort)))
	return fmt.Sprintf("%s -> %s", remoteHostPort, localHostPort)
}

func ipPortOfNetstackAddr(a tcpip.Address, port uint16) (ipp netip.AddrPort, ok bool) {
	if addr, ok := netip.AddrFromSlice(a.AsSlice()); ok {
		return netip.AddrPortFrom(addr, port), true
	}
	return netip.AddrPort{}, false
}

func readStatCounter(sc *tcpip.StatCounter) int64 {
	vv := sc.Value()
	if vv > math.MaxInt64 {
		return int64(math.MaxInt64)
	}
	return int64(vv)
}

// ExpVar returns an expvar variable suitable for registering with expvar.Publish.
func (ns *Impl) ExpVar() expvar.Var {
	m := new(metrics.Set)

	for q, name := range map[outboundQueue]string{
		outboundToWireGuard: "wireguard",
		outboundToHost:      "host",
		outboundLoopback:    "loopback",
	} {
		m.Set("counter_outbound_queue_full_dropped_packets_"+name, &ns.linkEP.queueFullDropped[q])
	}

	// Global metrics
	stats := ns.ipstack.Stats()
	m.Set("counter_dropped_packets", expvar.Func(func() any {
		return readStatCounter(stats.DroppedPackets)
	}))

	// IP statistics
	ipStats := ns.ipstack.Stats().IP
	ipMetrics := []struct {
		name  string
		field *tcpip.StatCounter
	}{
		{"packets_received", ipStats.PacketsReceived},
		{"valid_packets_received", ipStats.ValidPacketsReceived},
		{"disabled_packets_received", ipStats.DisabledPacketsReceived},
		{"invalid_destination_addresses_received", ipStats.InvalidDestinationAddressesReceived},
		{"invalid_source_addresses_received", ipStats.InvalidSourceAddressesReceived},
		{"packets_delivered", ipStats.PacketsDelivered},
		{"packets_sent", ipStats.PacketsSent},
		{"outgoing_packet_errors", ipStats.OutgoingPacketErrors},
		{"malformed_packets_received", ipStats.MalformedPacketsReceived},
		{"malformed_fragments_received", ipStats.MalformedFragmentsReceived},
		{"iptables_prerouting_dropped", ipStats.IPTablesPreroutingDropped},
		{"iptables_input_dropped", ipStats.IPTablesInputDropped},
		{"iptables_forward_dropped", ipStats.IPTablesForwardDropped},
		{"iptables_output_dropped", ipStats.IPTablesOutputDropped},
		{"iptables_postrouting_dropped", ipStats.IPTablesPostroutingDropped},
		{"option_timestamp_received", ipStats.OptionTimestampReceived},
		{"option_record_route_received", ipStats.OptionRecordRouteReceived},
		{"option_router_alert_received", ipStats.OptionRouterAlertReceived},
		{"option_unknown_received", ipStats.OptionUnknownReceived},
	}
	for _, metric := range ipMetrics {
		m.Set("counter_ip_"+metric.name, expvar.Func(func() any {
			return readStatCounter(metric.field)
		}))
	}

	// IP forwarding statistics
	fwdStats := ipStats.Forwarding
	fwdMetrics := []struct {
		name  string
		field *tcpip.StatCounter
	}{
		{"unrouteable", fwdStats.Unrouteable},
		{"exhausted_ttl", fwdStats.ExhaustedTTL},
		{"initializing_source", fwdStats.InitializingSource},
		{"link_local_source", fwdStats.LinkLocalSource},
		{"link_local_destination", fwdStats.LinkLocalDestination},
		{"packet_too_big", fwdStats.PacketTooBig},
		{"host_unreachable", fwdStats.HostUnreachable},
		{"extension_header_problem", fwdStats.ExtensionHeaderProblem},
		{"unexpected_multicast_input_interface", fwdStats.UnexpectedMulticastInputInterface},
		{"unknown_output_endpoint", fwdStats.UnknownOutputEndpoint},
		{"no_multicast_pending_queue_buffer_space", fwdStats.NoMulticastPendingQueueBufferSpace},
		{"outgoing_device_no_buffer_space", fwdStats.OutgoingDeviceNoBufferSpace},
		{"errors", fwdStats.Errors},
	}
	for _, metric := range fwdMetrics {
		m.Set("counter_ip_forward_"+metric.name, expvar.Func(func() any {
			return readStatCounter(metric.field)
		}))
	}

	// TCP metrics
	tcpStats := ns.ipstack.Stats().TCP
	tcpMetrics := []struct {
		name  string
		field *tcpip.StatCounter
	}{
		{"active_connection_openings", tcpStats.ActiveConnectionOpenings},
		{"passive_connection_openings", tcpStats.PassiveConnectionOpenings},
		{"established_resets", tcpStats.EstablishedResets},
		{"established_closed", tcpStats.EstablishedClosed},
		{"established_timeout", tcpStats.EstablishedTimedout},
		{"listen_overflow_syn_drop", tcpStats.ListenOverflowSynDrop},
		{"listen_overflow_ack_drop", tcpStats.ListenOverflowAckDrop},
		{"listen_overflow_syn_cookie_sent", tcpStats.ListenOverflowSynCookieSent},
		{"listen_overflow_syn_cookie_rcvd", tcpStats.ListenOverflowSynCookieRcvd},
		{"listen_overflow_invalid_syn_cookie_rcvd", tcpStats.ListenOverflowInvalidSynCookieRcvd},
		{"failed_connection_attempts", tcpStats.FailedConnectionAttempts},
		{"valid_segments_received", tcpStats.ValidSegmentsReceived},
		{"invalid_segments_received", tcpStats.InvalidSegmentsReceived},
		{"segments_sent", tcpStats.SegmentsSent},
		{"segment_send_errors", tcpStats.SegmentSendErrors},
		{"resets_sent", tcpStats.ResetsSent},
		{"resets_received", tcpStats.ResetsReceived},
		{"retransmits", tcpStats.Retransmits},
		{"fast_recovery", tcpStats.FastRecovery},
		{"sack_recovery", tcpStats.SACKRecovery},
		{"tlp_recovery", tcpStats.TLPRecovery},
		{"slow_start_retransmits", tcpStats.SlowStartRetransmits},
		{"fast_retransmit", tcpStats.FastRetransmit},
		{"timeouts", tcpStats.Timeouts},
		{"checksum_errors", tcpStats.ChecksumErrors},
		{"failed_port_reservations", tcpStats.FailedPortReservations},
		{"segments_acked_with_dsack", tcpStats.SegmentsAckedWithDSACK},
		{"spurious_recovery", tcpStats.SpuriousRecovery},
		{"spurious_rto_recovery", tcpStats.SpuriousRTORecovery},
		{"forward_max_in_flight_drop", tcpStats.ForwardMaxInFlightDrop},
	}
	for _, metric := range tcpMetrics {
		m.Set("counter_tcp_"+metric.name, expvar.Func(func() any {
			return readStatCounter(metric.field)
		}))
	}
	m.Set("gauge_tcp_current_established", expvar.Func(func() any {
		return readStatCounter(tcpStats.CurrentEstablished)
	}))
	m.Set("gauge_tcp_current_connected", expvar.Func(func() any {
		return readStatCounter(tcpStats.CurrentConnected)
	}))

	// UDP metrics
	udpStats := ns.ipstack.Stats().UDP
	udpMetrics := []struct {
		name  string
		field *tcpip.StatCounter
	}{
		{"packets_received", udpStats.PacketsReceived},
		{"unknown_port_errors", udpStats.UnknownPortErrors},
		{"receive_buffer_errors", udpStats.ReceiveBufferErrors},
		{"malformed_packets_received", udpStats.MalformedPacketsReceived},
		{"packets_sent", udpStats.PacketsSent},
		{"packet_send_errors", udpStats.PacketSendErrors},
		{"checksum_errors", udpStats.ChecksumErrors},
	}
	for _, metric := range udpMetrics {
		m.Set("counter_udp_"+metric.name, expvar.Func(func() any {
			return readStatCounter(metric.field)
		}))
	}

	// Export gauges that show the current TCP forwarding limits.
	m.Set("gauge_tcp_forward_in_flight_limit", expvar.Func(func() any {
		return maxInFlightConnectionAttempts()
	}))
	m.Set("gauge_tcp_forward_in_flight_per_client_limit", expvar.Func(func() any {
		return maxInFlightConnectionAttemptsPerClient()
	}))

	// This metric tracks the number of in-flight TCP forwarding
	// connections that are "in-flight"–i.e. waiting to complete.
	m.Set("gauge_tcp_forward_in_flight", expvar.Func(func() any {
		ns.mu.Lock()
		defer ns.mu.Unlock()

		var sum int64
		for _, n := range ns.connsInFlightByClient {
			sum += int64(n)
		}
		return sum
	}))

	m.Set("counter_tcp_forward_max_in_flight_per_client_drop", &ns.forwardInFlightPerClientDropped)

	// This metric tracks how many (if any) of the per-client limit on
	// in-flight TCP forwarding requests have been reached.
	m.Set("gauge_tcp_forward_in_flight_per_client_limit_reached", expvar.Func(func() any {
		ns.mu.Lock()
		defer ns.mu.Unlock()

		limit := maxInFlightConnectionAttemptsPerClient()

		var count int64
		for _, n := range ns.connsInFlightByClient {
			if n == limit {
				count++
			}
		}
		return count
	}))

	return m
}

// windowsPingOutputIsSuccess reports whether the ping.exe output b contains a
// success ping response for ip.
//
// See https://github.com/tailscale/tailscale/issues/13654
//
// TODO(bradfitz,nickkhyl): delete this and use the proper Windows APIs.
func windowsPingOutputIsSuccess(ip netip.Addr, b []byte) bool {
	// Look for a line that contains " <ip>: " and then three equal signs.
	// As a special case, the 2nd equal sign may be a '<' character
	// for sub-millisecond pings.
	// This heuristic seems to match the ping.exe output in any language.
	sub := fmt.Appendf(nil, " %s: ", ip)

	eqSigns := func(bb []byte) (n int) {
		for _, b := range bb {
			if b == '=' || (b == '<' && n == 1) {
				n++
			}
		}
		return
	}

	for len(b) > 0 {
		var line []byte
		line, b, _ = bytes.Cut(b, []byte("\n"))
		if _, rest, ok := bytes.Cut(line, sub); ok && eqSigns(rest) == 3 {
			return true
		}
	}
	return false
}
