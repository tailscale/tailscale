// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"go4.org/netipx"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
	"tailscale.com/ipn"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netx"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsdial"
	"tailscale.com/net/tstun"
	"tailscale.com/proxymap"
	"tailscale.com/tsd"
	"tailscale.com/tstest"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/views"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/magicsock"
)

// addSubnetTestLink gives the client a directly connected route on its own
// NIC. gVisor selects the NIC for each dial from the destination address.
func addSubnetTestLink(t testing.TB, s *stack.Stack, id tcpip.NICID, addr netip.Addr, route netip.Prefix) *channel.Endpoint {
	t.Helper()
	ep := channel.New(64, 1280, "")
	if err := s.CreateNIC(id, ep); err != nil {
		t.Fatal(err)
	}
	pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4(addr.As4()).WithPrefix()}
	if err := s.AddProtocolAddress(id, pa, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.AddRoute(tcpip.Route{Destination: ipPrefixToAddressWithPrefix(route).Subnet(), NIC: id})
	return ep
}

func newSubnetTestRouter(t testing.TB, userspace bool, acl *filter.Filter, dial netx.DialFunc) *Impl {
	t.Helper()
	logf := tstest.WhileTestRunningLogger(t)
	w := tstun.Wrap(logf, tstun.NewFake(), new(usermetric.Registry), eventbustest.NewBus(t))
	t.Cleanup(func() { w.Close() })
	ns, err := Create(logf, w, &struct{ wgengine.Engine }{}, new(magicsock.Conn), new(tsdial.Dialer), nil, new(proxymap.Mapper))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ns.Close() })
	ns.ProcessLocalIPs = userspace
	ns.ProcessSubnets = userspace
	ns.forwardDialFunc = dial
	w.SetFilter(acl)
	if err := ns.Start(nil); err != nil {
		t.Fatal(err)
	}
	w.Start()
	return ns
}

// deliverSubnetTestPacket carries one client packet across the in-memory
// WireGuard link and through the router's real tstun ingress filter.
func deliverSubnetTestPacket(ctx context.Context, ep *channel.Endpoint, w *tstun.Wrapper) error {
	pkt := ep.ReadContext(ctx)
	if pkt == nil {
		return ctx.Err()
	}
	v := pkt.ToView()
	pkt.DecRef()
	defer v.Release()
	_, err := w.Write([][]byte{v.AsSlice()}, 0)
	return err
}

func connectSubnetTestRouter(t testing.TB, ep *channel.Endpoint, w *tstun.Wrapper) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	var pumps sync.WaitGroup
	pumps.Go(func() {
		for {
			if err := deliverSubnetTestPacket(ctx, ep, w); err != nil {
				if ctx.Err() == nil {
					t.Errorf("router ingress: %v", err)
				}
				return
			}
		}
	})
	pumps.Go(func() {
		q := w.InjectionQueue()
		slab := make([]byte, tstun.MaxPacketSize+2*tun.ReadPacketSpacing)
		packets := make([]tun.ReadPacket, w.BatchSize())
		for {
			n, err := q.Read(slab, packets)
			if err != nil {
				if ctx.Err() == nil {
					t.Errorf("router egress: %v", err)
				}
				return
			}
			for _, p := range packets[:n] {
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(slab[p.Offset : p.Offset+p.Size])})
				ep.InjectInbound(ipv4.ProtocolNumber, pkt)
				pkt.DecRef()
			}
		}
	})
	t.Cleanup(func() {
		cancel()
		w.Close()
		pumps.Wait()
	})
}

func subnetTestLAN() *netmon.State {
	return &netmon.State{
		Interface:    map[string]netmon.Interface{"lan0": {Interface: &net.Interface{Name: "lan0", Index: 1, Flags: net.FlagUp | net.FlagBroadcast}}},
		InterfaceIPs: map[string][]netip.Prefix{"lan0": {netip.MustParsePrefix("192.168.0.1/24")}},
	}
}

func TestIPv4SubnetMappingForwarding(t *testing.T) {
	t.Run("Userspace", func(t *testing.T) { testIPv4SubnetMappingForwarding(t, true) })
	t.Run("TUN", func(t *testing.T) { testIPv4SubnetMappingForwarding(t, false) })
}

func testIPv4SubnetMappingForwarding(t *testing.T, userspace bool) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	real := netip.MustParsePrefix("192.168.0.0/24")
	siteA := netip.MustParsePrefix("192.168.23.0/24")
	siteB := netip.MustParsePrefix("192.168.24.0/24")
	virtualA := netip.MustParseAddrPort("192.168.23.42:443")
	virtualB := netip.MustParseAddrPort("192.168.24.42:443")
	backend := netip.MustParseAddrPort("192.168.0.42:443")
	clientIP := netip.MustParseAddr("100.101.102.103")
	ordinary := netip.MustParseAddrPort("192.0.2.42:443")

	client := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	t.Cleanup(func() { client.Close(); client.Wait() })
	// Keep the receive window smaller than the transfer spanning a refresh.
	if err := client.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 8192, Max: 8192}); err != nil {
		t.Fatal(err)
	}
	localLink := addSubnetTestLink(t, client, 1, netip.MustParseAddr("192.168.0.7"), real)
	linkA := addSubnetTestLink(t, client, 2, clientIP, siteA)
	linkB := addSubnetTestLink(t, client, 3, clientIP, siteB)

	acl := func(subnet netip.Prefix) *filter.Filter {
		var local netipx.IPSetBuilder
		local.AddPrefix(subnet)
		local.Add(ordinary.Addr())
		ips, err := local.IPSet()
		check(err)
		return filter.New([]filter.Match{{
			IPProto: views.SliceOf([]ipproto.Proto{ipproto.TCP, ipproto.UDP}),
			Srcs:    []netip.Prefix{netip.PrefixFrom(clientIP, 32)},
			Dsts: []filter.NetPortRange{
				{Net: netip.PrefixFrom(virtualA.Addr(), 32), Ports: filter.PortRange{First: 443, Last: 443}},
				{Net: netip.PrefixFrom(ordinary.Addr(), 32), Ports: filter.PortRange{First: 443, Last: 443}},
			},
		}}, nil, ips, ips, nil, t.Logf)
	}

	loopback := net.IPv4(127, 0, 0, 1)
	tcpBackend, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: loopback})
	check(err)
	defer tcpBackend.Close()
	udpBackend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: loopback})
	check(err)
	defer udpBackend.Close()

	lan := subnetTestLAN()
	cfgA := tsd.SubnetMappingConfig{Mapping: ipn.SubnetMapping{Virtual: siteA, Real: real}, ProfileID: "profile-a", NodeID: 1, Active: true}
	cfgB := tsd.SubnetMappingConfig{Mapping: ipn.SubnetMapping{Virtual: siteB, Real: real}, ProfileID: "profile-b", NodeID: 2, Active: true}
	var aDials, bDials atomic.Int32
	ordinaryDial := make(chan struct{}, 1)
	udpSocket := make(chan net.Conn, 1)
	routerA := newSubnetTestRouter(t, userspace, acl(siteA), func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == ordinary.String() {
			ordinaryDial <- struct{}{}
			return nil, errors.New("ordinary subnet test dial")
		}
		aDials.Add(1)
		if address != backend.String() {
			return nil, fmt.Errorf("unexpected translated %s destination %s", network, address)
		}
		var d net.Dialer
		switch network {
		case "tcp":
			return d.DialContext(ctx, "tcp4", tcpBackend.Addr().String())
		case "udp":
			c, err := d.DialContext(ctx, "udp4", udpBackend.LocalAddr().String())
			if err == nil {
				select {
				case udpSocket <- c:
				default:
				}
			}
			return c, err
		}
		return nil, fmt.Errorf("unexpected network %q", network)
	})
	routerA.UpdateSubnetMapping(cfgA, lan)
	connectSubnetTestRouter(t, linkA, routerA.tundev)
	routerB := newSubnetTestRouter(t, userspace, acl(siteB), func(context.Context, string, string) (net.Conn, error) {
		bDials.Add(1)
		return nil, errors.New("unexpected dial to site B")
	})

	routerB.UpdateSubnetMapping(cfgB, lan)

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	check(tcpBackend.SetDeadline(deadline))
	check(udpBackend.SetDeadline(deadline))
	addr := func(ap netip.AddrPort) tcpip.FullAddress {
		return tcpip.FullAddress{Addr: tcpip.AddrFrom4(ap.Addr().As4()), Port: ap.Port()}
	}
	sendUDP := func(dst netip.AddrPort, payload string) *gonet.UDPConn {
		t.Helper()
		a := addr(dst)
		c, err := gonet.DialUDP(client, nil, &a, ipv4.ProtocolNumber)
		check(err)
		t.Cleanup(func() { c.Close() })
		check(c.SetDeadline(deadline))
		_, err = c.Write([]byte(payload))
		check(err)
		return c
	}

	// Send a TCP SYN without blocking on a handshake for an unserved or
	// denied destination.
	sendSYN := func(dst netip.AddrPort) {
		t.Helper()
		ep, err := client.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, new(waiter.Queue))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(ep.Close)
		err = ep.Connect(addr(dst))
		if _, ok := err.(*tcpip.ErrConnectStarted); !ok {
			t.Fatalf("starting TCP to %v: %v", dst, err)
		}
	}

	// Ordinary subnet traffic still follows the selected router mode.
	ordinarySYN := tcp4syn(t, clientIP, ordinary.Addr(), 1024, ordinary.Port())
	hostPackets, err := routerA.tundev.Write([][]byte{ordinarySYN}, 0)
	check(err)
	if userspace {
		if hostPackets != 0 {
			t.Fatalf("host received %d ordinary SYNs in userspace mode", hostPackets)
		}
		select {
		case <-ordinaryDial:
		case <-ctx.Done():
			t.Fatal("userspace did not forward an ordinary subnet SYN")
		}
	} else if hostPackets != 1 {
		t.Fatalf("host received %d ordinary SYNs in TUN mode, want 1", hostPackets)
	}
	// The unmodified address still takes the client's own LAN interface.
	sendSYN(backend)
	pkt := localLink.ReadContext(ctx)
	if pkt == nil {
		t.Fatal("client sent no packet on its LAN link")
	}
	var localPkt packet.Parsed
	v := pkt.ToView()
	localPkt.Decode(v.AsSlice())
	v.Release()
	pkt.DecRef()
	if localPkt.Dst != backend {
		t.Fatalf("local LAN destination = %v, want %v", localPkt.Dst, backend)
	}

	// The two sites have identical backend tuples. Both protocols must be
	// dropped by B's actual packet filter before they reach its forwarder.
	var passedACL atomic.Int32
	routerB.tundev.PostFilterPacketInboundFromWireGuardAppConnector.Store(func(*packet.Parsed, *tstun.Wrapper) filter.Response {
		passedACL.Add(1)
		return filter.Accept
	})
	sendUDP(virtualB, "denied")
	check(deliverSubnetTestPacket(ctx, linkB, routerB.tundev))
	sendSYN(virtualB)
	check(deliverSubnetTestPacket(ctx, linkB, routerB.tundev))
	if n := passedACL.Load(); n != 0 {
		t.Fatalf("%d packets to site B passed the ACL, want zero", n)
	}
	if n := bDials.Load(); n != 0 {
		t.Fatalf("site B backend dials = %d, want zero", n)
	}

	transfer := func(from, to net.Conn, payload string) {
		t.Helper()
		_, err := io.WriteString(from, payload)
		check(err)
		buf := make([]byte, len(payload))
		_, err = io.ReadFull(to, buf)
		check(err)
		if string(buf) != payload {
			t.Fatalf("read %q, want %q", buf, payload)
		}
	}
	openTCP := func() (*gonet.TCPConn, net.Conn) {
		t.Helper()
		c, err := gonet.DialContextTCP(ctx, client, addr(virtualA), ipv4.ProtocolNumber)
		check(err)
		t.Cleanup(func() { c.Close() })
		check(c.SetDeadline(deadline))
		peer, err := tcpBackend.Accept()
		check(err)
		t.Cleanup(func() { peer.Close() })
		check(peer.SetDeadline(deadline))
		transfer(c, peer, "request")
		transfer(peer, c, "reply")
		return c, peer
	}
	first, firstPeer := openTCP()
	second, secondPeer := openTCP()
	accounting := func(want int) {
		t.Helper()
		wantMap := map[netip.Addr]int{}
		if want > 0 {
			wantMap[virtualA.Addr()] = want
		}
		check(tstest.WaitFor(5*time.Second, func() error {
			routerA.mu.Lock()
			defer routerA.mu.Unlock()
			if maps.Equal(routerA.connsOpenBySubnetIP, wantMap) {
				return nil
			}
			return fmt.Errorf("subnet accounting = %v, want %v", routerA.connsOpenBySubnetIP, wantMap)
		}))
	}
	accounting(2)
	second.Close()
	secondPeer.Close()
	accounting(1)
	transfer(firstPeer, first, "still open")
	first.Close()
	firstPeer.Close()
	accounting(0)

	streamClient, streamBackend := openTCP()
	// Exceed the client link MTU so the non-initial fragments must also
	// reach gVisor for reassembly after the ACL admits the first one.
	payload := strings.Repeat("x", 2048)
	c := sendUDP(virtualA, payload)
	var buf [2048]byte
	n, peer, err := udpBackend.ReadFromUDPAddrPort(buf[:])
	if err != nil || string(buf[:n]) != payload {
		t.Fatalf("UDP backend read = %d bytes, %v", n, err)
	}
	_, err = udpBackend.WriteToUDPAddrPort([]byte("reply"), peer)
	check(err)
	n, src, err := c.ReadFrom(buf[:])
	if err != nil || string(buf[:n]) != "reply" || src.String() != virtualA.String() {
		t.Fatalf("UDP reply = %q from %v, %v; want reply from %v", buf[:n], src, err, virtualA)
	}

	accounting(2) // one TCP stream and one UDP session
	// Change an unrelated netmon field. A fresh snapshot with the same
	// mapping, identity and LAN must preserve existing flows.
	refreshed := subnetTestLAN()
	refreshed.IsExpensive = true
	stream := strings.Repeat("0123456789abcdef", 8192)
	sent := make(chan error, 1)
	writeStream := func(c net.Conn) {
		_, err := io.WriteString(c, stream)
		sent <- err
	}
	go writeStream(streamBackend)
	got := make([]byte, len(stream))
	_, err = io.ReadFull(streamClient, got[:1024])
	check(err)
	routerA.UpdateSubnetMapping(cfgA, refreshed)
	_, err = io.ReadFull(streamClient, got[1024:])
	check(err)
	check(<-sent)
	if string(got) != stream {
		t.Fatal("TCP stream changed while the reader paused for a refresh")
	}
	_, err = c.Write([]byte("same session"))
	check(err)
	n, refreshedPeer, err := udpBackend.ReadFromUDPAddrPort(buf[:])
	check(err)
	if string(buf[:n]) != "same session" || refreshedPeer != peer {
		t.Fatalf("UDP after refresh = %q from %v, want same session from %v", buf[:n], refreshedPeer, peer)
	}

	cfgA.Active = false
	routerA.UpdateSubnetMapping(cfgA, refreshed)
	accounting(0)
	// Both ends of the forwarded TCP stream and the connected UDP backend
	// socket must be closed before a new route can reuse the addresses.
	for _, c := range []net.Conn{streamClient, streamBackend} {
		if n, err := c.Read(buf[:]); n != 0 || err == nil || os.IsTimeout(err) {
			t.Fatalf("TCP read after withdrawal = %d, %v; want a closed stream", n, err)
		}
	}
	if _, err := (<-udpSocket).Write([]byte("withdrawn")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("UDP backend after withdrawal = %v, want closed socket", err)
	}

	// Write waits for inbound filtering and dispatch. An inactive mapping
	// remains reserved, so a new UDP packet must never escape to the host.
	for _, port := range []uint16{c.LocalAddr().(*net.UDPAddr).AddrPort().Port(), 4021} {
		raw := udp4raw(t, clientIP, virtualA.Addr(), port, virtualA.Port(), nil)
		if hostPackets, err := routerA.tundev.Write([][]byte{raw}, 0); err != nil || hostPackets != 0 {
			t.Fatalf("withdrawn UDP from port %d: host packets = %d, %v; want zero", port, hostPackets, err)
		}
	}
	conn, err := gonet.DialContextTCP(ctx, client, addr(virtualA), ipv4.ProtocolNumber)
	if conn != nil {
		conn.Close()
	}
	if err == nil || ctx.Err() != nil {
		t.Fatalf("TCP after withdrawal: dial error %v, context error %v; want rejection", err, ctx.Err())
	}
	accounting(0)
	if n := aDials.Load(); n != 4 {
		t.Fatalf("site A backend dials = %d, want three TCP and one UDP", n)
	}

	cfgA.Active = true
	routerA.UpdateSubnetMapping(cfgA, refreshed)
	reopened, reopenedPeer := openTCP()
	accounting(1)
	// Withdraw while the receiver is paused and the stream is larger
	// than its receive window. Bytes in flight may still be read, but
	// neither side should hang waiting for more data.
	go writeStream(reopenedPeer)
	_, err = io.ReadFull(reopened, got[:1024])
	check(err)
	cfgA.Active = false
	routerA.UpdateSubnetMapping(cfgA, refreshed)
	accounting(0)
	for _, c := range []net.Conn{reopened, reopenedPeer} {
		if _, err := io.Copy(io.Discard, c); os.IsTimeout(err) {
			t.Fatalf("TCP read timed out after withdrawal: %v", err)
		}
	}
	if err := <-sent; os.IsTimeout(err) {
		t.Fatalf("TCP write timed out after withdrawal: %v", err)
	}
}
