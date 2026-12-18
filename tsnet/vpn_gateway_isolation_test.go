// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/util/clientmetric"
)

// Both sides have separate control servers, WireGuard keys and peers,
// but have overlapping node IPs. An ordinary dial from a peer whose control
// points at the phone is delivered over WireGuard and must stop there.
func TestVPNGatewayPeerIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	homeURL, homeControl := startControl(t)
	workURL, workControl := startControl(t)
	homePeer, homeIP, homePeerKey := startServer(t, ctx, homeURL, "peer-home")
	workPeer, workIP, workPeerKey := startServer(t, ctx, workURL, "peer-work")
	if homeIP != workIP {
		t.Fatal("expected overlapping node IPs")
	}
	serveNetworkIdentity(t, homePeer, "home")
	serveNetworkIdentity(t, workPeer, "work")

	primary, homeID, workID, homeKey, workKey, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	for _, s := range []*Server{primary, homePeer, workPeer} {
		if _, err := s.lb.EditPrefs(&ipn.MaskedPrefs{RouteAllSet: true, Prefs: ipn.Prefs{RouteAll: true}}); err != nil {
			t.Fatal(err)
		}
	}
	type site struct {
		control           *testcontrol.Server
		peer              *Server
		peerKey, phoneKey key.NodePublic
		target            *vpnSubnetCanary
	}
	home := site{homeControl, homePeer, homePeerKey, homeKey, newVPNSubnetCanary(t, homePeer, homeControl, homePeerKey, "192.0.2.36")}
	work := site{workControl, workPeer, workPeerKey, workKey, newVPNSubnetCanary(t, workPeer, workControl, workPeerKey, "2001:db8::36")}
	p, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{}, workID)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	g, client, stop := startGatewayFixture(t, ctx, p)
	defer stop()
	g.SetDestinationDiagnostics(true)

	expectApp := func(side site) {
		t.Helper()
		waitForPeerRoute(t, primary, home.target.prefix.Addr(), home.peerKey)
		waitForPeerRoute(t, p.children[workID].server, work.target.prefix.Addr(), work.peerKey)
		for _, dst := range []netip.AddrPort{side.target.tcp, side.target.udp} {
			proto := "tcp"
			if side.target.isUDP(dst) {
				proto = "udp"
			}
			if err := tstest.WaitFor(8*time.Second, func() error {
				return checkVPNAppFlow(ctx, client, proto, dst, canaryRequest, canaryResponse)
			}); err != nil {
				t.Fatalf("local app %s to %s: %v, target received %d flows, gateway: %+v", proto, dst, err, side.target.hits.Load(), g.Stats())
			}
		}
	}
	expectApp(home)
	expectApp(work)
	pingOwnPeerAPI(t, ctx, homePeer, primary)
	pingOwnPeerAPI(t, ctx, workPeer, p.children[workID].server)

	var drops *clientmetric.Metric
	for _, m := range clientmetric.Metrics() {
		if m.Name() == "netstack_inbound_transit_dropped" {
			drops = m
			break
		}
	}
	if drops == nil {
		t.Fatal("missing transit drop counter")
	}
	assertPeerDenied := func(from, to site, phone *Server) {
		t.Helper()
		advertiseFixtureRoutes(t, phone, from.control, from.phoneKey, to.target.prefix)
		defer advertiseFixtureRoutes(t, phone, from.control, from.phoneKey)
		waitForPeerRoute(t, from.peer, to.target.prefix.Addr(), from.phoneKey)
		// Verify the encrypted attempt actually reaches the phone engine,
		// independent of its ACL or transit forwarding result.
		var sawTCP, sawUDP atomic.Bool
		phone.sys.Tun.Get().InstallCaptureHook(func(path packet.CapturePath, _ time.Time, bs []byte, _ packet.CaptureMeta) {
			if path != packet.FromPeer {
				return
			}
			var parsed packet.Parsed
			parsed.Decode(bs)
			switch parsed.Dst {
			case to.target.tcp:
				sawTCP.Store(true)
			case to.target.udp:
				sawUDP.Store(true)
			}
		})
		defer phone.sys.Tun.Get().InstallCaptureHook(nil)
		before := to.target.hits.Load()
		for _, proto := range []string{"tcp", "udp"} {
			dst := to.target.tcp
			if proto == "udp" {
				dst = to.target.udp
			}
			initialDrops := drops.Value()
			attempt, cancel := context.WithTimeout(ctx, 650*time.Millisecond)
			c, err := from.peer.Dial(attempt, proto, dst.String())
			if err == nil {
				c.SetDeadline(time.Now().Add(650 * time.Millisecond))
				_, _ = io.WriteString(c, canaryRequest)
				buf := make([]byte, 64)
				if n, _ := c.Read(buf); n != 0 {
					t.Errorf("%s peer got a response through the other identity", proto)
				}
				c.Close()
			}
			cancel()
			if drops.Value() <= initialDrops {
				t.Errorf("%s did not reach the phone's transit guard", proto)
			}
		}
		if !sawTCP.Load() || !sawUDP.Load() || to.target.hits.Load() != before {
			t.Fatalf("encrypted attempts at phone: tcp=%t udp=%t, forwarded canary hits=%d",
				sawTCP.Load(), sawUDP.Load(), to.target.hits.Load()-before)
		}
	}
	for _, id := range []ipn.ProfileID{workID, homeID} {
		if err := p.SetPreferred(id); err != nil {
			t.Fatal(err)
		}
		want := "work"
		if id == homeID {
			want = "home"
		}
		for _, proto := range []string{"tcp", "udp"} {
			if err := checkVPNAppFlow(ctx, client, proto, netip.AddrPortFrom(homeIP, 8080), "a", want); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := p.Disconnect(workID); err != nil {
		t.Fatal(err)
	}
	if err := p.Connect(ctx, workID); err != nil {
		t.Fatal(err)
	}
	waitForHomeDERPConnected(t, ctx, p.children[workID].server)
	expectApp(work)
	if err := checkVPNAppFlow(ctx, client, "tcp", netip.AddrPortFrom(homeIP, 8080), "a", "home"); err != nil {
		t.Fatalf("primary peer after secondary reconnect: %v", err)
	}
	assertPeerDenied(home, work, primary)
	if err := p.SetPreferred(workID); err != nil {
		t.Fatal(err)
	}
	assertPeerDenied(work, home, p.children[workID].server)

	stop()
	if g.Stats().Serving {
		t.Fatal("VPN gateway still serving after fixture VPN stop")
	}
	assertPeerDenied(home, work, primary)
	assertPeerDenied(work, home, p.children[workID].server)
}

func advertiseFixtureRoutes(t *testing.T, s *Server, control *testcontrol.Server, k key.NodePublic, routes ...netip.Prefix) {
	t.Helper()
	if _, err := s.lb.EditPrefs(&ipn.MaskedPrefs{AdvertiseRoutesSet: true, Prefs: ipn.Prefs{AdvertiseRoutes: routes}}); err != nil {
		t.Fatal(err)
	}
	control.SetSubnetRoutes(k, routes)
}

func waitForPeerRoute(t *testing.T, s *Server, ip netip.Addr, k key.NodePublic) {
	t.Helper()
	if err := tstest.WaitFor(6*time.Second, func() error {
		if route, ok := s.lb.PeerForIP(ip); ok && route.Node.Key() == k {
			return nil
		}
		return fmt.Errorf("no accepted route to %v through the expected peer", ip)
	}); err != nil {
		t.Fatal(err)
	}
}

const canaryRequest = "canary request"
const canaryResponse = "response after FIN"

type vpnSubnetCanary struct {
	prefix   netip.Prefix
	tcp, udp netip.AddrPort
	hits     atomic.Uint64
}

func (c *vpnSubnetCanary) isUDP(dst netip.AddrPort) bool { return dst == c.udp }

func newVPNSubnetCanary(t *testing.T, s *Server, control *testcontrol.Server, k key.NodePublic, address string) *vpnSubnetCanary {
	t.Helper()
	ip := netip.MustParseAddr(address)
	prefix := netip.PrefixFrom(ip, ip.BitLen())
	advertiseFixtureRoutes(t, s, control, k, prefix)
	tcpDst, udpDst := netip.AddrPortFrom(ip, 18080), netip.AddrPortFrom(ip, 18081)
	ln, err := s.Listen("tcp", tcpDst.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var pc net.PacketConn
	if err := tstest.WaitFor(5*time.Second, func() error {
		var err error
		pc, err = s.ListenPacket("udp", udpDst.String())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	c := &vpnSubnetCanary{prefix: prefix, tcp: tcpDst, udp: udpDst}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			c.hits.Add(1)
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				b, err := io.ReadAll(conn)
				if err == nil && string(b) == canaryRequest {
					io.WriteString(conn, canaryResponse)
				}
			}()
		}
	}()
	go func() {
		buf := make([]byte, 64)
		for {
			_, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			c.hits.Add(1)
			pc.WriteTo([]byte(canaryResponse), addr)
		}
	}()
	return c
}

func checkVPNAppFlow(ctx context.Context, client *stack.Stack, proto string, dst netip.AddrPort, request, want string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	family := ipv4.ProtocolNumber
	if dst.Addr().Is6() {
		family = ipv6.ProtocolNumber
	}
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(dst.Addr().AsSlice()), Port: dst.Port()}
	var c net.Conn
	var err error
	switch proto {
	case "tcp":
		c, err = gonet.DialContextTCP(ctx, client, addr, family)
	case "udp":
		c, err = gonet.DialUDP(client, nil, &addr, family)
	}
	if err != nil {
		return err
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	if _, err := io.WriteString(c, request); err != nil {
		return err
	}
	var b []byte
	if proto == "tcp" {
		if err := c.(*gonet.TCPConn).CloseWrite(); err != nil {
			return err
		}
		b, err = io.ReadAll(c)
	} else {
		buf := make([]byte, 128)
		n, readErr := c.Read(buf)
		b, err = buf[:n], readErr
	}
	if err != nil || string(b) != want {
		return fmt.Errorf("response %q, want %q, error %v", b, want, err)
	}
	return nil
}

func pingOwnPeerAPI(t *testing.T, ctx context.Context, peer, phone *Server) {
	t.Helper()
	ip, _ := phone.TailscaleIPs()
	client, err := peer.LocalClient()
	if err == nil {
		var result *ipnstate.PingResult
		result, err = client.Ping(ctx, ip, tailcfg.PingPeerAPI)
		if err == nil && result.Err != "" {
			err = fmt.Errorf("%s", result.Err)
		}
	}
	if err != nil {
		t.Fatalf("node-local PeerAPI: %v", err)
	}
}

func TestVPNGatewayStopClosesActiveTCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	url, _ := startControl(t)
	peer, ip, _ := startServer(t, ctx, url, "peer")
	primary, _, _ := startServer(t, ctx, url, "client")
	ln, err := peer.Listen("tcp", ":8080")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	p, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	g, client, stop := startGatewayFixture(t, ctx, p)
	defer stop()
	closed := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			closed <- err
			return
		}
		defer c.Close()
		c.Write([]byte{1})
		close(ready)
		var b [1]byte
		_, err = c.Read(b[:])
		closed <- err
	}()
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: 8080}
	c, err := gonet.DialContextTCP(ctx, client, addr, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 1 {
		t.Fatalf("outbound TCP was not live: %v %v", b, err)
	}
	<-ready
	stop()
	select {
	case err := <-closed:
		if err == nil {
			t.Fatal("unexpected application data after gateway stopped")
		}
	case <-ctx.Done():
		t.Fatal("gateway stop did not close the encrypted outbound connection")
	}
	if stats := g.Stats(); stats.Serving || stats.ActiveFlows != 0 {
		t.Fatalf("active flows remained after gateway stop: %+v", stats)
	}
}
