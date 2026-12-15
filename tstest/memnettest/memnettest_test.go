// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package memnettest contains tests that run whole Tailscale nodes and
// the servers they talk to on an in-memory memnet.Network, inside
// testing/synctest bubbles: no real sockets, fake time, and goroutine
// leak checks for free.
package memnettest

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/derp/derpserver"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/dns"
	"tailscale.com/net/memnet"
	"tailscale.com/net/netmon"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/net/tsdial"
	"tailscale.com/net/tstun"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/tstest/tlstest"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/types/nettype"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/magicsock"
	"tailscale.com/wgengine/netstack"
	"tailscale.com/wgengine/router"
	"tailscale.com/wgengine/wgcfg"
)

// TestMemnetPathFailover runs two nodes, each a full userspace engine
// (tstun, wireguard-go, magicsock) with a netstack, plus a DERP server and
// a STUN server, all on an in-memory memnet.Network in a synctest bubble.
//
// A TCP stream between the nodes starts on a direct UDP path. The test then
// drops all UDP between the nodes and checks that the stream keeps working
// over DERP, then lets UDP through again and checks that the nodes go
// back to the direct path. With real sockets and clocks, that would take
// tens of seconds of waiting for magicsock's timers; here it takes as
// long as the CPU work does, and the bubble checks that every goroutine
// exits when the nodes close.
func TestMemnetPathFailover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nw := new(memnet.Network)
		derpMap := runMemnetDERPAndSTUN(t, nw)

		n1 := newMemnetNode(t, nw, derpMap, "n1", netip.MustParseAddr("100.64.0.1"))
		n2 := newMemnetNode(t, nw, derpMap, "n2", netip.MustParseAddr("100.64.0.2"))
		n1.setPeer(t, n2, true)
		n2.setPeer(t, n1, true)

		// n2 echoes lines back on port 80.
		ln, err := n2.ns.ListenTCP("tcp4", netip.AddrPortFrom(n2.ip, 80).String())
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					io.Copy(c, c)
				}()
			}
		}()

		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		conn, err := n1.ns.DialContextTCP(ctx, netip.AddrPortFrom(n2.ip, 80))
		if err != nil {
			t.Fatalf("DialContextTCP: %v", err)
		}
		defer conn.Close()
		br := bufio.NewReader(conn)

		// echo sends a numbered line over the stream and checks it comes back.
		var seq int
		echo := func() {
			t.Helper()
			seq++
			line := fmt.Sprintf("line %d\n", seq)
			conn.SetDeadline(time.Now().Add(30 * time.Second))
			if _, err := io.WriteString(conn, line); err != nil {
				t.Fatalf("write %d: %v", seq, err)
			}
			got, err := br.ReadString('\n')
			if err != nil {
				t.Fatalf("read %d: %v", seq, err)
			}
			if got != line {
				t.Fatalf("read %q; want %q", got, line)
			}
		}

		// waitPath echoes a line every second until both nodes send to
		// each other directly (if direct) or over DERP (if !direct),
		// and reports how long that took.
		waitPath := func(direct bool) time.Duration {
			t.Helper()
			t0 := time.Now()
			for {
				echo()
				p1, p2 := n1.pathTo(n2), n2.pathTo(n1)
				if (p1 != "") == direct && (p2 != "") == direct {
					return time.Since(t0)
				}
				if time.Since(t0) > time.Minute {
					t.Fatalf("after %v, paths are %q and %q; want direct=%v", time.Since(t0), p1, p2, direct)
				}
				time.Sleep(time.Second)
			}
		}

		d := waitPath(true)
		t.Logf("direct after %v: %s, %s", d, n1.pathTo(n2), n2.pathTo(n1))

		n1.blockUDP.Store(true)
		n2.blockUDP.Store(true)
		d = waitPath(false)
		t.Logf("fell back to DERP %v after blocking UDP", d)
		// The stream must keep working over DERP.
		for range 5 {
			echo()
		}

		n1.blockUDP.Store(false)
		n2.blockUDP.Store(false)
		d = waitPath(true)
		t.Logf("direct again %v after unblocking UDP: %s, %s", d, n1.pathTo(n2), n2.pathTo(n1))
		echo()
	})
}

// TestMemnetDirectWithoutEndpoints checks that two nodes find a direct UDP
// path even when neither node's netmap has the other's endpoints, as long as
// each has the other's disco key and home DERP. Their CallMeMaybe messages
// over DERP, which carry the sender's endpoints, should be enough.
//
// Control sends Funnel targets to Tailscale's ingress nodes without their
// endpoints, and (until the ingress nodes report theirs) sends the ingress
// nodes to the targets without endpoints too.
func TestMemnetDirectWithoutEndpoints(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nw := new(memnet.Network)
		derpMap := runMemnetDERPAndSTUN(t, nw)

		n1 := newMemnetNode(t, nw, derpMap, "n1", netip.MustParseAddr("100.64.0.1"))
		n2 := newMemnetNode(t, nw, derpMap, "n2", netip.MustParseAddr("100.64.0.2"))
		// Each node discovers its own endpoints, but control doesn't
		// tell the other node about them.
		n1.endpoints(t)
		n2.endpoints(t)
		n1.setPeer(t, n2, false)
		n2.setPeer(t, n1, false)

		ln, err := n2.ns.ListenTCP("tcp4", netip.AddrPortFrom(n2.ip, 80).String())
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					io.Copy(c, c)
				}()
			}
		}()

		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		conn, err := n1.ns.DialContextTCP(ctx, netip.AddrPortFrom(n2.ip, 80))
		if err != nil {
			t.Fatalf("DialContextTCP: %v", err)
		}
		defer conn.Close()
		br := bufio.NewReader(conn)

		// Keep a stream busy for up to a minute, so both nodes keep
		// trying to find a direct path.
		t0 := time.Now()
		for seq := 1; ; seq++ {
			line := fmt.Sprintf("line %d\n", seq)
			conn.SetDeadline(time.Now().Add(30 * time.Second))
			if _, err := io.WriteString(conn, line); err != nil {
				t.Fatalf("write %d: %v", seq, err)
			}
			if got, err := br.ReadString('\n'); err != nil || got != line {
				t.Fatalf("read %d = %q, %v; want %q", seq, got, err, line)
			}
			p1, p2 := n1.pathTo(n2), n2.pathTo(n1)
			if p1 != "" && p2 != "" {
				t.Logf("direct after %v: %s, %s", time.Since(t0), p1, p2)
				return
			}
			if time.Since(t0) > time.Minute {
				t.Fatalf("after %v, paths are %q and %q; want both direct", time.Since(t0), p1, p2)
			}
			time.Sleep(time.Second)
		}
	})
}

// TestMemnetForcePreferDERP checks that forcing a preferred DERP region makes
// it a node's home promptly, even if the node has no peers and so doesn't
// run periodic netchecks.
func TestMemnetForcePreferDERP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nw := new(memnet.Network)
		derpMap := runMemnetDERPsAndSTUN(t, nw, 2)
		n := newMemnetNode(t, nw, derpMap, "n", netip.MustParseAddr("100.64.0.1"))

		home := n.waitHomeDERP(t, 0)
		other := tailcfg.DERPRegionID(3) - home // the region that isn't home
		n.mc.DebugForcePreferDERP(other)
		if got := n.waitHomeDERP(t, other); got != other {
			t.Errorf("after forcing DERP region %d, home is %d", other, got)
		}
	})
}

// runMemnetDERPAndSTUN runs a DERP server (over TLS) and a STUN server on
// nw and returns a DERP map for them. They stop when t's test ends.
func runMemnetDERPAndSTUN(t *testing.T, nw *memnet.Network) *tailcfg.DERPMap {
	return runMemnetDERPsAndSTUN(t, nw, 1)
}

// runMemnetDERPsAndSTUN runs n DERP servers (over TLS), one per region
// numbered from 1, and a STUN server they share, all on nw. It returns a
// DERP map for them. They stop when t's test ends.
func runMemnetDERPsAndSTUN(t *testing.T, nw *memnet.Network, n int) *tailcfg.DERPMap {
	stunAddr, stunCleanup := stuntest.ServeWithPacketListener(t, nw)
	t.Cleanup(stunCleanup)

	dm := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{}}
	for i := 1; i <= n; i++ {
		logf := logger.WithPrefix(t.Logf, fmt.Sprintf("derp%d: ", i))
		d := derpserver.New(key.NewNode(), logf)
		ln, err := nw.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		derpAddr := netip.MustParseAddrPort(ln.Addr().String())
		hostname := fmt.Sprintf("derp%d.test", i)
		hs := &http.Server{
			Handler:      derpserver.Handler(d),
			ErrorLog:     logger.StdLogger(logf),
			TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		}
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			err := hs.Serve(tls.NewListener(ln, tlstest.Domain(hostname).ServerTLSConfig()))
			if !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("DERP server %d: %v", i, err)
			}
		}()
		t.Cleanup(func() {
			hs.Close()
			<-serveDone
			d.Close()
		})

		rid := tailcfg.DERPRegionID(i)
		dm.Regions[rid] = &tailcfg.DERPRegion{
			RegionID:   rid,
			RegionCode: fmt.Sprintf("test%d", i),
			Nodes: []*tailcfg.DERPNode{{
				Name:             fmt.Sprintf("%da", i),
				RegionID:         rid,
				HostName:         hostname,
				IPv4:             "127.0.0.1",
				IPv6:             "none",
				STUNPort:         stunAddr.Port,
				DERPPort:         int(derpAddr.Port()),
				InsecureForTests: true,
			}},
		}
	}
	return dm
}

// memnetNode is a node with a userspace engine and netstack on a
// memnet.Network.
type memnetNode struct {
	name     string
	priv     key.NodePrivate
	ip       netip.Addr
	eng      wgengine.Engine
	mc       *magicsock.Conn
	ns       *netstack.Impl
	blockUDP atomic.Bool // whether to drop UDP to anything but the STUN server

	lastEndpoints atomic.Pointer[[]tailcfg.Endpoint] // from the engine's last status
	lastNetInfo   atomic.Pointer[tailcfg.NetInfo]    // from magicsock's last NetInfo callback
}

func newMemnetNode(t *testing.T, nw *memnet.Network, derpMap *tailcfg.DERPMap, name string, ip netip.Addr) *memnetNode {
	logf := logger.WithPrefix(t.Logf, name+": ")
	n := &memnetNode{
		name: name,
		priv: key.NewNode(),
		ip:   ip,
	}
	stunPort := uint16(derpMap.Regions[1].Nodes[0].STUNPort)

	sys := tsd.NewSystem()
	sys.Set(new(mem.Store))
	netMon := netmon.NewStatic()
	sys.Set(netMon)
	dialer := &tsdial.Dialer{Logf: logf}
	eng, err := wgengine.NewUserspaceEngine(logf, wgengine.Config{
		Tun:           tstun.NewFake(),
		NetMon:        netMon,
		Dialer:        dialer,
		SetSubsystem:  sys.Set,
		HealthTracker: sys.HealthTracker.Get(),
		Metrics:       sys.UserMetricsRegistry(),
		EventBus:      sys.Bus.Get(),

		TestOnlyPacketListener: &blockingPacketListener{nw: nw, block: &n.blockUDP, stunPort: stunPort},
		TestOnlyDERPDialer:     nw.Dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	sys.Set(eng)
	n.eng = eng
	n.mc = sys.MagicSock.Get()

	ns, err := netstack.Create(logf, sys.Tun.Get(), eng, n.mc, dialer, sys.DNSManager.Get(), sys.ProxyMapper())
	if err != nil {
		eng.Close()
		t.Fatal(err)
	}
	ns.ProcessLocalIPs = true
	n.ns = ns
	t.Cleanup(func() {
		ns.Close()
		eng.Close()
		dialer.Close()
		sys.Bus.Get().Close()
	})
	if err := ns.Start(nil); err != nil {
		t.Fatal(err)
	}
	sys.Tun.Get().Start()

	n.mc.SetNetworkUp(true)
	if err := n.mc.SetPrivateKey(n.priv); err != nil {
		t.Fatal(err)
	}
	n.mc.SetNetInfoCallback(func(ni *tailcfg.NetInfo) { n.lastNetInfo.Store(ni) })
	n.mc.SetDERPMap(derpMap)
	eng.SetFilter(filter.NewAllowAllForTest(logf))
	eng.SetStatusCallback(func(st *wgengine.Status, err error) {
		if err == nil {
			n.lastEndpoints.Store(&st.LocalAddrs)
		}
	})
	return n
}

// endpoints waits for and returns n's UDP endpoints.
func (n *memnetNode) endpoints(t *testing.T) []netip.AddrPort {
	t.Helper()
	for range 100 {
		n.eng.RequestStatus()
		if eps := n.lastEndpoints.Load(); eps != nil && len(*eps) > 0 {
			var ret []netip.AddrPort
			for _, ep := range *eps {
				ret = append(ret, ep.Addr)
			}
			return ret
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s: no endpoints", n.name)
	return nil
}

// setPeer configures n with peer as its only peer, as a control server would,
// including peer's UDP endpoints if withEndpoints.
func (n *memnetNode) setPeer(t *testing.T, peer *memnetNode, withEndpoints bool) {
	self := (&tailcfg.Node{
		Key:       n.priv.Public(),
		Addresses: []netip.Prefix{netip.PrefixFrom(n.ip, 32)},
	}).View()
	peerPrefix := netip.PrefixFrom(peer.ip, 32)
	peerNode := &tailcfg.Node{
		ID:         1,
		StableID:   "1",
		Name:       peer.name + ".",
		Key:        peer.priv.Public(),
		DiscoKey:   peer.mc.DiscoPublicKey(),
		Addresses:  []netip.Prefix{peerPrefix},
		AllowedIPs: []netip.Prefix{peerPrefix},
		HomeDERP:   1,
	}
	if withEndpoints {
		peerNode.Endpoints = peer.endpoints(t)
	}
	pn := peerNode.View()

	n.mc.SetNetworkMap(self, []tailcfg.NodeView{pn})
	n.eng.SetSelfNode(self)
	n.ns.UpdateNetstackIPs(&netmap.NetworkMap{SelfNode: self, Peers: []tailcfg.NodeView{pn}})
	n.eng.SetPeerConfigFunc(func(k key.NodePublic) (wgcfg.PeerConfig, bool) {
		if k != pn.Key() {
			return wgcfg.PeerConfig{}, false
		}
		return wgcfg.PeerConfig{AllowedIPs: []netip.Prefix{peerPrefix}}, true
	})
	n.eng.SetPeerByIPPacketFunc(func(dst netip.Addr) (key.NodePublic, bool) {
		if dst != peer.ip {
			return key.NodePublic{}, false
		}
		return pn.Key(), true
	})
	n.eng.SetPeerForIPFunc(func(ip netip.Addr) (wgengine.PeerForIP, bool) {
		switch ip {
		case peer.ip:
			return wgengine.PeerForIP{Node: pn, Route: peerPrefix}, true
		case n.ip:
			return wgengine.PeerForIP{Node: self, IsSelf: true, Route: netip.PrefixFrom(n.ip, 32)}, true
		}
		return wgengine.PeerForIP{}, false
	})
	err := n.eng.Reconfig(
		&wgcfg.Config{PrivateKey: n.priv, Addresses: self.Addresses().AsSlice()},
		&router.Config{LocalAddrs: self.Addresses().AsSlice()},
		&dns.Config{},
	)
	if err != nil {
		t.Fatalf("%s: Reconfig: %v", n.name, err)
	}
}

// waitHomeDERP waits up to 10 seconds for n to have a home DERP region, or
// for it to be want if want is non-zero, and returns n's home DERP region.
// It fails t if n has none.
func (n *memnetNode) waitHomeDERP(t *testing.T, want tailcfg.DERPRegionID) tailcfg.DERPRegionID {
	t.Helper()
	var home tailcfg.DERPRegionID
	for range 100 {
		if ni := n.lastNetInfo.Load(); ni != nil {
			home = tailcfg.DERPRegionID(ni.PreferredDERP)
		}
		if home != 0 && (want == 0 || home == want) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if home == 0 {
		t.Fatalf("%s: no home DERP", n.name)
	}
	return home
}

// pathTo returns the direct UDP address n sends to peer at, or "" if n
// sends to it over DERP.
func (n *memnetNode) pathTo(peer *memnetNode) string {
	var sb ipnstate.StatusBuilder
	sb.WantPeers = true
	n.mc.UpdateStatus(&sb)
	if ps, ok := sb.Status().Peer[peer.priv.Public()]; ok {
		return ps.CurAddr
	}
	return ""
}

// blockingPacketListener is a nettype.PacketListener on a memnet.Network
// whose sockets drop outgoing packets to everything but the STUN server
// while block is set, like a firewall that suddenly drops peer-to-peer
// UDP.
type blockingPacketListener struct {
	nw       *memnet.Network
	block    *atomic.Bool
	stunPort uint16
}

func (bl *blockingPacketListener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	pc, err := bl.nw.ListenPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &blockingPacketConn{PacketConn: pc, upc: pc.(nettype.PacketConn), ln: bl}, nil
}

type blockingPacketConn struct {
	net.PacketConn
	upc nettype.PacketConn
	ln  *blockingPacketListener
}

func (c *blockingPacketConn) blocked(dst netip.AddrPort) bool {
	return c.ln.block.Load() && dst.Port() != c.ln.stunPort
}

func (c *blockingPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if ua, ok := addr.(*net.UDPAddr); ok && c.blocked(ua.AddrPort()) {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}

func (c *blockingPacketConn) WriteToUDPAddrPort(b []byte, dst netip.AddrPort) (int, error) {
	if c.blocked(dst) {
		return len(b), nil
	}
	return c.upc.WriteToUDPAddrPort(b, dst)
}

func (c *blockingPacketConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	return c.upc.ReadFromUDPAddrPort(b)
}
