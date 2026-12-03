// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
)

func vpnDNSRequest(t *testing.T, name string) []byte {
	t.Helper()
	q := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 321, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	bs, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return bs
}

func expectVPNDNSAnswer(t *testing.T, reply []byte, want netip.Addr) {
	t.Helper()
	var msg dnsmessage.Message
	err := msg.Unpack(reply)
	if err != nil || msg.ID != 321 || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 1 {
		t.Fatalf("DNS answer: %+v %v", msg, err)
	}
	a, ok := msg.Answers[0].Body.(*dnsmessage.AResource)
	if !ok || netip.AddrFrom4(a.A) != want {
		t.Fatalf("DNS answer = %v, want %v", msg.Answers[0].Body, want)
	}
}

func TestVPNGatewayDNSBurstAndFraming(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	url, control := startControl(t)
	control.MagicDNSDomain = "home.ts.net"
	primary, ip, _ := startServer(t, ctx, url, "client")
	p, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	g, client, stop := startGatewayFixture(t, ctx, p)
	defer stop()

	q := vpnDNSRequest(t, "client.home.ts.net.")
	dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{100, 100, 100, 100}), Port: 53}
	for range 300 {
		c, err := gonet.DialUDP(client, nil, &dst, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		c.Write(q)
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		c.Close()
		if err != nil {
			t.Fatal(err)
		}
		expectVPNDNSAnswer(t, buf[:n], ip)
	}
	if err := tstest.WaitFor(time.Second, func() error {
		if stats := g.Stats(); stats.DNSFlows != 300 || stats.ActiveFlows != 0 || stats.LimitDrops != 0 {
			return fmt.Errorf("DNS burst stats: %+v", stats)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	u, err := gonet.DialUDP(client, nil, &dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(2 * time.Second))
	for _, id := range []uint16{101, 102} {
		query := append([]byte(nil), q...)
		binary.BigEndian.PutUint16(query, id)
		if _, err := u.Write(query); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[uint16]bool{}
	for range 2 {
		buf := make([]byte, 4096)
		n, err := u.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		var reply dnsmessage.Message
		if err := reply.Unpack(buf[:n]); err != nil {
			t.Fatal(err)
		}
		seen[reply.ID] = true
	}
	if !seen[101] || !seen[102] {
		t.Fatalf("lost pipelined UDP DNS queries: %v", seen)
	}

	c, err := gonet.DialContextTCP(ctx, client, dst, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	for range 2 {
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
			t.Fatal(err)
		}
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatal(err)
		}
		expectVPNDNSAnswer(t, reply, ip)
	}
}

func TestVPNGatewayDNSComposition(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	homeURL, homeControl := startControl(t)
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	peer, _, peerKey := startServer(t, ctx, workURL, "peer")
	workOnly := newVPNSubnetCanary(t, peer, workControl, peerKey, "192.0.2.69")
	var homeHits, workHits atomic.Int32
	homeDNS := networkDNSFixture(t, &homeHits, workOnly.prefix.Addr())
	saasIP := netip.MustParseAddr("203.0.113.30")
	workDNS := networkDNSFixture(t, &workHits, saasIP)
	routedDNS := serveRoutedVPNDNS(t, peer, workOnly.prefix.Addr(), saasIP)
	homeControl.SetDNSConfig(&tailcfg.DNSConfig{
		Proxied:   true,
		Resolvers: []*dnstype.Resolver{{Addr: homeDNS}},
	})
	workControl.SetDNSConfig(&tailcfg.DNSConfig{
		Proxied: true,
		Domains: []string{"search-only.example"},
		Routes: map[string][]*dnstype.Resolver{
			"split.example":  {{Addr: workDNS}},
			"routed.example": {{Addr: routedDNS}},
		},
	})
	primary, _, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{}, workID)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	child := p.children[workID].server
	waitForPeerRoute(t, child, workOnly.prefix.Addr(), peerKey)
	if err := p.SetPreferred(workID); err != nil {
		t.Fatal(err)
	}
	expectVPNDNSAnswer(t, p.VPNDNSQuery(ctx, vpnDNSRequest(t, "ordinary.example.")), workOnly.prefix.Addr())
	expectVPNDNSAnswer(t, p.VPNDNSQuery(ctx, vpnDNSRequest(t, "host.search-only.example.")), workOnly.prefix.Addr())
	queryCtx, stopQuery := context.WithTimeout(ctx, time.Second)
	expectVPNDNSAnswer(t, p.VPNDNSQuery(queryCtx, vpnDNSRequest(t, "saas.split.example.")), saasIP)
	stopQuery()
	if workHits.Load() != 1 || homeHits.Load() != 2 {
		t.Fatalf("wrong upstream selection: primary=%d secondary=%d", homeHits.Load(), workHits.Load())
	}

	qRouted := vpnDNSRequest(t, "resolver.routed.example.")
	expectVPNDNSAnswer(t, p.VPNDNSQuery(ctx, qRouted), saasIP)
	workControl.SetSubnetRoutes(peerKey, nil)
	if err := tstest.WaitFor(5*time.Second, func() error {
		if _, ok := child.lb.PeerForIP(workOnly.prefix.Addr()); ok {
			return fmt.Errorf("resolver subnet route still accepted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var rejected dnsmessage.Message
	if err := rejected.Unpack(p.VPNDNSQuery(ctx, qRouted)); err != nil || rejected.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("withdrew accepted DNS upstream route: %+v %v", rejected, err)
	}

	// A response computed under an earlier membership generation is discarded
	// even when its owning engine was the primary and remains healthy.
	waiting, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	delayedDNS := delayedVPNDNS(t, waiting, release)
	homeControl.SetDNSConfig(&tailcfg.DNSConfig{
		Proxied:   true,
		Resolvers: []*dnstype.Resolver{{Addr: delayedDNS}},
	})
	if err := tstest.WaitFor(5*time.Second, func() error {
		nm := primary.lb.NetMapNoPeers()
		if nm == nil || len(nm.DNS.Resolvers) != 1 || nm.DNS.Resolvers[0].Addr != delayedDNS {
			return fmt.Errorf("waiting for changed DNS resolver")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	q := vpnDNSRequest(t, "in-flight.example.")
	result := make(chan []byte, 1)
	go func() { result <- p.VPNDNSQuery(ctx, q) }()
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("query never reached the primary resolver")
	}
	if err := p.Disconnect(workID); err != nil {
		t.Fatal(err)
	}
	unblock()
	select {
	case bs := <-result:
		var reply dnsmessage.Message
		if err := reply.Unpack(bs); err != nil || reply.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("returned a stale DNS reply: %+v %v", reply, err)
		}
	case <-ctx.Done():
		t.Fatal("query did not return")
	}
}

// serveRoutedVPNDNS answers on the advertised subnet inside the fixture
// peer's WireGuard engine. UDP requests receive a truncated reply.
func serveRoutedVPNDNS(t *testing.T, peer *Server, ip, answer netip.Addr) string {
	t.Helper()
	addr := netip.AddrPortFrom(ip, 19053).String()
	ln, err := peer.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pc, err := peer.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	reply := func(q []byte, truncated bool) []byte {
		var msg dnsmessage.Message
		if msg.Unpack(q) != nil {
			return nil
		}
		msg.Response, msg.Truncated = true, truncated
		if !truncated {
			msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{
				Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET,
			}, Body: &dnsmessage.AResource{A: answer.As4()}}}
		}
		b, _ := msg.Pack()
		return b
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo(reply(buf[:n], true), addr)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				var sz [2]byte
				if _, err := io.ReadFull(c, sz[:]); err != nil {
					return
				}
				buf := make([]byte, binary.BigEndian.Uint16(sz[:]))
				if _, err := io.ReadFull(c, buf); err != nil {
					return
				}
				response := reply(buf, false)
				c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...))
			}()
		}
	}()
	return addr
}

func delayedVPNDNS(t *testing.T, waiting chan<- struct{}, release <-chan struct{}) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		close(waiting)
		<-release
		var q dnsmessage.Message
		if q.Unpack(buf[:n]) == nil {
			q.Response = true
			bs, _ := q.Pack()
			pc.WriteTo(bs, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestVPNGatewayQuarantinesSecondary(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	homePeer, homeIP, _ := startServer(t, ctx, homeURL, "peer")
	_, _, _ = startServer(t, ctx, workURL, "peer")
	serveNetworkIdentity(t, homePeer, "home")
	primary, homeID, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := NewAppProfileNetwork(ctx, ctx, primary.lb, primary.sys, AppProfileOptions{}, workID)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.SetPreferred(workID); err != nil {
		t.Fatal(err)
	}
	child := p.children[workID].server
	mp := &ipn.MaskedPrefs{CorpDNSSet: true, Prefs: ipn.Prefs{CorpDNS: false}}
	if _, err := child.lb.EditPrefs(mp); err != nil {
		t.Fatal(err)
	}
	status, err := p.Status()
	if err != nil || status.Profiles[1].Error == "" {
		t.Fatalf("no secondary quarantine in status: %+v %v", status, err)
	}
	if _, err := p.VPNRoutes(); err != nil {
		t.Fatalf("secondary prefs paused the primary: %v", err)
	}
	dst := netip.AddrPortFrom(homeIP, 8080).String()
	if c, err := p.Dial(ctx, "tcp", dst); err == nil {
		c.Close()
		t.Fatal("quarantined preferred route fell through to primary")
	}
	if _, err := p.QueryDNS(ctx, "peer.work.ts.net.", dnsmessage.TypeA); err == nil {
		t.Fatal("quarantined DNS claim was released")
	}
	if err := p.SetPreferred(homeID); err != nil {
		t.Fatal(err)
	}
	if err := readNetworkIdentity(ctx, p, "tcp4", dst, "home"); err != nil {
		t.Fatal(err)
	}
	if err := p.Disconnect(workID); err != nil {
		t.Fatal(err)
	}
	if err := p.Connect(ctx, workID); err == nil {
		t.Fatal("saved DNS-opted-out secondary bypassed preflight")
	}
}

func TestVPNGatewayUnsupportedPrefs(t *testing.T) {
	for name, mutate := range map[string]func(*ipn.Prefs){
		"dns opt-out":  func(p *ipn.Prefs) { p.CorpDNS = false },
		"exit node ID": func(p *ipn.Prefs) { p.ExitNodeID = "exit" },
		"exit node IP": func(p *ipn.Prefs) { p.ExitNodeIP = netip.MustParseAddr("100.64.0.1") },
		"advertised subnet": func(p *ipn.Prefs) {
			p.AdvertiseRoutes = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		},
		"advertised exit node": func(p *ipn.Prefs) {
			p.AdvertiseRoutes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		},
		"app connector": func(p *ipn.Prefs) { p.AppConnector.Advertise = true },
	} {
		t.Run(name, func(t *testing.T) {
			p := ipn.NewPrefs()
			mutate(p)
			if err := vpnUnsupportedPrefs(p.View()); err == nil {
				t.Fatal("unsupported preferences allowed")
			}
		})
	}
}
