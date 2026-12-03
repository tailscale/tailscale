// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
package tsnet

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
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
	"tailscale.com/ipn"
)

// A synthetic Android kernel stack sends real IP packets through the same
// single-interface forwarders as the VPN, to two encrypted, overlapping peers.
func TestVPNGateway(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, wc := startControl(t)
	wc.MagicDNSDomain = "work.ts.net"
	homePeer, ip, _ := startServer(t, ctx, homeURL, "peer")
	workPeer, workIP, _ := startServer(t, ctx, workURL, "peer")
	if ip != workIP {
		t.Fatal("expected overlap")
	}
	serveNetworkIdentity(t, homePeer, "home")
	serveNetworkIdentity(t, workPeer, "work")
	primary, _, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	setupCtx, stopSetup := context.WithTimeout(ctx, 15*time.Second)
	p, err := NewAppProfileNetwork(setupCtx, ctx, primary.lb, primary.sys, AppProfileOptions{}, workID)
	stopSetup()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	g, client, stop := startGatewayFixture(t, ctx, p)
	defer stop()

	for _, want := range []string{"home", "work"} {
		if want == "work" {
			if err := p.SetPreferred(workID); err != nil {
				t.Fatal(err)
			}
		}
		for _, ip := range []netip.Addr{ip, func() netip.Addr { _, v6 := workPeer.TailscaleIPs(); return v6 }()} {
			proto := ipv4.ProtocolNumber
			if ip.Is6() {
				proto = ipv6.ProtocolNumber
			}
			dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: 8080}
			dialCtx, dc := context.WithTimeout(ctx, 3*time.Second)
			c, err := gonet.DialContextTCP(dialCtx, client, dst, proto)
			dc()
			if err != nil {
				t.Fatalf("dial %s: %v", ip, err)
			}
			c.SetDeadline(time.Now().Add(5 * time.Second))
			b, e := io.ReadAll(c)
			c.Close()
			if e != nil || string(b) != want {
				t.Fatalf("TCP: %q %v, want %s", b, e, want)
			}
			u, err := gonet.DialUDP(client, nil, &dst, proto)
			if err != nil {
				t.Fatal(err)
			}
			u.SetDeadline(time.Now().Add(5 * time.Second))
			u.Write([]byte("hello"))
			buf := make([]byte, 32)
			n, e := u.Read(buf)
			u.Close()
			if e != nil || string(buf[:n]) != want {
				t.Fatalf("UDP: %q %v, want %s", buf[:n], e, want)
			}
		}
	}
	// The OS cannot retain DNS-selected identity: suppress a conflicting work
	// answer when personal owns its IP, then return it when work is preferred.
	for _, preferWork := range []bool{false, true} {
		id := p.config.Primary
		if preferWork {
			id = workID
		}
		if err := p.SetPreferred(id); err != nil {
			t.Fatal(err)
		}
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 42, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("peer.work.ts.net."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		bs, _ := q.Pack()
		dst := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{100, 100, 100, 100}), Port: 53}
		c, err := gonet.DialUDP(client, nil, &dst, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write(bs)
		buf := make([]byte, 4096)
		n, e := c.Read(buf)
		c.Close()
		if e != nil {
			t.Fatal(e)
		}
		var reply dnsmessage.Message
		if err := reply.Unpack(buf[:n]); err != nil {
			t.Fatal(err)
		}
		if reply.ID != 42 || (len(reply.Answers) > 0) != preferWork {
			t.Fatalf("DNS preference=%v: %+v", preferWork, reply)
		}
	}
	// Unsupported mode must reject new flows and DNS without ambient fallback.
	_, err = primary.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{CorpDNS: false}, CorpDNSSet: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.VPNRoutes(); err == nil {
		t.Fatal("DNS opt-out accepted")
	}
	a, b := net.Pipe()
	defer a.Close()
	go g.forward(b, stack.TransportEndpointID{LocalAddress: tcpip.AddrFromSlice(ip.AsSlice()), LocalPort: 8080}, "tcp")
	a.SetDeadline(time.Now().Add(time.Second))
	if _, err := a.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("unsupported flow: %v", err)
	}
}

func startGatewayFixture(t *testing.T, ctx context.Context, p *ProfileNetwork) (*VPNGateway, *stack.Stack, func()) {
	t.Helper()
	g, err := NewVPNGateway(ctx, p)
	if err != nil {
		t.Fatal(err)
	}

	client := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	link := channel.New(128, 1280, "")
	if e := client.CreateNIC(1, link); e != nil {
		t.Fatal(e)
	}

	for _, a := range []netip.Addr{netip.MustParseAddr("100.100.100.99"), netip.MustParseAddr("fd7a:115c:a1e0::53")} {
		proto := ipv4.ProtocolNumber
		if a.Is6() {
			proto = ipv6.ProtocolNumber
		}
		if e := client.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix()}, stack.AddressProperties{}); e != nil {
			t.Fatal(e)
		}
	}
	client.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	devCtx, cancel := context.WithCancel(ctx)
	dev := &fixtureVPNTUN{ctx: devCtx, link: link}
	serving := make(chan struct{})
	go func() {
		defer close(serving)
		g.Serve(dev)
	}()
	stop := sync.OnceFunc(func() {
		cancel()
		<-serving
		g.Close()
		client.Close()
		link.Close()
		client.Wait()
	})
	return g, client, stop

}

// fixtureVPNTUN models the OS TUN contract using a synthetic kernel stack.
// Only packet I/O and BatchSize are used by the gateway.
type fixtureVPNTUN struct {
	tun.Device
	ctx  context.Context
	link *channel.Endpoint
}

func (d *fixtureVPNTUN) BatchSize() int           { return 1 }
func (d *fixtureVPNTUN) Events() <-chan tun.Event { return nil }
func (d *fixtureVPNTUN) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	p := d.link.ReadContext(d.ctx)
	if p == nil {
		return 0, io.EOF
	}
	defer p.DecRef()
	v := p.ToView()
	defer v.Release()
	n := copy(slab[64:], v.AsSlice())
	packets[0] = tun.ReadPacket{Offset: 64, Size: n}
	return 1, nil
}
func (d *fixtureVPNTUN) Write(bs [][]byte, offset int) (int, error) {
	for _, b := range bs {
		b = b[offset:]
		proto := ipv4.ProtocolNumber
		if b[0]>>4 == 6 {
			proto = ipv6.ProtocolNumber
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), b...))})
		d.link.InjectInbound(proto, p)
		p.DecRef()
	}
	return len(bs), nil
}
