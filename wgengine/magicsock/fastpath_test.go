// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"tailscale.com/disco"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/fastpath"
	"tailscale.com/net/fastpath/fastpathtest"
	"tailscale.com/net/packet"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/netlogfunc"
	"tailscale.com/types/nettype"
	"tailscale.com/util/mak"
)

// fastPathTestPeer is a disco peer on a Conn with a fake external data plane.
type fastPathTestPeer struct {
	t    *testing.T
	fp   *fastpathtest.Core
	c    *Conn
	de   *endpoint
	node *tailcfg.Node
}

var (
	fpAddr1 = netip.MustParseAddrPort("127.0.0.1:9") // discard
	fpAddr2 = netip.MustParseAddrPort("127.0.0.2:9")
)

func fastPathOptions(fp fastpath.Core) func(*Options) {
	return func(o *Options) {
		o.FastPath = fp
		o.TestOnlyPacketListener = localhostListener{}
	}
}

func newFastPathTestPeer(t *testing.T, mod ...func(*tailcfg.Node)) *fastPathTestPeer {
	t.Helper()
	fp := fastpathtest.New()
	c, _ := newTestConnAndRegistry(t, fastPathOptions(fp))
	p := &fastPathTestPeer{t: t, fp: fp, c: c, node: &tailcfg.Node{
		ID:        1,
		Key:       key.NewNode().Public(),
		DiscoKey:  key.NewDisco().Public(),
		Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")},
		Endpoints: []netip.AddrPort{fpAddr1, fpAddr2},
	}}
	for _, f := range mod {
		f(p.node)
	}
	c.SetNetworkMap(tailcfg.NodeView{}, []tailcfg.NodeView{p.node.View()})
	var ok bool
	c.mu.Lock()
	p.de, ok = c.peerMap.endpointForNodeID(1)
	c.mu.Unlock()
	if !ok {
		t.Fatal("no endpoint")
	}
	return p
}

// pong gives the peer a new trusted best address, as a pong from it does.
func (p *fastPathTestPeer) pong(ap netip.AddrPort) {
	p.t.Helper()
	p.de.mu.Lock()
	txid := stun.NewTxID()
	mak.Set(&p.de.sentPing, txid, sentPing{to: epAddr{ap: ap}, at: mono.Now(), timer: time.AfterFunc(time.Hour, func() {}), purpose: pingHeartbeat})
	if p.de.bestAddr.ap != ap {
		p.de.trustBestAddrUntil = 0 // else the current one stays the best
	}
	p.de.mu.Unlock()
	p.c.mu.Lock()
	defer p.c.mu.Unlock()
	if !p.de.handlePongConnLocked(&disco.Pong{TxID: txid, Src: fpAddr1}, &discoInfo{discoKey: p.node.DiscoKey}, epAddr{ap: ap}) {
		p.t.Fatal("pong of an unknown ping")
	}
}

// send sends a data packet, which starts the heartbeat.
func (p *fastPathTestPeer) send() {
	p.t.Helper()
	if err := p.de.send(0, [][]byte{make([]byte, packet.GeneveFixedHeaderLength+32)}, packet.GeneveFixedHeaderLength, false); err != nil {
		p.t.Fatalf("send: %v", err)
	}
}

// path returns the only path that is not closed, or nil.
func (p *fastPathTestPeer) path() (open *fastpathtest.Path) {
	p.t.Helper()
	for _, path := range p.fp.Paths(p.node.Key) {
		if !path.State().Closed {
			if open != nil {
				p.t.Fatal("more than one open path")
			}
			open = path
		}
	}
	return open
}

// published returns the published address, invalid if there is none.
func (p *fastPathTestPeer) published() netip.AddrPort {
	if path := p.path(); path != nil {
		return path.State().Addr
	}
	return netip.AddrPort{}
}

// establish publishes ap.
func (p *fastPathTestPeer) establish(ap netip.AddrPort) {
	p.t.Helper()
	p.pong(ap)
	p.send()
	if got := p.published(); got != ap {
		p.t.Fatalf("published %v, want %v", got, ap)
	}
}

func TestFastPathPublish(t *testing.T) {
	p := newFastPathTestPeer(t)
	p.pong(fpAddr1)
	if got := p.path(); got != nil {
		t.Errorf("path was opened without a running heartbeat: %+v", got.State())
	}
	p.send()
	st := p.path().State()
	if st.Addr != fpAddr1 || st.Valid <= 0 || st.Valid > trustUDPAddrDuration {
		t.Errorf("state = %+v, want %v valid for up to %v", st, fpAddr1, trustUDPAddrDuration)
	}
	p.send()
	if got := p.path().State(); got != st {
		t.Errorf("publication without a change: %+v, was %+v", got, st)
	}
	p.pong(fpAddr1)
	if got := p.path().State(); got.Sets != st.Sets+1 || got.Token != st.Token {
		t.Errorf("after an extension: %+v, was %+v", got, st)
	}
	p.pong(fpAddr2)
	if got := p.path().State(); got.Addr != fpAddr2 || got.Token == st.Token {
		t.Errorf("after an address change: %+v, was %+v", got, st)
	}
	if n := len(p.fp.Paths(p.node.Key)); n != 1 {
		t.Errorf("%d paths were opened, want 1", n)
	}
}

// TestFastPathMutationSites checks that every site that ends the trust in an
// address withdraws it before it releases de.mu.
func TestFastPathMutationSites(t *testing.T) {
	relay := addrQuality{epAddr: epAddr{ap: fpAddr2}, relayServerDisco: key.NewDisco().Public()}
	relay.vni.Set(7)
	tests := []struct {
		name   string
		do     func(p *fastPathTestPeer)
		closed bool // rather than only withdrawn
	}{
		{name: "udpRelayEndpointReady", do: func(p *fastPathTestPeer) {
			p.de.mu.Lock()
			p.de.bestAddr.latency = time.Hour // make the relay better
			p.de.trustBestAddrUntil = 0
			p.de.mu.Unlock()
			p.de.udpRelayEndpointReady(relay)
		}},
		{name: "deleteEndpointLocked", do: func(p *fastPathTestPeer) {
			p.node.Endpoints = []netip.AddrPort{fpAddr2}
			p.c.UpsertPeer(p.node.View())
		}},
		{name: "heartbeat of an idle session", do: func(p *fastPathTestPeer) {
			p.de.mu.Lock()
			p.de.lastSendExt = mono.Now().Add(-time.Hour)
			p.de.mu.Unlock()
			p.de.heartbeat()
		}},
		{name: "changedActiveDiscoLocked", do: func(p *fastPathTestPeer) {
			p.node.DiscoKey = key.NewDisco().Public()
			p.c.UpsertPeer(p.node.View())
		}},
		{name: "expired", do: func(p *fastPathTestPeer) {
			p.node.KeyExpiry = time.Now().Add(-time.Hour)
			p.node.Expired = true
			p.c.UpsertPeer(p.node.View())
		}},
		{name: "noteBadEndpoint", do: func(p *fastPathTestPeer) { p.de.noteBadEndpoint(epAddr{ap: fpAddr1}) }},
		{name: "noteConnectivityChange", do: func(p *fastPathTestPeer) { p.c.resetEndpointStates() }},
		{name: "discoPingTimeout", do: func(p *fastPathTestPeer) {
			txid := stun.NewTxID()
			p.de.mu.Lock()
			p.de.trustBestAddrUntil = 1
			p.de.sentPing[txid] = sentPing{to: epAddr{ap: fpAddr1}, timer: time.NewTimer(time.Hour)}
			p.de.mu.Unlock()
			p.de.discoPingTimeout(txid)
		}},
		{name: "stopAndReset", do: func(p *fastPathTestPeer) { p.de.stopAndReset() }},
		{name: "setHeartbeatDisabled", do: func(p *fastPathTestPeer) { p.de.setHeartbeatDisabled(true) }, closed: true},
		{name: "updateFromNode with silent disco", do: func(p *fastPathTestPeer) { p.de.updateFromNode(p.node.View(), true, false) }, closed: true},
		{name: "deleteEndpoint", do: func(p *fastPathTestPeer) { p.c.RemovePeer(1) }, closed: true},
		{name: "Conn.Close", do: func(p *fastPathTestPeer) { p.c.Close() }, closed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newFastPathTestPeer(t)
			p.establish(fpAddr1)
			tt.do(p)
			st := p.fp.Paths(p.node.Key)[0].State()
			if st.Addr.IsValid() {
				t.Errorf("%v is still published", st.Addr)
			}
			if st.Closed != tt.closed {
				t.Errorf("closed = %v, want %v", st.Closed, tt.closed)
			}
		})
	}
}

func TestFastPathNoPath(t *testing.T) {
	t.Run("wireguard-only", func(t *testing.T) {
		p := newFastPathTestPeer(t, func(n *tailcfg.Node) {
			n.IsWireGuardOnly = true
			n.DiscoKey = key.DiscoPublic{}
		})
		p.send()
		p.de.noteRecvActivity(epAddr{ap: fpAddr1}, mono.Now())
		p.send()
		if n := len(p.fp.Paths(p.node.Key)); n != 0 {
			t.Errorf("%d paths were opened", n)
		}
	})
	t.Run("silent-disco", func(t *testing.T) {
		p := newFastPathTestPeer(t)
		p.de.setHeartbeatDisabled(true)
		p.pong(fpAddr1)
		p.send()
		if n := len(p.fp.Paths(p.node.Key)); n != 0 {
			t.Errorf("%d paths were opened", n)
		}
		p.de.setHeartbeatDisabled(false)
		p.establish(fpAddr1)
	})
	t.Run("deleted", func(t *testing.T) {
		p := newFastPathTestPeer(t)
		p.establish(fpAddr1)
		p.c.RemovePeer(1)
		p.pong(fpAddr1) // a late goroutine
		p.send()
		if p.path() != nil {
			t.Error("a deleted endpoint opened a path")
		}
		p.de.stopAndReset()
	})
	t.Run("zone", func(t *testing.T) {
		ap := netip.MustParseAddrPort("[fe80::1%1]:9")
		p := newFastPathTestPeer(t, func(n *tailcfg.Node) { n.Endpoints = []netip.AddrPort{ap} })
		p.pong(ap)
		p.de.mu.Lock()
		p.de.noteTxActivityExtTriggerLocked(mono.Now())
		p.de.publishFastPathLocked()
		p.de.mu.Unlock()
		if got := p.published(); got.IsValid() {
			t.Errorf("published %v", got)
		}
	})
}

func TestFastPathSendError(t *testing.T) {
	p := newFastPathTestPeer(t)
	p.establish(fpAddr1)
	path := p.path()
	token := path.State().Token

	path.SendErr(token-1, syscall.EHOSTUNREACH)
	if got := p.published(); got != fpAddr1 {
		t.Fatalf("an error of an old address had an effect: published %v", got)
	}

	// An error that says nothing about the address. The address must be published
	// again, although nothing has changed.
	path.SendErr(token, syscall.ENETUNREACH)
	if got := p.published(); got.IsValid() {
		t.Errorf("published %v after the error", got)
	}
	p.send()
	st := path.State()
	if st.Addr != fpAddr1 || st.Token == token {
		t.Errorf("not published with a new token after the error: %+v", st)
	}

	path.SendErr(st.Token, syscall.EHOSTUNREACH)
	p.de.mu.Lock()
	best := p.de.bestAddr
	p.de.mu.Unlock()
	if best.ap.IsValid() || p.published().IsValid() {
		t.Errorf("best address %v, published %v after EHOSTUNREACH", best, p.published())
	}

	last := p.c.lastErrRebind.Load()
	p.establish(fpAddr1)
	path.SendErr(path.State().Token, syscall.EPERM)
	if p.c.lastErrRebind.Load() == last {
		t.Error("no rebind after EPERM")
	}
}

func TestFastPathPull(t *testing.T) {
	p := newFastPathTestPeer(t)
	p.establish(fpAddr1)
	path := p.path()
	long := mono.Now().Add(-time.Hour)
	setLast := func(ext mono.Time) {
		p.de.mu.Lock()
		defer p.de.mu.Unlock()
		p.de.lastSendExt, p.de.lastSendAny = ext, ext
		p.de.lastRecvUDPAny.Store(long)
		p.de.lastRecvWG.Store(long)
	}
	near := func(got mono.Time, ago time.Duration) bool {
		d := mono.Since(got) - ago
		return d >= 0 && d < 5*time.Second
	}

	setLast(long)
	pkts0, bytes0 := p.c.metrics.inboundPacketsIPv4Total.Value(), p.c.metrics.outboundBytesIPv4Total.Value()
	pkts6, bytes6 := p.c.metrics.inboundPacketsIPv6Total.Value(), p.c.metrics.inboundBytesIPv6Total.Value()
	path.SetStats(fastpath.PathStats{TxAge: 10 * time.Second, RxAge: 20 * time.Second, TxPkts: 1, TxBytes: 100, Rx4Pkts: 2, Rx4Bytes: 200, Rx6Pkts: 3, Rx6Bytes: 300})
	p.de.heartbeat()
	p.de.heartbeat() // must not count twice
	p.de.mu.Lock()
	ext, timer := p.de.lastSendExt, p.de.heartBeatTimer
	p.de.mu.Unlock()
	if !near(ext, 10*time.Second) {
		t.Errorf("sent %v ago, want 10s", mono.Since(ext))
	}
	if !near(p.de.lastRecvUDPAny.Load(), 20*time.Second) || !near(p.de.lastRecv(), 20*time.Second) {
		t.Errorf("received %v and %v ago, want 20s", mono.Since(p.de.lastRecvUDPAny.Load()), mono.Since(p.de.lastRecv()))
	}
	// Packets of the data plane do not put off the periodic check of the peer that
	// Go's packets come from.
	path.SetStats(fastpath.PathStats{TxAge: 10 * time.Second, TxPkts: 1, TxBytes: 100, Rx4Pkts: 2, Rx4Bytes: 200, Rx6Pkts: 3, Rx6Bytes: 300})
	p.de.heartbeat()
	if !p.de.noteRecvActivity(epAddr{ap: fpAddr1}, mono.Now()) {
		t.Error("the check of the peer was put off")
	}
	if timer == nil {
		t.Error("the heartbeat stopped although the data plane sends")
	}
	if got := p.c.metrics.inboundPacketsIPv4Total.Value() - pkts0; got != 2 {
		t.Errorf("%d inbound packets, want 2", got)
	}
	// The peer may send over IPv6 although its trusted address is IPv4.
	if p6, b6 := p.c.metrics.inboundPacketsIPv6Total.Value()-pkts6, p.c.metrics.inboundBytesIPv6Total.Value()-bytes6; p6 != 3 || b6 != 300 {
		t.Errorf("%d inbound packets with %d bytes over IPv6, want 3 with 300", p6, b6)
	}
	if got := p.c.metrics.outboundBytesIPv4Total.Value() - bytes0; got != 100 {
		t.Errorf("%d outbound bytes, want 100", got)
	}

	// After a reset the endpoint must not look active.
	setLast(0)
	p.de.mu.Lock()
	p.de.pullFastPathLocked()
	ext = p.de.lastSendExt
	p.de.mu.Unlock()
	if !ext.IsZero() {
		t.Error("lastSendExt was set after a reset")
	}
}

func TestFastPathSocketChange(t *testing.T) {
	p := newFastPathTestPeer(t)
	p.establish(fpAddr1)
	sets := p.path().State().Sets
	p.c.fastPathSocketGen.Add(1)
	p.send()
	if got := p.path().State().Sets; got != sets+1 {
		t.Errorf("%d publications after a socket change, want %d", got, sets+1)
	}
}

func TestFastPathKeyAndPark(t *testing.T) {
	fp := fastpathtest.New()
	c, _ := newTestConnAndRegistry(t, fastPathOptions(fp))
	setActive := func(v bool) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.endpointsUpdateActive = v
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		if err := tstest.WaitFor(10*time.Second, func() error {
			c.mu.Lock()
			defer c.mu.Unlock()
			if !cond() {
				return errConnClosed // any error
			}
			return nil
		}); err != nil {
			t.Fatal(what)
		}
	}
	// firstKey sets a key after there was none. That starts an endpoint update on
	// its own goroutine. runUpdate waits for it.
	firstKey := func() {
		setActive(true) // so that the update has to queue up
		c.SetPrivateKey(key.NewNode())
	}
	runUpdate := func() {
		t.Helper()
		waitFor("no endpoint update after the key", func() bool { return c.wantEndpointsUpdate != "" })
		c.updateEndpoints("test") // starts the queued one
		waitFor("endpoint update does not end", func() bool { return !c.endpointsUpdateActive })
	}

	if fp.Blocked() != fastpath.NoKey || fp.Parked() {
		t.Fatalf("at start: blocked %v, parked %v", fp.Blocked(), fp.Parked())
	}
	c.updateEndpoints("test")
	if fp.Parked() {
		t.Error("parked although there never was a key")
	}

	firstKey()
	if fp.Blocked() != 0 || fp.Parked() {
		t.Errorf("with a key: blocked %v, parked %v", fp.Blocked(), fp.Parked())
	}
	runUpdate()

	fp.TakeCalls()
	c.SetPrivateKey(key.NewNode())
	if calls := fp.TakeCalls(); len(calls) != 0 {
		t.Errorf("calls at a key rotation: %v", calls)
	}

	c.SetPrivateKey(key.NodePrivate{})
	if want := []string{"block(1,true)", "park(true)"}; !slices.Equal(fp.TakeCalls(), want) || !fp.Parked() {
		t.Errorf("pause without an endpoint update: parked %v, want calls %v", fp.Parked(), want)
	}

	firstKey()
	if want := []string{"park(false)", "block(1,false)"}; !slices.Equal(fp.TakeCalls(), want) {
		t.Errorf("calls at resume are not %v", want)
	}
	runUpdate()

	// A pause while an endpoint update runs: its netcheck needs the STUN replies.
	setActive(true)
	c.SetPrivateKey(key.NodePrivate{})
	if fp.Parked() || fp.Blocked()&fastpath.NoKey == 0 {
		t.Errorf("pause during an endpoint update: parked %v, blocked %v", fp.Parked(), fp.Blocked())
	}
	c.updateEndpoints("test")
	if !fp.Parked() {
		t.Error("not parked after the endpoint update")
	}
}

func TestFastPathBlocks(t *testing.T) {
	fp := fastpathtest.New()
	c, _ := newTestConnAndRegistry(t, fastPathOptions(fp))
	fp.SetBlock(fastpath.NoKey, false)
	check := func(what string, want fastpath.Block) {
		t.Helper()
		if got := fp.Blocked(); got != want {
			t.Errorf("%s: blocked %v, want %v", what, got, want)
		}
	}
	c.SetNetworkUp(false)
	check("network down", fastpath.NetDown)
	c.SetNetworkUp(true)
	check("network up", 0)
	if buildfeatures.HasCapture {
		c.InstallCaptureHook(func(packet.CapturePath, time.Time, []byte, packet.CaptureMeta) {})
		check("capture", fastpath.CaptureSock)
		c.InstallCaptureHook(nil)
		check("no capture", 0)
	}
	if buildfeatures.HasNetLog {
		c.SetConnectionCounter(netlogfunc.ConnectionCounter(func(ipproto.Proto, netip.AddrPort, netip.AddrPort, int, int, bool) {}))
		check("netlog", fastpath.NetlogSock)
		c.SetConnectionCounter(nil)
		check("no netlog", 0)
	}
	c.Close()
	check("closed", fastpath.Closing)
}

// brokenConn is a conn whose reads fail with EBADF while broken is set, like the
// ones of a socket that the external data plane has given up.
type brokenConn struct {
	nettype.PacketConn
	broken *atomic.Bool
}

func (c brokenConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, ap, err := c.PacketConn.ReadFromUDPAddrPort(b)
	if err == nil && c.broken.Load() {
		return 0, netip.AddrPort{}, &net.OpError{Op: "read", Err: syscall.EBADF}
	}
	return n, ap, err
}

// TestFastPathAdopt checks that each socket is adopted, that a dead one is
// replaced once, and that plain sockets follow after a Disable.
func TestFastPathAdopt(t *testing.T) {
	fp := fastpathtest.New()
	var broken atomic.Bool
	var adopted4 atomic.Int32
	fp.Adopt = func(network string, pc nettype.PacketConn) nettype.PacketConn {
		if network == "udp4" {
			adopted4.Add(1)
		}
		return brokenConn{pc, &broken}
	}
	c, _ := newTestConnAndRegistry(t, fastPathOptions(fp))
	if adopted4.Load() != 1 {
		t.Fatalf("%d adopted, want 1", adopted4.Load())
	}
	port := c.LocalPort()
	c.Rebind()
	if adopted4.Load() != 2 || c.LocalPort() != port {
		t.Errorf("after a rebind: %d adopted, port %d; want 2, %d", adopted4.Load(), c.LocalPort(), port)
	}

	fns, _, err := c.Bind().Open(0)
	if err != nil {
		t.Fatal(err)
	}
	receive4 := c.mkReceiveFunc(udpReceiveConfig{ruc: &c.pconn4, family: "IPv4"})
	_ = fns
	go receive4(make([]byte, 2000), make([]conn.ReceivedPacket, 1))
	broken.Store(true)
	poke := func() {
		s, err := net.Dial("udp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String())
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		s.Write([]byte("x"))
	}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		poke()
	}
	if got := adopted4.Load(); got != 3 {
		t.Errorf("%d adoptions after 2s of read errors, want one more (3)", got)
	}
	broken.Store(false)

	fp.Disable()
	if _, ok := c.pconn4.connAt(0).(brokenConn); ok {
		t.Error("the socket is still adopted after Disable")
	}
	if c.LocalPort() != port {
		t.Errorf("port %d after Disable, want %d", c.LocalPort(), port)
	}
}
