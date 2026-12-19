// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/tailcfg"
)

func ip(s string) netip.Addr      { return netip.MustParseAddr(s) }
func ap(s string) netip.AddrPort  { return netip.MustParseAddrPort(s) }
func (n *tnode) hostPort() string { return fmt.Sprintf("%s:%d", n.host, mdnsPort) }

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// wireRec is one datagram that was multicast on a segment.
type wireRec struct {
	src      netip.AddrPort
	data     []byte
	injected bool // sent by a relay, as opposed to by a device on the LAN
}

// segment is a link-layer network. Everything multicast on it is heard by
// every socket on it, including the sender's own sockets (multicast loopback).
type segment struct {
	name string

	mu      sync.Mutex
	conns   map[*fakeConn]bool
	log     []wireRec
	unicast []unicastRec
}

// unicastRec is a datagram sent directly to a host.
type unicastRec struct {
	src, dst netip.AddrPort
	data     []byte
}

func (s *segment) unicasts() []unicastRec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]unicastRec(nil), s.unicast...)
}

func (s *segment) deliver(src netip.AddrPort, pkt []byte, injected bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log = append(s.log, wireRec{src, append([]byte(nil), pkt...), injected})
	for c := range s.conns {
		if c.isV6 != src.Addr().Is6() {
			continue
		}
		select {
		case c.rx <- fakePkt{src, append([]byte(nil), pkt...)}:
		default: // full: dropped, like a real socket buffer
		}
	}
}

// say multicasts pkt as if a device on the LAN (not a relay) had sent it.
func (s *segment) say(src netip.AddrPort, pkt []byte) { s.deliver(src, pkt, false) }

func (s *segment) injected() []wireRec {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ret []wireRec
	for _, r := range s.log {
		if r.injected {
			ret = append(ret, r)
		}
	}
	return ret
}

func (s *segment) logLen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.log)
}

type fakePkt struct {
	src  netip.AddrPort
	data []byte
}

type fakeConn struct {
	seg    *segment
	name   string
	isV6   bool
	host   netip.Addr
	prefix netip.Prefix // the LAN's addresses
	rx     chan fakePkt
	done   chan struct{}
	closed sync.Once
}

func (c *fakeConn) iface() string { return c.name }
func (c *fakeConn) v6() bool      { return c.isV6 }

func (c *fakeConn) read(buf []byte) (int, netip.AddrPort, error) {
	select {
	case p := <-c.rx:
		return copy(buf, p.data), p.src, nil
	case <-c.done:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (c *fakeConn) inject(pkt []byte) error {
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	c.seg.deliver(netip.AddrPortFrom(c.host, mdnsPort), pkt, true)
	return nil
}

func (c *fakeConn) replyUnicast(dst netip.AddrPort, pkt []byte) error {
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	if !c.prefix.Contains(dst.Addr()) {
		return fmt.Errorf("%v is not on %s", dst, c.name)
	}
	c.seg.mu.Lock()
	defer c.seg.mu.Unlock()
	c.seg.unicast = append(c.seg.unicast, unicastRec{netip.AddrPortFrom(c.host, mdnsPort), dst, append([]byte(nil), pkt...)})
	return nil
}

func (c *fakeConn) close() error {
	c.closed.Do(func() {
		close(c.done)
		c.seg.mu.Lock()
		delete(c.seg.conns, c)
		c.seg.mu.Unlock()
	})
	return nil
}

// tnode is one machine running a relay.
type tnode struct {
	name  string
	id    tailcfg.NodeID
	seg   *segment
	host  netip.Addr
	host6 netip.Addr // optional link-local address
	ts4   netip.Addr
	r     *relay
	net   *tnet

	mu        sync.Mutex
	peers     []*tnode
	sendErr   error
	sendCalls int
	probes    int // of sendCalls, those that carried no datagrams
	opened    int
	ifaces    []ifaceInfo
	gate      chan struct{} // if non-nil, send blocks until it is closed

	afterQ []func() // work waiting out the holdoff, if the test holds it (see holdFor)

	// advertise are the endpoints that the node's peers are told it has; none
	// by default, which is a peer that tells us nothing (see mayBeOnOurLAN).
	// Set before tn.start.
	advertise []netip.Addr

	selfInfo *selfInfo
	ifSeg    map[string]*segment   // interfaces added by addIface: the LAN each is on
	ifHost   map[string]netip.Addr // and the node's address on it
}

// addIface gives the node another network, like a Docker bridge or a second
// network card, with an address of its own on it.
func (n *tnode) addIface(name string, seg *segment, addr string) {
	n.mu.Lock()
	if n.ifSeg == nil {
		n.ifSeg, n.ifHost = make(map[string]*segment), make(map[string]netip.Addr)
	}
	n.ifSeg[name], n.ifHost[name] = seg, ip(addr)
	n.ifaces = append(n.ifaces, ifaceInfo{
		Name:  name,
		Index: len(n.ifaces) + 1,
		Flags: net.FlagUp | net.FlagMulticast | net.FlagBroadcast,
		Addrs: []netip.Prefix{netip.PrefixFrom(ip(addr), 24)},
	})
	n.selfInfo.local[ip(addr)] = true
	n.mu.Unlock()
	n.r.syncLANs()
}

func (n *tnode) setSendErr(err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sendErr = err
}

func (n *tnode) probeCalls() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.probes
}

func (n *tnode) calls() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.sendCalls
}

func (n *tnode) stat(name string) int64 { return n.r.stats.snapshot()[name] }

// tnet is a set of segments and nodes.
type tnet struct {
	t     *testing.T
	clk   *fakeClock
	segs  []*segment
	nodes []*tnode
	byID  map[tailcfg.NodeID]*tnode
}

func newTnet(t *testing.T) *tnet {
	return &tnet{
		t:    t,
		clk:  &fakeClock{t: time.Unix(1_700_000_000, 0)},
		byID: make(map[tailcfg.NodeID]*tnode),
	}
}

func (tn *tnet) segment(name string) *segment {
	s := &segment{name: name, conns: make(map[*fakeConn]bool)}
	tn.segs = append(tn.segs, s)
	return s
}

func (tn *tnet) node(name string, seg *segment, host, ts4 string) *tnode {
	n := &tnode{
		name: name,
		id:   tailcfg.NodeID(len(tn.nodes) + 1),
		seg:  seg,
		host: ip(host),
		ts4:  ip(ts4),
		net:  tn,
	}
	n.ifaces = []ifaceInfo{{
		Name:  "en0",
		Index: 1,
		Flags: net.FlagUp | net.FlagMulticast | net.FlagBroadcast,
		Addrs: []netip.Prefix{netip.PrefixFrom(n.host, 24)},
	}}
	self := &selfInfo{local: map[netip.Addr]bool{n.host: true}, ts4: n.ts4}
	n.selfInfo = self
	n.r = newRelay(tn.t.Logf, deps{
		interfaces: func() ([]ifaceInfo, error) {
			n.mu.Lock()
			defer n.mu.Unlock()
			return append([]ifaceInfo(nil), n.ifaces...), nil
		},
		openLAN: func(i ifaceInfo, v6 bool) (lanConn, error) {
			host := n.host
			if v6 && n.host6.IsValid() {
				host = n.host6
			}
			seg := n.seg
			n.mu.Lock()
			if s := n.ifSeg[i.Name]; s != nil {
				seg, host = s, n.ifHost[i.Name]
			}
			n.mu.Unlock()
			c := &fakeConn{
				seg: seg, name: i.Name, isV6: v6, host: host, prefix: i.Addrs[0].Masked(),
				rx: make(chan fakePkt, 1024), done: make(chan struct{}),
			}
			seg.mu.Lock()
			seg.conns[c] = true
			seg.mu.Unlock()
			n.mu.Lock()
			n.opened++
			n.mu.Unlock()
			return c, nil
		},
		peers: func() []peerInfo {
			n.mu.Lock()
			defer n.mu.Unlock()
			var ret []peerInfo
			for _, p := range n.peers {
				ret = append(ret, peerInfo{ID: p.id, Name: p.name, Base: "http://" + p.ts4.String() + ":1", Addrs: []netip.Addr{p.ts4}, Endpoints: p.advertise})
			}
			return ret
		},
		send: n.send,
		self: func() *selfInfo { return self },
		now:  tn.clk.Now,
	})
	tn.nodes = append(tn.nodes, n)
	tn.byID[n.id] = n
	return n
}

// send delivers a batch to the peer's relay, through the JSON encoding that
// the real PeerAPI uses.
func (n *tnode) send(ctx context.Context, p peerInfo, items []packetItem) error {
	n.mu.Lock()
	n.sendCalls++
	if items == nil {
		n.probes++
	}
	err := n.sendErr
	gate := n.gate
	n.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err != nil {
		return err
	}
	body, err := json.Marshal(batchMsg{Packets: items})
	if err != nil {
		return err
	}
	var msg batchMsg
	if err := json.Unmarshal(body, &msg); err != nil {
		return err
	}
	n.net.byID[p.ID].r.fromPeer(n.id, msg.Packets)
	return nil
}

// hold stalls every node's tunnel, so that what the relays hear on their LANs
// is heard by all of them before any of it reaches a peer. That is the order in
// which things happen when the LAN is quicker than the tunnel, which it is, but
// which a test can't count on without this. The returned function lets what
// has been held through.
func (tn *tnet) hold() (release func()) {
	gate := make(chan struct{})
	for _, n := range tn.nodes {
		n.mu.Lock()
		n.gate = gate
		n.mu.Unlock()
	}
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	tn.t.Cleanup(release)
	return release
}

// mesh makes every node a peer of every other node.
func (tn *tnet) mesh() {
	for _, a := range tn.nodes {
		for _, b := range tn.nodes {
			if a != b {
				a.peers = append(a.peers, b)
			}
		}
	}
}

func (tn *tnet) start() {
	for _, n := range tn.nodes {
		n.r.start()
	}
	tn.t.Cleanup(func() {
		for _, n := range tn.nodes {
			n.r.close()
		}
	})
}

func (tn *tnet) fingerprint() string {
	var sb strings.Builder
	for _, n := range tn.nodes {
		fmt.Fprintf(&sb, "%v;", n.r.stats.snapshot())
	}
	for _, s := range tn.segs {
		fmt.Fprintf(&sb, "%d;", s.logLen())
	}
	return sb.String()
}

// settle waits until nothing is happening on the network any more. A
// forwarding loop would keep changing the fingerprint until the deadline.
func (tn *tnet) settle() {
	tn.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var prev string
	stable := 0
	for time.Now().Before(deadline) {
		cur := tn.fingerprint()
		if cur == prev {
			if stable++; stable >= 8 {
				return
			}
		} else {
			prev, stable = cur, 0
		}
		time.Sleep(10 * time.Millisecond)
	}
	tn.t.Fatal("network did not settle: forwarding loop or packet storm?")
}

func classesOf(t *testing.T, pkt []byte) []dnsmessage.Class { return questionClasses(t, pkt) }

func TestRelayTwoLANs(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	b := tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	// A laptop on lan1 browses for printers, asking for unicast replies.
	lan1.say(ap("192.168.1.50:5353"), buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, true))
	tn.settle()

	inj := lan2.injected()
	if len(inj) != 1 {
		t.Fatalf("lan2 saw %d injected packets; want 1", len(inj))
	}
	if inj[0].src != ap(b.hostPort()) {
		t.Errorf("query injected from %v; want %v (the shared mDNS port)", inj[0].src, b.hostPort())
	}
	if got := classesOf(t, inj[0].data); len(got) != 1 || got[0] != dnsmessage.ClassINET {
		t.Errorf("injected query classes = %#x; want the QU bit cleared", got)
	}
	if n := len(lan1.injected()); n != 0 {
		t.Errorf("lan1 saw %d injected packets; the query must not echo back", n)
	}

	// A service on B answers, listing B's own address and a neighbor's.
	lan2.say(ap(b.hostPort()), buildResponse(t, "b.local.", ip("192.168.2.5"), ip("192.168.2.77")))
	tn.settle()

	inj = lan1.injected()
	if len(inj) != 1 {
		t.Fatalf("lan1 saw %d injected packets; want 1", len(inj))
	}
	if inj[0].src != ap(a.hostPort()) {
		t.Errorf("response injected from %v; want %v", inj[0].src, a.hostPort())
	}
	got := addrsOf(t, inj[0].data)
	want := []netip.Addr{ip("100.64.0.2"), ip("192.168.2.77")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("response addresses = %v; want %v (own address rewritten, neighbor's kept)", got, want)
	}
	if n := len(lan2.injected()); n != 1 {
		t.Errorf("lan2 saw %d injected packets in total; want only the query", n)
	}
	if n := a.stat("send_errors") + b.stat("send_errors"); n != 0 {
		t.Errorf("%d send errors", n)
	}
}

// TestRelayIsOneHop checks that three LANs in a full mesh each get exactly one
// copy: a datagram relayed from LAN 1 is not forwarded again by the relay
// that injected it.
func TestRelayIsOneHop(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2, lan3 := tn.segment("lan1"), tn.segment("lan2"), tn.segment("lan3")
	tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.node("C", lan3, "192.168.3.5", "100.64.0.3")
	tn.mesh()
	tn.start()

	lan1.say(ap("192.168.1.50:5353"), buildQuery(t, "_airplay._tcp.local.", dnsmessage.TypePTR, true))
	tn.settle()

	for _, c := range []struct {
		seg  *segment
		want int
	}{{lan1, 0}, {lan2, 1}, {lan3, 1}} {
		if got := len(c.seg.injected()); got != c.want {
			t.Errorf("%s: %d injected packets; want %d", c.seg.name, got, c.want)
		}
	}
}

// TestRelaySharedLAN checks that two relays on one LAN neither duplicate each
// other's work (beyond a benign race) nor echo packets back to where they came
// from, in either direction.
func TestRelaySharedLAN(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan1, "192.168.1.6", "100.64.0.2")
	tn.node("C", lan2, "192.168.2.5", "100.64.0.3")
	tn.mesh()
	tn.start()

	// From the single-relay LAN into the shared one. Both A and B receive it
	// from C, so both may inject it, but nothing may come back onto lan2.
	lan2.say(ap("192.168.2.50:5353"), buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, true))
	tn.settle()
	n1 := len(lan1.injected())
	if n1 < 1 || n1 > 2 {
		t.Errorf("lan1 saw %d injected copies; want 1 or 2", n1)
	}
	if n := len(lan2.injected()); n != 0 {
		t.Errorf("lan2 saw %d injected packets; want none (echo)", n)
	}

	// From the shared LAN to the other one: C must get exactly one copy even
	// though both A and B heard the query and forward it.
	lan1.say(ap("192.168.1.50:5353"), buildQuery(t, "_smb._tcp.local.", dnsmessage.TypePTR, true))
	tn.settle()
	if n := len(lan2.injected()); n != 1 {
		t.Errorf("lan2 saw %d injected packets; want exactly 1", n)
	}
	if n := len(lan1.injected()); n > n1+1 {
		t.Errorf("lan1 saw %d injected packets in total; want at most %d", n, n1+1)
	}

	// Once things are quiet they stay quiet.
	before := tn.fingerprint()
	time.Sleep(100 * time.Millisecond)
	if after := tn.fingerprint(); after != before {
		t.Error("network is still active after settling")
	}
}

func TestRelayDoesNotSendToPeerWhenNoPeers(t *testing.T) {
	tn := newTnet(t)
	lan1 := tn.segment("lan1")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.start() // no mesh: no peers
	lan1.say(ap("192.168.1.50:5353"), buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, false))
	tn.settle()
	if a.calls() != 0 || a.stat("queued") != 0 {
		t.Errorf("sent=%d queued=%d with no peers", a.calls(), a.stat("queued"))
	}
}

func TestRelayCaptureFilters(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	q := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, false)

	// A response from a port other than 5353 must be ignored (RFC 6762
	// section 11), and a legacy query that asks nothing isn't served.
	lan1.say(ap("192.168.1.50:49152"), buildResponse(t, "x.local.", ip("192.168.1.50")))
	// Garbage and non-query opcodes.
	lan1.say(ap("192.168.1.50:5353"), []byte("this is not dns"))
	bad := append([]byte(nil), q...)
	bad[2] |= 4 << 3
	lan1.say(ap("192.168.1.50:5353"), bad)
	// A packet that originates from this node's own Tailscale address.
	lan1.say(netip.AddrPortFrom(a.ts4, 5353), q)
	tn.settle()

	if n := len(lan2.injected()); n != 0 {
		t.Errorf("lan2 saw %d injected packets; want none", n)
	}
	if got := a.stat("lan_legacy"); got != 1 {
		t.Errorf("lan_legacy = %d; want 1 (the response from a port other than 5353)", got)
	}
	if got := a.stat("lan_invalid"); got != 2 {
		t.Errorf("lan_invalid = %d; want 2", got)
	}
}

func TestRelayFromPeerFilters(t *testing.T) {
	tn := newTnet(t)
	lan1 := tn.segment("lan1")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.start()

	const from = tailcfg.NodeID(77)
	item := func(pkt []byte) packetItem { return packetItem{Data: pkt, Orig: canonHash(pkt)} }

	t.Run("injects", func(t *testing.T) {
		q := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, true)
		a.r.fromPeer(from, []packetItem{item(q)})
		inj := lan1.injected()
		if len(inj) != 1 {
			t.Fatalf("injected %d packets; want 1", len(inj))
		}
		if c := classesOf(t, inj[0].data); c[0] != dnsmessage.ClassINET {
			t.Errorf("QU bit not cleared: %#x", c)
		}
	})

	t.Run("duplicate", func(t *testing.T) {
		before := len(lan1.injected())
		q := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, true)
		a.r.fromPeer(from, []packetItem{item(q)})
		if n := len(lan1.injected()); n != before {
			t.Errorf("a duplicate was injected again (%d -> %d)", before, n)
		}
	})

	t.Run("own-address-echo", func(t *testing.T) {
		before := len(lan1.injected())
		pkt := buildResponse(t, "a.local.", a.ts4, ip("100.64.0.9"))
		a.r.fromPeer(from, []packetItem{item(pkt)})
		if n := len(lan1.injected()); n != before {
			t.Error("a record holding our own Tailscale address was injected")
		}
		if got := a.stat("peer_echo"); got < 2 { // includes the duplicate above
			t.Errorf("peer_echo = %d; want >= 2", got)
		}
	})

	t.Run("same-lan", func(t *testing.T) {
		before := len(lan1.injected())
		q := buildQuery(t, "_afpovertcp._tcp.local.", dnsmessage.TypePTR, true)
		lan1.say(ap("192.168.1.50:5353"), q) // we hear it ourselves first
		tn.settle()
		a.r.fromPeer(from, []packetItem{item(q)})
		if n := len(lan1.injected()); n != before {
			t.Error("a datagram from our own LAN was injected back")
		}
		if got := a.stat("peer_same_lan"); got != 1 {
			t.Errorf("peer_same_lan = %d; want 1", got)
		}
	})

	t.Run("invalid", func(t *testing.T) {
		before := len(lan1.injected())
		a.r.fromPeer(from, []packetItem{
			{Data: []byte("junk"), Orig: 1},
			{Data: make([]byte, maxPacket+1), Orig: 2},
			{Data: nil, Orig: 3},
		})
		if n := len(lan1.injected()); n != before {
			t.Error("an invalid packet was injected")
		}
		if got := a.stat("peer_invalid"); got != 3 {
			t.Errorf("peer_invalid = %d; want 3", got)
		}
	})

	t.Run("rate-limit", func(t *testing.T) {
		before := a.stat("injected")
		var items []packetItem
		for i := range 1000 {
			items = append(items, item(buildQuery(t, fmt.Sprintf("host%d.local.", i), dnsmessage.TypeA, false)))
		}
		a.r.fromPeer(from, items)
		if got := a.stat("peer_limited"); got < 500 {
			t.Errorf("peer_limited = %d; want a flood to be mostly dropped", got)
		}
		if got := a.stat("injected") - before; got > 450 {
			t.Errorf("injected %d packets from one burst", got)
		}
		// Another peer has its own budget.
		before = a.stat("injected")
		a.r.fromPeer(from+1, []packetItem{item(buildQuery(t, "other.local.", dnsmessage.TypeA, false))})
		if got := a.stat("injected") - before; got != 1 {
			t.Errorf("a second peer was limited by the first (injected %d)", got)
		}
	})
}

func TestRelayPeerBackoff(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	b := tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	a.peers = []*tnode{b}
	tn.start()

	a.setSendErr(fmt.Errorf("%w (HTTP 404)", errPeerRefused))
	say := func(i int) {
		lan1.say(ap("192.168.1.50:5353"), buildQuery(t, fmt.Sprintf("n%d.local.", i), dnsmessage.TypeA, false))
		tn.settle()
	}

	say(0)
	if a.calls() != 1 {
		t.Fatalf("first packet: %d send calls; want 1", a.calls())
	}
	for i := 1; i <= 5; i++ {
		say(i)
	}
	if a.calls() != 1 {
		t.Errorf("%d send calls while peer is backed off; want still 1", a.calls())
	}
	if got := a.stat("peer_backed_off"); got != 5 {
		t.Errorf("peer_backed_off = %d; want 5", got)
	}

	// A refusal is retried only after the long backoff.
	tn.clk.Advance(backoffTransient + time.Second)
	say(6)
	if a.calls() != 1 {
		t.Errorf("retried after only %v; refusals should wait %v", backoffTransient, backoffRefused)
	}
	tn.clk.Advance(backoffRefused)
	a.setSendErr(nil)
	say(7)
	// The path is cold, so the first call is a probe, which carries nothing.
	if a.calls() != 3 || a.probeCalls() != 2 {
		t.Errorf("after backoff expired: %d send calls, %d of them probes; want 3 and 2 (probe, then the batch)", a.calls(), a.probeCalls())
	}
	if n := len(lan2.injected()); n != 1 {
		t.Errorf("lan2 saw %d injected packets after recovery; want 1", n)
	}

	// A transient error has the short backoff.
	a.setSendErr(fmt.Errorf("connection refused"))
	say(8)
	calls := a.calls()
	tn.clk.Advance(backoffTransient / 2)
	say(9)
	if a.calls() != calls {
		t.Errorf("transient failure: retried inside the backoff (%d calls, want %d)", a.calls(), calls)
	}
	tn.clk.Advance(backoffTransient)
	say(10)
	if a.calls() != calls+1 {
		t.Errorf("transient failure: %d calls, want %d (retry after short backoff)", a.calls(), calls+1)
	}
}

func TestRelayInterfaceChanges(t *testing.T) {
	tn := newTnet(t)
	lan1 := tn.segment("lan1")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	a.ifaces = append(a.ifaces,
		// None of these should get a socket.
		ifaceInfo{Name: "lo0", Index: 2, Flags: net.FlagUp | net.FlagMulticast | net.FlagLoopback, Addrs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		ifaceInfo{Name: "utun3", Index: 3, Flags: net.FlagUp | net.FlagMulticast | net.FlagPointToPoint, Addrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}},
		ifaceInfo{Name: "tailscale0", Index: 4, Flags: net.FlagUp | net.FlagMulticast, Addrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}},
		ifaceInfo{Name: "en9", Index: 5, Flags: net.FlagMulticast, Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}}, // down
	)
	tn.start()

	status := func() []string { return a.r.status().Interfaces }
	if got, want := status(), []string{"en0/ipv4"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("interfaces = %v; want %v", got, want)
	}

	// A new interface appears, with IPv4 and IPv6 link-local addresses.
	a.mu.Lock()
	a.ifaces = append(a.ifaces, ifaceInfo{
		Name: "en1", Index: 6, Flags: net.FlagUp | net.FlagMulticast,
		Addrs: []netip.Prefix{netip.MustParsePrefix("10.1.1.2/24"), netip.MustParsePrefix("fe80::1/64")},
	})
	a.mu.Unlock()
	a.r.syncLANs()
	if got, want := status(), []string{"en0/ipv4", "en1/ipv4", "en1/ipv6"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("interfaces = %v; want %v", got, want)
	}

	// Syncing again with nothing changed opens nothing.
	opened := a.stat("lan_conns")
	a.r.syncLANs()
	if got := a.stat("lan_conns"); got != opened {
		t.Errorf("a no-op sync opened %d sockets", got-opened)
	}

	// en0 goes away.
	a.mu.Lock()
	a.ifaces = a.ifaces[:0:0]
	a.ifaces = append(a.ifaces, ifaceInfo{
		Name: "en1", Index: 6, Flags: net.FlagUp | net.FlagMulticast,
		Addrs: []netip.Prefix{netip.MustParsePrefix("10.1.1.2/24"), netip.MustParsePrefix("fe80::1/64")},
	})
	a.mu.Unlock()
	a.r.syncLANs()
	if got, want := status(), []string{"en1/ipv4", "en1/ipv6"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("interfaces = %v; want %v", got, want)
	}
	lan1.mu.Lock()
	nconns := len(lan1.conns)
	lan1.mu.Unlock()
	if nconns != 2 {
		t.Errorf("%d sockets open on the segment; want 2 (closed ones must be released)", nconns)
	}
}

func TestRelayInjectPrefersFamily(t *testing.T) {
	tn := newTnet(t)
	lan1 := tn.segment("lan1")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	a.host6 = ip("fe80::5")
	a.ifaces[0].Addrs = append(a.ifaces[0].Addrs, netip.MustParsePrefix("fe80::5/64"))
	tn.start()
	if got := a.r.status().Interfaces; len(got) != 2 {
		t.Fatalf("interfaces = %v; want IPv4 and IPv6", got)
	}

	for _, v6 := range []bool{true, false} {
		before := len(lan1.injected())
		q := buildQuery(t, fmt.Sprintf("v6-%v.local.", v6), dnsmessage.TypePTR, false)
		a.r.fromPeer(9, []packetItem{{Data: q, Orig: canonHash(q), V6: v6}})
		inj := lan1.injected()
		if len(inj) != before+1 {
			t.Fatalf("v6=%v: injected %d packets; want exactly one, on the preferred family", v6, len(inj)-before)
		}
		if got := inj[len(inj)-1].src.Addr().Is6(); got != v6 {
			t.Errorf("v6=%v: injected from an IPv6 socket = %v", v6, got)
		}
	}
}

// TestRelayInjectFallsBackToOtherFamily checks that a datagram captured on
// IPv6 still reaches a LAN where only IPv4 is usable.
func TestRelayInjectFallsBackToOtherFamily(t *testing.T) {
	tn := newTnet(t)
	lan1 := tn.segment("lan1")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.start()
	q := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, false)
	a.r.fromPeer(9, []packetItem{{Data: q, Orig: canonHash(q), V6: true}})
	if n := len(lan1.injected()); n != 1 {
		t.Errorf("injected %d packets; want 1 via the IPv4 socket", n)
	}
}

func TestRelayCloseIsPrompt(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()
	lan1.say(ap("192.168.1.50:5353"), buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, false))
	tn.settle()

	done := make(chan struct{})
	go func() { a.r.close(); a.r.close(); close(done) }() // idempotent
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("close did not return")
	}
	// Closed relays ignore further input.
	a.r.fromPeer(9, []packetItem{{Data: buildQuery(t, "x.local.", dnsmessage.TypeA, false), Orig: 5}})
	a.r.enqueue(peerInfo{ID: 9}, packetItem{})
}

func TestPacketItemJSON(t *testing.T) {
	it := packetItem{Data: []byte{0, 1, 2}, Orig: 5}
	b, err := json.Marshal(it)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), `{"data":"AAEC","orig":5}`; got != want {
		t.Errorf("JSON = %s; want %s", got, want)
	}
	it.V6 = true
	b, _ = json.Marshal(it)
	var back packetItem
	if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(back, it) {
		t.Errorf("round trip = %+v, %v; want %+v", back, err, it)
	}
}

func TestUsable(t *testing.T) {
	const up = net.FlagUp | net.FlagMulticast
	pfx := func(ss ...string) []netip.Prefix {
		var ret []netip.Prefix
		for _, s := range ss {
			ret = append(ret, netip.MustParsePrefix(s))
		}
		return ret
	}
	tests := []struct {
		name   string
		i      ifaceInfo
		v4, v6 bool
	}{
		{"ethernet", ifaceInfo{Flags: up | net.FlagBroadcast, Addrs: pfx("192.168.1.5/24")}, true, false},
		{"dual-stack", ifaceInfo{Flags: up, Addrs: pfx("192.168.1.5/24", "fe80::1/64", "2001:db8::1/64")}, true, true},
		{"v6-global-only", ifaceInfo{Flags: up, Addrs: pfx("2001:db8::1/64")}, false, false},
		{"v6-linklocal-only", ifaceInfo{Flags: up, Addrs: pfx("fe80::1/64")}, false, true},
		{"down", ifaceInfo{Flags: net.FlagMulticast, Addrs: pfx("192.168.1.5/24")}, false, false},
		{"no-multicast", ifaceInfo{Flags: net.FlagUp, Addrs: pfx("192.168.1.5/24")}, false, false},
		{"loopback", ifaceInfo{Flags: up | net.FlagLoopback, Addrs: pfx("127.0.0.1/8")}, false, false},
		{"point-to-point", ifaceInfo{Flags: up | net.FlagPointToPoint, Addrs: pfx("10.9.9.1/32")}, false, false},
		{"tailscale-v4", ifaceInfo{Flags: up, Addrs: pfx("100.101.102.103/32")}, false, false},
		{"tailscale-v6", ifaceInfo{Flags: up, Addrs: pfx("192.168.1.5/24", "fd7a:115c:a1e0::1/128")}, false, false},
		{"no-addrs", ifaceInfo{Flags: up}, false, false},
		{"bridge-or-bond-port", ifaceInfo{Flags: up, Addrs: pfx("192.168.1.5/24", "fe80::1/64"), Enslaved: true}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v4, v6 := tt.i.usable()
			if v4 != tt.v4 || v6 != tt.v6 {
				t.Errorf("usable() = %v, %v; want %v, %v", v4, v6, tt.v4, tt.v6)
			}
		})
	}
}

// TestRelayConcurrentPeersInjectOnce is the regression test for a race in
// which two peers that heard the same datagram forward it at the same moment:
// both passed the "already injected?" check before either recorded its
// injection, so the LAN got two copies.
func TestRelayConcurrentPeersInjectOnce(t *testing.T) {
	tn := newTnet(t)
	lan1 := tn.segment("lan1")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.start()

	for round := range 50 {
		q := buildQuery(t, fmt.Sprintf("round%d.local.", round), dnsmessage.TypePTR, true)
		before := len(lan1.injected())
		var wg sync.WaitGroup
		start := make(chan struct{})
		for peer := range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				a.r.fromPeer(tailcfg.NodeID(100+peer), []packetItem{{Data: q, Orig: canonHash(q)}})
			}()
		}
		close(start)
		wg.Wait()
		if got := len(lan1.injected()) - before; got != 1 {
			t.Fatalf("round %d: %d copies injected; want exactly 1", round, got)
		}
	}
}

func TestIsAppleInternalIface(t *testing.T) {
	for _, name := range []string{"awdl0", "llw0", "anpi0", "ap1", "gif0", "stf0", "utun3", "ipsec0", "XHC20"} {
		if !isAppleInternalIface(name) {
			t.Errorf("%q should be excluded", name)
		}
	}
	// Real networks, including ones that merely look similar.
	for _, name := range []string{"en0", "en1", "bridge100", "vmenet0", "eth0", "wlan0", "enp3s0", "Ethernet", "Wi-Fi"} {
		if isAppleInternalIface(name) {
			t.Errorf("%q should be kept", name)
		}
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestRelayDropsStaleQueued checks that datagrams that waited too long for a
// peer are dropped rather than replayed into the peer's LAN late.
func TestRelayDropsStaleQueued(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	b := tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	a.peers = []*tnode{b}
	tn.start()

	say := func(name string) {
		lan1.say(ap("192.168.1.50:5353"), buildQuery(t, name, dnsmessage.TypeA, false))
	}
	// Warm the path up, so that what follows exercises the data path.
	say("warmup.local.")
	tn.settle()
	if got := len(lan2.injected()); got != 1 {
		t.Fatalf("warm-up: lan2 saw %d injected packets; want 1", got)
	}

	gate := make(chan struct{})
	a.mu.Lock()
	a.gate = gate
	a.mu.Unlock()
	say("first.local.")
	calls := a.calls()
	eventually(t, "the next send to start", func() bool { return a.calls() > calls }) // now blocked in flight

	// These wait behind it.
	say("second.local.")
	say("third.local.")
	eventually(t, "both datagrams to be queued", func() bool { return a.stat("queued") == 4 })

	tn.clk.Advance(maxQueueAge + time.Second)
	close(gate)
	eventually(t, "the stale datagrams to be dropped", func() bool { return a.stat("stale") == 2 })
	tn.settle()

	if got := len(lan2.injected()); got != 2 {
		t.Errorf("lan2 saw %d injected packets; want the warm-up and the one that was already in flight", got)
	}

	// The worker carries on normally.
	say("fresh.local.")
	tn.settle()
	if got := len(lan2.injected()); got != 3 {
		t.Errorf("after the backlog: lan2 saw %d injected packets; want 3", got)
	}
	if got := a.stat("stale"); got != 2 {
		t.Errorf("stale = %d; fresh traffic must not be dropped", got)
	}
}

// TestRelaySlowTunnelSetup is the scenario the probe exists for: the first
// datagrams for a peer arrive while the path to it is still coming up. They
// must not be delivered late (which would also defeat same-LAN detection, as
// the receiver's memory of them would have expired). Once the path is up,
// traffic flows normally and the path isn't probed again while it is warm.
func TestRelaySlowTunnelSetup(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	b := tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	a.peers = []*tnode{b}
	gate := make(chan struct{}) // the tunnel is coming up
	a.gate = gate
	tn.start()

	say := func(name string) {
		lan1.say(ap("192.168.1.50:5353"), buildQuery(t, name, dnsmessage.TypeA, false))
	}
	say("early1.local.")
	eventually(t, "the probe to start", func() bool { return a.probeCalls() == 1 })
	say("early2.local.")
	say("early3.local.")
	eventually(t, "the datagrams to be queued", func() bool { return a.stat("queued") == 3 })

	tn.clk.Advance(6 * time.Second) // setup takes a while
	close(gate)                     // the path is up
	eventually(t, "the early datagrams to be dropped", func() bool { return a.stat("stale") == 3 })
	tn.settle()
	if got := len(lan2.injected()); got != 0 {
		t.Errorf("%d datagrams that waited out the tunnel setup were delivered late", got)
	}
	if got := a.stat("send_errors"); got != 0 {
		t.Errorf("%d send errors; a slow probe is not a failure", got)
	}

	// Now it's up.
	say("later1.local.")
	say("later2.local.")
	tn.settle()
	if got := len(lan2.injected()); got != 2 {
		t.Errorf("lan2 saw %d injected packets once the path was up; want 2", got)
	}
	if got := a.probeCalls(); got != 1 {
		t.Errorf("%d probes; a warm path must not be probed again", got)
	}

	// After the path has gone quiet for a while it's probed again.
	tn.clk.Advance(warmFor + time.Second)
	say("muchlater.local.")
	tn.settle()
	if got := a.probeCalls(); got != 2 {
		t.Errorf("%d probes after going cold; want 2", got)
	}
	if got := len(lan2.injected()); got != 3 {
		t.Errorf("lan2 saw %d injected packets; want 3", got)
	}
}

// TestRelayProbeFailureDropsBacklog checks that a peer that can't be reached
// costs one failed probe, not a failed attempt per datagram.
func TestRelayProbeFailureDropsBacklog(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	b := tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	a.peers = []*tnode{b}
	a.setSendErr(fmt.Errorf("no route to host"))
	tn.start()
	for i := range 10 {
		lan1.say(ap("192.168.1.50:5353"), buildQuery(t, fmt.Sprintf("n%d.local.", i), dnsmessage.TypeA, false))
	}
	tn.settle()
	if got := a.calls(); got != 1 {
		t.Errorf("%d send attempts for an unreachable peer; want 1 probe", got)
	}
	if got := a.stat("send_errors"); got != 1 {
		t.Errorf("send_errors = %d; want 1", got)
	}
	if got := a.stat("sent"); got != 0 {
		t.Errorf("sent = %d for an unreachable peer", got)
	}
}
