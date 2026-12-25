// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// injectedWith returns the datagrams multicast by relays on seg that carry
// addr.
func injectedWith(t *testing.T, seg *segment, addr string) int {
	t.Helper()
	var n int
	for _, w := range seg.injected() {
		if slices.Contains(addrsOf(t, w.data), ip(addr)) {
			n++
		}
	}
	return n
}

// TestRelaySparesLANOfPeerThatIsThere is the case of a Raspberry Pi that runs
// Docker, and a laptop at home that runs the relay: the Pi announces its name
// on its home LAN and on its Docker bridge, with a different address on each,
// and its relay rewrites both to its Tailscale address.
//
// The laptop hears the first of them on the home LAN, and so is sure not to
// put it there again. It hasn't heard the second, and must not publish it on
// the home LAN either: there it would be a second address for the name that
// the Pi's own responder already holds, which the responder takes for a name
// conflict, and answers by renaming itself, which is announced on both
// networks again.
func TestRelaySparesLANOfPeerThatIsThere(t *testing.T) {
	tn := newTnet(t)
	home, bridge, away := tn.segment("home"), tn.segment("bridge"), tn.segment("away")
	pi := tn.node("pi", home, "192.168.1.85", "100.64.0.1")
	pi.addIface("docker0", bridge, "172.17.0.1")
	laptop := tn.node("laptop", home, "192.168.1.92", "100.64.0.2")
	tn.node("remote", away, "10.9.0.5", "100.64.0.3")
	tn.mesh()
	tn.start()

	// The Pi announces itself at home. The laptop hears it there as well as
	// from the Pi's relay, which is how it learns the Pi is on the LAN.
	release := tn.hold()
	home.say(ap("192.168.1.85:5353"), buildResponse(t, "megatron.local.", ip("192.168.1.85")))
	tn.settle()
	release()
	tn.settle()
	if n := laptop.stat("peer_same_lan"); n != 1 {
		t.Fatalf("peer_same_lan = %d; want 1", n)
	}

	// Its announcement on the Docker bridge, a little later (rewritten, it is
	// the same datagram, which would be taken for a copy of the first at once).
	tn.clk.Advance(injectedTTL + time.Second)
	bridge.say(ap("172.17.0.1:5353"), buildResponse(t, "megatron.local.", ip("172.17.0.1")))
	tn.settle()

	if n := injectedWith(t, home, "100.64.0.1"); n != 0 {
		t.Errorf("the Pi's Tailscale address was published %d times on the LAN the Pi is on", n)
	}
	if n := laptop.stat("peer_lan_conflict"); n != 1 {
		t.Errorf("peer_lan_conflict = %d; want 1", n)
	}
	// Whoever is not on the Pi's LAN gets it, as ever.
	if n := injectedWith(t, away, "100.64.0.1"); n != 2 {
		t.Errorf("the remote LAN got the Pi's Tailscale address %d times; want 2 (home and bridge)", n)
	}

	// What it is sure of it stops being sure of when it hears no more of it.
	tn.clk.Advance(sharedLANTTL + time.Second)
	bridge.say(ap("172.17.0.1:5353"), buildResponse(t, "megatron.local.", ip("172.17.0.1")))
	tn.settle()
	if n := injectedWith(t, home, "100.64.0.1"); n != 1 {
		t.Errorf("after the evidence expired the Pi's address was published %d times at home; want 1", n)
	}
}

// TestRelaySparesOnlyTheLANTheyShare checks that a laptop that is on the Pi's
// LAN with one interface, and on another LAN with a second, publishes the
// Pi's address only on the second, and that the same holds the other way
// round: the Pi doesn't publish the laptop's address on their LAN, but does on
// its Docker bridge.
func TestRelaySparesOnlyTheLANTheyShare(t *testing.T) {
	tn := newTnet(t)
	home, bridge, other := tn.segment("home"), tn.segment("bridge"), tn.segment("other")
	pi := tn.node("pi", home, "192.168.1.85", "100.64.0.1")
	pi.addIface("docker0", bridge, "172.17.0.1")
	laptop := tn.node("laptop", home, "192.168.1.92", "100.64.0.2")
	laptop.addIface("en1", other, "10.1.1.7")
	tn.mesh()
	tn.start()

	release := tn.hold()
	home.say(ap("192.168.1.85:5353"), buildResponse(t, "megatron.local.", ip("192.168.1.85")))
	home.say(ap("192.168.1.92:5353"), buildResponse(t, "laptop.local.", ip("192.168.1.92")))
	tn.settle()
	release()
	tn.settle()

	bridge.say(ap("172.17.0.1:5353"), buildResponse(t, "megatron.local.", ip("172.17.0.1")))
	other.say(ap("10.1.1.7:5353"), buildResponse(t, "laptop.local.", ip("10.1.1.7")))
	tn.settle()
	if n := injectedWith(t, home, "100.64.0.1") + injectedWith(t, home, "100.64.0.2"); n != 0 {
		t.Errorf("a Tailscale address of a host on the LAN was published %d times there", n)
	}
	if n := injectedWith(t, other, "100.64.0.1"); n == 0 {
		t.Error("the Pi's address is not published on the laptop's other LAN, where the Pi is not")
	}
	if n := injectedWith(t, bridge, "100.64.0.2"); n == 0 {
		t.Error("the laptop's address is not published on the Pi's bridge, where the laptop is not")
	}
}

// TestRelaySparesNothingForQuestionsAndStrangers checks that the same
// question being asked on two LANs, which any host may do, is not taken for
// the same host being on both; and that questions, which don't name the peer,
// are never withheld from a LAN it is on.
func TestRelaySparesNothingForQuestionsAndStrangers(t *testing.T) {
	tn := newTnet(t)
	piLAN, laptopLAN := tn.segment("pi-lan"), tn.segment("laptop-lan")
	tn.node("pi", piLAN, "192.168.1.85", "100.64.0.1")
	laptop := tn.node("laptop", laptopLAN, "10.0.0.7", "100.64.0.2")
	tn.mesh()
	tn.start()

	// A question asked by someone on each LAN, the same.
	release := tn.hold()
	q := buildQuery(t, "_hap._tcp.local.", dnsmessage.TypePTR, false)
	piLAN.say(ap("192.168.1.20:5353"), q)
	laptopLAN.say(ap("10.0.0.20:5353"), q)
	tn.settle()
	release()
	tn.settle()
	if n := laptop.stat("peer_same_lan"); n != 1 {
		t.Fatalf("peer_same_lan = %d; want 1 (the identical question)", n)
	}

	// The Pi's announcement must still reach this LAN.
	piLAN.say(ap("192.168.1.85:5353"), buildResponse(t, "megatron.local.", ip("192.168.1.85")))
	tn.settle()
	if n := injectedWith(t, laptopLAN, "100.64.0.1"); n != 1 {
		t.Errorf("the Pi's address reached the other LAN %d times; want 1", n)
	}
	if n := laptop.stat("peer_lan_conflict"); n != 0 {
		t.Errorf("peer_lan_conflict = %d; want 0", n)
	}
}

// TestRelayForgetsSharedLANWhenTheInterfaceMovesNetworks checks that a laptop
// that leaves the Pi's LAN, for another network that its interface is then on
// under the same name, publishes the Pi's address there at once, and doesn't
// wait for what it knew about the old LAN to expire.
func TestRelayForgetsSharedLANWhenTheInterfaceMovesNetworks(t *testing.T) {
	tn := newTnet(t)
	home, bridge := tn.segment("home"), tn.segment("bridge")
	pi := tn.node("pi", home, "192.168.1.85", "100.64.0.1")
	pi.addIface("docker0", bridge, "172.17.0.1")
	laptop := tn.node("laptop", home, "192.168.1.92", "100.64.0.2")
	tn.mesh()
	tn.start()

	release := tn.hold()
	home.say(ap("192.168.1.85:5353"), buildResponse(t, "megatron.local.", ip("192.168.1.85")))
	tn.settle()
	release()
	tn.settle()
	bridge.say(ap("172.17.0.1:5353"), buildResponse(t, "megatron.local.", ip("172.17.0.1")))
	tn.settle()
	if n := injectedWith(t, home, "100.64.0.1"); n != 0 {
		t.Fatalf("published %d times on the LAN the Pi is on", n)
	}

	// The same interface, on another network (and the sockets stay as they are).
	laptop.mu.Lock()
	laptop.ifaces[0].Addrs = []netip.Prefix{netip.MustParsePrefix("172.20.10.2/28")}
	laptop.mu.Unlock()
	laptop.r.syncLANs()

	tn.clk.Advance(injectedTTL + time.Second)
	bridge.say(ap("172.17.0.1:5353"), buildResponse(t, "megatron.local.", ip("172.17.0.1")))
	tn.settle()
	if n := injectedWith(t, home, "100.64.0.1"); n != 1 {
		t.Errorf("on the new network the Pi's address was published %d times; want 1", n)
	}
}

// TestRelaySparesEveryInterfaceThatHeardIt checks the case of a laptop that is
// on the Pi's LAN with two interfaces (Wi-Fi and Ethernet), which hear the
// Pi's announcement both: the Pi's address is not published on either.
func TestRelaySparesEveryInterfaceThatHeardIt(t *testing.T) {
	tn := newTnet(t)
	home, bridge := tn.segment("home"), tn.segment("bridge")
	pi := tn.node("pi", home, "192.168.1.85", "100.64.0.1")
	pi.addIface("docker0", bridge, "172.17.0.1")
	laptop := tn.node("laptop", home, "192.168.1.92", "100.64.0.2")
	laptop.addIface("en5", home, "192.168.1.93")
	tn.mesh()
	tn.start()

	release := tn.hold()
	home.say(ap("192.168.1.85:5353"), buildResponse(t, "megatron.local.", ip("192.168.1.85")))
	tn.settle()
	release()
	tn.settle()

	bridge.say(ap("172.17.0.1:5353"), buildResponse(t, "megatron.local.", ip("172.17.0.1")))
	tn.settle()
	if n := injectedWith(t, home, "100.64.0.1"); n != 0 {
		t.Errorf("the Pi's address was published %d times on the LAN the Pi is on", n)
	}
}

// holdFor makes n hold what its peers forward for d, as in production, but
// until the test lets it through with runHeld, not for d of real time.
func (n *tnode) holdFor(d time.Duration) {
	n.r.d.holdoff = d
	n.r.d.after = func(_ time.Duration, f func()) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.afterQ = append(n.afterQ, f)
	}
}

// heldCount is how much waits out the holdoff.
func (n *tnode) heldCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.afterQ)
}

// runHeld lets everything that waited out the holdoff through, in the order it
// came, or in the opposite order.
func (n *tnode) runHeld(reverse bool) {
	n.mu.Lock()
	q := n.afterQ
	n.afterQ = nil
	n.mu.Unlock()
	if reverse {
		slices.Reverse(q)
	}
	for _, f := range q {
		f()
	}
}

// lanConn returns n's IPv4 socket on its interface iface.
func (n *tnode) lanConn(t *testing.T, iface string) *fakeConn {
	t.Helper()
	n.r.mu.Lock()
	defer n.r.mu.Unlock()
	for k, c := range n.r.conns {
		if k.name == iface && !k.v6 {
			return c.(*fakeConn)
		}
	}
	t.Fatalf("%s has no IPv4 socket on %s", n.name, iface)
	return nil
}

// deafen makes n's socket on iface stop hearing what is said on its LAN, as a
// Wi-Fi interface does until the access point's next beacon. What is said
// meanwhile reaches n by hear, later.
func (n *tnode) deafen(t *testing.T, iface string) {
	t.Helper()
	c := n.lanConn(t, iface)
	c.seg.mu.Lock()
	delete(c.seg.conns, c)
	c.seg.mu.Unlock()
}

// hear delivers pkt, said by src on n's LAN, to n's socket on iface.
func (n *tnode) hear(t *testing.T, iface string, src netip.AddrPort, pkt []byte) {
	t.Helper()
	n.lanConn(t, iface).rx <- fakePkt{src, append([]byte(nil), pkt...)}
}

// TestRelayHoldsForTheLateOriginal is the case that renamed the Pi's responders
// when the laptop's relay had just started: the Pi announces itself on its
// LAN and on its Docker bridge, and the laptop, on the LAN by Wi-Fi, gets the
// Pi's relay's copies through the tunnel before it hears the announcement
// itself. Neither copy may be put on the LAN, whichever is dealt with first,
// since the original arrives while they wait, and shows the Pi is there.
func TestRelayHoldsForTheLateOriginal(t *testing.T) {
	for _, order := range []string{"in order", "reversed"} {
		t.Run(order, func(t *testing.T) {
			tn := newTnet(t)
			home, bridge := tn.segment("home"), tn.segment("bridge")
			pi := tn.node("pi", home, "192.168.1.85", "100.64.0.1")
			pi.addIface("docker0", bridge, "172.17.0.1")
			pi.advertise = []netip.Addr{ip("192.168.1.85"), ip("172.17.0.1")} // it says where it is, and that is here
			laptop := tn.node("laptop", home, "192.168.1.92", "100.64.0.2")
			laptop.holdFor(peerHoldoff)
			tn.mesh()
			tn.start()
			laptop.deafen(t, "en0")

			onLAN := buildResponse(t, "megatron.local.", ip("192.168.1.85"))
			home.say(ap("192.168.1.85:5353"), onLAN)
			bridge.say(ap("172.17.0.1:5353"), buildResponse(t, "megatron.local.", ip("172.17.0.1")))
			tn.settle()
			if n := laptop.heldCount(); n != 2 {
				t.Fatalf("%d datagrams held; want 2", n)
			}
			if n := len(home.injected()); n != 0 {
				t.Fatalf("%d datagrams were put on the LAN before the holdoff was over", n)
			}

			// The announcement reaches the laptop's Wi-Fi at last.
			laptop.hear(t, "en0", ap("192.168.1.85:5353"), onLAN)
			tn.settle()
			laptop.runHeld(order == "reversed")
			tn.settle()

			if n := injectedWith(t, home, "100.64.0.1"); n != 0 {
				t.Errorf("the Pi's Tailscale address was published %d times on the LAN the Pi is on", n)
			}
			if n := laptop.stat("peer_same_lan"); n != 1 {
				t.Errorf("peer_same_lan = %d; want 1 (the announcement)", n)
			}
			if n := laptop.stat("peer_lan_conflict"); n != 1 {
				t.Errorf("peer_lan_conflict = %d; want 1 (the bridge's announcement)", n)
			}
		})
	}
}

// TestRelayInjectsWhatWaitedOutTheHoldoff checks that a peer that tells us
// nothing about where it is, and is somewhere else, gets its datagrams onto the
// LAN after the holdoff, once, and not before; and that nothing is put there
// once the relay has closed.
func TestRelayInjectsWhatWaitedOutTheHoldoff(t *testing.T) {
	tn := newTnet(t)
	piLAN, away := tn.segment("pi-lan"), tn.segment("away")
	tn.node("pi", piLAN, "192.168.1.85", "100.64.0.1")
	laptop := tn.node("laptop", away, "10.9.0.5", "100.64.0.2")
	laptop.holdFor(peerHoldoff)
	tn.mesh()
	tn.start()

	piLAN.say(ap("192.168.1.85:5353"), buildResponse(t, "megatron.local.", ip("192.168.1.85")))
	tn.settle()
	if n := len(away.injected()); n != 0 {
		t.Fatalf("%d datagrams were put on the LAN before the holdoff was over", n)
	}
	laptop.runHeld(false)
	tn.settle()
	if n := injectedWith(t, away, "100.64.0.1"); n != 1 {
		t.Errorf("the Pi's address was published %d times after the holdoff; want 1", n)
	}
	if n := laptop.stat("peer_lan_conflict") + laptop.stat("peer_same_lan"); n != 0 {
		t.Errorf("peer_lan_conflict + peer_same_lan = %d; want 0", n)
	}

	// Whatever waits when the relay stops is dropped.
	tn.clk.Advance(injectedTTL + time.Second)
	piLAN.say(ap("192.168.1.85:5353"), buildResponse(t, "megatron.local.", ip("192.168.1.85")))
	tn.settle()
	if n := laptop.heldCount(); n != 1 {
		t.Fatalf("%d datagrams held; want 1", n)
	}
	laptop.r.close()
	laptop.runHeld(false)
	if n := injectedWith(t, away, "100.64.0.1"); n != 1 {
		t.Errorf("a datagram was put on the LAN after the relay closed (%d in all)", n)
	}
}

// TestRelayHoldsOnlyWhereItCanMatter checks what is, and isn't, held back for
// the holdoff. Held back costs a second on an answer that a client may be
// waiting for (a one-shot "avahi-browse -t" gives up after about a second), so
// it is done only for a datagram in which the peer replaced addresses of its
// own, from a peer that could be on our LAN.
func TestRelayHoldsOnlyWhereItCanMatter(t *testing.T) {
	piAddrs := []netip.Addr{ip("192.168.1.85"), ip("172.17.0.1")}
	tests := []struct {
		name      string
		laptopNet string       // the laptop's address, and so its network
		advertise []netip.Addr // the endpoints the Pi tells the laptop about
		query     bool         // a question, which holds none of the Pi's addresses, rather than an answer
		wantHeld  bool
	}{
		{"peer in another network", "10.9.0.5", piAddrs, false, false},
		{"peer in a network of the same numbers, elsewhere", "192.168.1.50", piAddrs, false, true},
		{"peer says nothing", "10.9.0.5", nil, false, true},
		{"peer in another network, IPv6 only", "10.9.0.5", []netip.Addr{ip("2001:db8:1::85")}, false, false},
		{"a question has none of the peer's addresses", "192.168.1.50", piAddrs, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tn := newTnet(t)
			piLAN, away := tn.segment("pi-lan"), tn.segment("away")
			pi := tn.node("pi", piLAN, "192.168.1.85", "100.64.0.1")
			pi.advertise = tt.advertise
			laptop := tn.node("laptop", away, tt.laptopNet, "100.64.0.2")
			laptop.holdFor(peerHoldoff)
			tn.mesh()
			tn.start()

			var pkt []byte
			if tt.query {
				pkt = buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, false)
			} else {
				pkt = buildResponse(t, "megatron.local.", ip("192.168.1.85"))
			}
			piLAN.say(ap("192.168.1.85:5353"), pkt)
			tn.settle()

			if got := laptop.heldCount() > 0; got != tt.wantHeld {
				t.Fatalf("held = %v; want %v", got, tt.wantHeld)
			}
			if tt.wantHeld {
				if n := len(away.injected()); n != 0 {
					t.Fatalf("%d datagrams were put on the LAN before the holdoff was over", n)
				}
				laptop.runHeld(false)
				tn.settle()
			}
			// Either way, it ends up on the LAN, once.
			if n := len(away.injected()); n != 1 {
				t.Errorf("%d datagrams on the LAN; want 1", n)
			}
		})
	}
}

// TestMayBeOnOurLAN checks the guess that decides whether to wait, against the
// networks that the node's interfaces are on, and that it follows them when
// the node joins another network.
func TestMayBeOnOurLAN(t *testing.T) {
	tn := newTnet(t)
	home, away := tn.segment("home"), tn.segment("away")
	pi := tn.node("pi", home, "192.168.1.85", "100.64.0.1")
	laptop := tn.node("laptop", away, "10.9.0.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	may := func() bool { return laptop.r.mayBeOnOurLAN(pi.id) }
	// The laptop's list of peers is read under the laptop's mutex, so that is
	// the one to hold while the Pi's endpoints change.
	set := func(eps ...string) {
		t.Helper()
		var as []netip.Addr
		for _, e := range eps {
			as = append(as, ip(e))
		}
		laptop.mu.Lock()
		pi.advertise = as
		laptop.mu.Unlock()
	}

	if !may() {
		t.Error("a peer that says nothing: no; want yes")
	}
	set("192.168.1.85", "172.17.0.1", "203.0.113.9")
	if may() {
		t.Error("a peer in other networks (and a public address): yes; want no")
	}
	set("10.9.0.77")
	if !may() {
		t.Error("a peer with an address in our network: no; want yes")
	}
	set("10.9.1.77")
	if may() {
		t.Error("a peer next door (10.9.1.0/24 against our 10.9.0.0/24): yes; want no")
	}

	// The laptop joins the Pi's network.
	laptop.mu.Lock()
	laptop.ifaces[0].Addrs = []netip.Prefix{netip.MustParsePrefix("192.168.1.92/24")}
	laptop.mu.Unlock()
	laptop.r.syncLANs()
	set("192.168.1.85")
	if !may() {
		t.Error("after joining the peer's network: no; want yes")
	}
}
