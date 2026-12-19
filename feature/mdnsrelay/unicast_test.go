// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package mdnsrelay

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

// testPort is a private port, so that the test is not affected by the
// machine's own mDNS responder.
const testPort = 45353

// TestRelaySocketDoesNotStealUnicast checks that the relay's socket never
// takes unicast datagrams away from the host's own mDNS responder.
//
// The responder (mDNSResponder, Avahi, ...) shares port 5353 with us, and
// answers to queries with the unicast-response bit set, and to "legacy"
// queries, arrive as unicast datagrams to that port. If the kernel handed
// them to our socket instead, we would discard them and the host's own
// service discovery would break whenever the relay is on.
//
// It runs in both bind orders, because which of several sockets sharing a port
// wins a unicast datagram depends on the OS (on macOS the first one bound).
// The "wildcard" control proves the test can fail: it opens the relay's socket
// the way an ordinary program would, and must lose the responder's datagrams
// in at least one order, or the test says nothing.
func TestRelaySocketDoesNotStealUnicast(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		fam := map[bool]string{false: "v4", true: "v6"}[v6]
		info, host := unicastTestIface(t, v6)
		if !host.IsValid() {
			t.Logf("no usable %s interface; not tested", fam)
			continue
		}
		for _, mode := range []string{"group", "wildcard-control"} {
			var stolen bool
			for _, order := range []string{"responder-first", "relay-first"} {
				t.Run(fam+"/"+mode+"/"+order, func(t *testing.T) {
					got := unicastRoundTrip(t, info, host, v6, mode == "wildcard-control", order == "relay-first")
					if mode == "group" {
						if got != unicastWant {
							t.Errorf("the host's responder got %d of %d unicast datagrams; the relay's socket took the rest", got, unicastWant)
						}
					} else if got != unicastWant {
						stolen = true
					}
				})
			}
			if mode == "wildcard-control" && !stolen {
				t.Logf("note: on this OS a wildcard-bound sibling socket did not steal %s unicast in either order; the check is vacuous here", fam)
			}
		}
	}
}

const unicastWant = 6

// unicastTestIface returns a usable interface of the family and one of its
// addresses (a link-local one for IPv6), or the zero address if there is none.
func unicastTestIface(t *testing.T, v6 bool) (ifaceInfo, netip.Addr) {
	ifs, err := listIfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		u4, u6 := i.usable()
		if (v6 && !u6) || (!v6 && !u4) {
			continue
		}
		for _, p := range i.Addrs {
			if a := p.Addr(); (!v6 && a.Is4()) || (v6 && a.Is6() && a.IsLinkLocalUnicast()) {
				return i, a
			}
		}
	}
	return ifaceInfo{}, netip.Addr{}
}

// unicastRoundTrip opens a stand-in for the host's responder and a relay
// socket in the given order, sends unicastWant unicast datagrams to the port,
// and returns how many the responder got.
func unicastRoundTrip(t *testing.T, info ifaceInfo, host netip.Addr, v6, wildcardRelay, relayFirst bool) int {
	return unicastRoundTripWith(t, info, host, v6, wildcardRelay, relayFirst, nil)
}

// unicastRoundTripWith is unicastRoundTrip, where afterOpen, if not nil, gets to
// use the relay's socket after both sockets are open and before the datagrams
// are sent.
func unicastRoundTripWith(t *testing.T, info ifaceInfo, host netip.Addr, v6, wildcardRelay, relayFirst bool, afterOpen func(lanConn)) int {
	network, bind := "udp4", fmt.Sprintf("0.0.0.0:%d", testPort)
	if v6 {
		network, bind = "udp6", fmt.Sprintf("[::]:%d", testPort)
	}
	var zone string
	if v6 {
		zone = info.Name // link-local addresses need one
	}
	waitReachable(t, network, host, zone)
	lc := net.ListenConfig{Control: setReuse}
	var responder net.PacketConn
	var relayClose func()
	var relayConn lanConn
	openResponder := func() {
		r, err := lc.ListenPacket(context.Background(), network, bind)
		if err != nil {
			t.Skipf("cannot bind the test port: %v", err)
		}
		responder = r
	}
	openRelay := func() {
		if wildcardRelay {
			uc, err := listenWildcard(v6, testPort)
			if err != nil {
				t.Skipf("cannot bind the test port: %v", err)
			}
			relayClose = func() { uc.Close() }
			return
		}
		c, err := openMulticastConnOn(info, v6, testPort)
		if err != nil {
			t.Skipf("cannot open the relay socket: %v", err)
		}
		if w, ok := c.(interface{ wildcardBound() bool }); ok && w.wildcardBound() {
			t.Fatal("the relay socket fell back to the wildcard address")
		}
		relayClose = func() { c.close() }
		relayConn = c
		go func() { // like the relay's read loop: it must never see unicast
			buf := make([]byte, 2048)
			for {
				if _, _, err := c.read(buf); err != nil {
					return
				}
				t.Error("the relay's read returned a datagram that was not for the group")
			}
		}()
	}
	if relayFirst {
		openRelay()
		openResponder()
	} else {
		openResponder()
		openRelay()
	}
	defer responder.Close()
	defer relayClose()
	if afterOpen != nil {
		afterOpen(relayConn)
	}

	got := make(chan struct{}, 2*unicastWant)
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := responder.ReadFrom(buf); err != nil {
				return
			}
			got <- struct{}{}
		}
	}()

	// A host that is busy can lose a datagram it sends to itself, which is
	// not what is being tested for, so a round that comes up short is repeated
	// a couple of times and the best one counts. A socket that takes the
	// responder's datagrams does so every time (and the relay's read loop
	// above fails the test the moment it sees one), so this can't hide that.
	best := 0
	for attempt := 0; attempt < 3 && best < unicastWant; attempt++ {
		for len(got) > 0 { // stragglers from the last round
			<-got
		}
		// Several, from different source ports, as real replies are.
		for i := range unicastWant {
			c, err := net.DialUDP(network, nil, &net.UDPAddr{IP: host.AsSlice(), Zone: zone, Port: testPort})
			if err != nil {
				t.Fatal(err)
			}
			c.Write([]byte{byte(i), 'u', 'n', 'i'})
			c.Close()
		}
		n := 0
		deadline := time.After(1 * time.Second)
	wait:
		for n < unicastWant {
			select {
			case <-got:
				n++
			case <-deadline:
				break wait
			}
		}
		t.Logf("round %d: the responder got %d of %d", attempt+1, n, unicastWant)
		best = max(best, n)
	}
	return best
}

// waitReachable waits until the host can send a unicast datagram to its own
// address, or skips the test. A new IPv6 link-local address, for one, drops
// everything for a moment while it is tentative (duplicate address detection),
// which would look just like a socket taking the datagrams.
func waitReachable(t *testing.T, network string, host netip.Addr, zone string) {
	t.Helper()
	pc, err := net.ListenPacket(network, net.JoinHostPort(map[bool]string{false: "0.0.0.0", true: "::"}[host.Is6()], fmt.Sprint(testPort+1)))
	if err != nil {
		t.Skipf("cannot bind a probe socket: %v", err)
	}
	defer pc.Close()
	dst := &net.UDPAddr{IP: host.AsSlice(), Zone: zone, Port: testPort + 1}
	buf := make([]byte, 16)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if c, err := net.DialUDP(network, nil, dst); err == nil {
			c.Write([]byte("probe"))
			c.Close()
		}
		pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, _, err := pc.ReadFrom(buf); err == nil {
			return
		}
	}
	t.Skipf("this host cannot send a unicast datagram to itself at %v", host)
}
