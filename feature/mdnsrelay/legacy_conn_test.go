// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package mdnsrelay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func family(v6 bool) string { return map[bool]string{false: "v4", true: "v6"}[v6] }

// TestReplyUnicast checks, on real sockets, that a reply reaches the asker from
// the mDNS port, and that it can't be made to go to a host off the LAN.
func TestReplyUnicast(t *testing.T) {
	testReplyUnicast(t, func(t *testing.T, info ifaceInfo, v6 bool) lanConn {
		c, err := openMulticastConnOn(info, v6, testPort)
		if err != nil {
			t.Skipf("cannot open the relay socket: %v", err)
		}
		return c
	})
}

// TestReplyUnicastSingleSocket is TestReplyUnicast for a connection with just
// the one wildcard-bound socket, which listens and sends both and is what
// Windows (which can't bind the group address) gets. That platform can't run
// here, but the branch that serves it can.
func TestReplyUnicastSingleSocket(t *testing.T) {
	testReplyUnicast(t, func(t *testing.T, info ifaceInfo, v6 bool) lanConn {
		ifi, err := net.InterfaceByIndex(info.Index)
		if err != nil {
			t.Fatal(err)
		}
		uc, err := listenWildcard(v6, testPort)
		if err != nil {
			t.Skipf("cannot bind the test port: %v", err)
		}
		return &multicastConn{ifi: *ifi, ipv6: v6, port: testPort, uc: uc} // no tx
	})
}

func testReplyUnicast(t *testing.T, open func(t *testing.T, info ifaceInfo, v6 bool) lanConn) {
	for _, v6 := range []bool{false, true} {
		t.Run(family(v6), func(t *testing.T) {
			info, host := unicastTestIface(t, v6)
			if !host.IsValid() {
				t.Skipf("no usable %s interface", family(v6))
			}
			network, zone := "udp4", ""
			if v6 {
				network, zone = "udp6", info.Name
			}
			waitReachable(t, network, host, zone)

			c := open(t, info, v6)
			defer c.close()

			asker, err := net.ListenUDP(network, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer asker.Close()
			dst := netip.AddrPortFrom(host, uint16(asker.LocalAddr().(*net.UDPAddr).Port))

			// A host that is busy can lose a datagram it sends to itself,
			// so, as a real asker would, ask again a couple of times.
			want := []byte("legacy-reply")
			buf := make([]byte, 100)
			var n int
			var from netip.AddrPort
			for attempt := 0; ; attempt++ {
				if err := c.replyUnicast(dst, want); err != nil {
					t.Fatalf("replyUnicast: %v", err)
				}
				asker.SetReadDeadline(time.Now().Add(2 * time.Second))
				var err error
				if n, from, err = asker.ReadFromUDPAddrPort(buf); err == nil {
					break
				} else if attempt == 2 {
					t.Fatalf("the asker heard nothing: %v", err)
				}
			}
			if string(buf[:n]) != string(want) {
				t.Errorf("asker got %q; want %q", buf[:n], want)
			}
			if from.Port() != testPort {
				t.Errorf("reply came from port %d; want the mDNS port (here %d)", from.Port(), testPort)
			}

			offLink := ip("203.0.113.9")
			if v6 {
				offLink = ip("2001:db8::9")
			}
			for _, bad := range []netip.AddrPort{
				netip.AddrPortFrom(offLink, 1234),
				netip.AddrPortFrom(host, 0),
				netip.AddrPortFrom(groupAddr(v6), 5353),
				netip.AddrPortFrom(netip.IPv6Loopback(), 1234),
				netip.AddrPortFrom(netip.IPv4Unspecified(), 1234),
			} {
				if err := c.replyUnicast(bad, want); err == nil {
					t.Errorf("replyUnicast(%v) succeeded; want a refusal", bad)
				}
			}
		})
	}
}

func groupAddr(v6 bool) netip.Addr {
	if v6 {
		return netip.MustParseAddr("ff02::fb")
	}
	return netip.MustParseAddr("224.0.0.251")
}

// TestReplyDoesNotStealUnicast is TestRelaySocketDoesNotStealUnicast for a relay
// that has been sending replies: the sockets those use must not outlive the reply
// nor hear anyone else's datagrams.
func TestReplyDoesNotStealUnicast(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		info, host := unicastTestIface(t, v6)
		if !host.IsValid() {
			t.Logf("no usable %s interface; not tested", family(v6))
			continue
		}
		for _, order := range []string{"responder-first", "relay-first"} {
			t.Run(family(v6)+"/"+order, func(t *testing.T) {
				got := unicastRoundTripWith(t, info, host, v6, false, order == "relay-first", func(c lanConn) {
					network := "udp4"
					if v6 {
						network = "udp6"
					}
					asker, err := net.ListenUDP(network, nil)
					if err != nil {
						t.Fatal(err)
					}
					defer asker.Close()
					dst := netip.AddrPortFrom(host, uint16(asker.LocalAddr().(*net.UDPAddr).Port))
					for range 5 {
						if err := c.replyUnicast(dst, []byte("reply")); err != nil {
							t.Fatalf("replyUnicast: %v", err)
						}
					}
				})
				if got != unicastWant {
					t.Errorf("the host's responder got %d of %d unicast datagrams after the relay sent replies", got, unicastWant)
				}
			})
		}
	}
}

// TestLegacyQueryRealSockets runs the whole path on real sockets with the real
// relay engine: a resolver multicasts a legacy query from an ephemeral port,
// the relay forwards it to its peer as an ordinary question, the peer's answer
// comes back, and the resolver gets the unicast answer it was waiting for.
func TestLegacyQueryRealSockets(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		t.Run(family(v6), func(t *testing.T) {
			info, host := unicastTestIface(t, v6)
			if !host.IsValid() {
				t.Skipf("no usable %s interface", family(v6))
			}
			network, zone := "udp4", ""
			if v6 {
				network, zone = "udp6", info.Name
			}
			waitReachable(t, network, host, zone)

			var mu sync.Mutex
			var forwarded []packetItem
			self := &selfInfo{local: map[netip.Addr]bool{}, ts4: ip("100.64.0.1"), ts6: ip("fd7a:115c:a1e0::1")}
			for _, p := range info.Addrs {
				self.local[p.Addr()] = true
			}
			r := newRelay(t.Logf, deps{
				interfaces: func() ([]ifaceInfo, error) { return []ifaceInfo{info}, nil },
				openLAN: func(i ifaceInfo, wantV6 bool) (lanConn, error) {
					if wantV6 != v6 {
						return nil, errors.New("not this test's family")
					}
					return openMulticastConnOn(i, wantV6, testPort)
				},
				peers: func() []peerInfo { return []peerInfo{{ID: 2, Name: "peer", Base: "http://peer.invalid"}} },
				send: func(_ context.Context, _ peerInfo, items []packetItem) error {
					mu.Lock()
					defer mu.Unlock()
					forwarded = append(forwarded, items...)
					return nil
				},
				self: func() *selfInfo { return self },
				now:  time.Now,
			})
			r.start()
			defer r.close()
			eventually(t, "the relay to open its socket", func() bool { return len(r.status().Interfaces) > 0 })

			// The resolver: an ordinary socket on an ephemeral port.
			resolver, err := net.ListenUDP(network, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Close()
			ifi, err := net.InterfaceByIndex(info.Index)
			if err != nil {
				t.Fatal(err)
			}
			query := legacyQuery(t, 0x5a5a, "_ipp._tcp.local.", dnsmessage.TypePTR)
			if v6 {
				p := ipv6.NewPacketConn(resolver)
				if err := p.SetMulticastInterface(ifi); err != nil {
					t.Fatal(err)
				}
				_, err = p.WriteTo(query, nil, &net.UDPAddr{IP: groupV6, Zone: ifi.Name, Port: testPort})
			} else {
				p := ipv4.NewPacketConn(resolver)
				if err := p.SetMulticastInterface(ifi); err != nil {
					t.Fatal(err)
				}
				_, err = p.WriteTo(query, nil, &net.UDPAddr{IP: groupV4, Port: testPort})
			}
			if err != nil {
				t.Skipf("cannot multicast here: %v", err)
			}

			var q packetItem
			eventually(t, "the relay to forward the question", func() bool {
				mu.Lock()
				defer mu.Unlock()
				if len(forwarded) == 0 {
					return false
				}
				q = forwarded[0]
				return true
			})
			if m := unpack(t, q.Data); m.Header.ID != 0 || m.Header.Response || len(m.Questions) != 1 {
				t.Errorf("forwarded %+v; want an ordinary query with ID 0", m.Header)
			}

			// The peer answers.
			resp := buildResponse(t, "peer.local.", ip("100.64.0.2"))
			r.fromPeer(2, []packetItem{{Data: resp, Orig: 99, V6: v6}})

			buf := make([]byte, 2000)
			resolver.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, from, err := resolver.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Fatalf("the resolver got no answer: %v (stats %v)", err, r.status().Stats)
			}
			if from.Port() != testPort {
				t.Errorf("answer came from port %d; want the mDNS port (here %d)", from.Port(), testPort)
			}
			m := unpack(t, buf[:n])
			if m.Header.ID != 0x5a5a || !m.Header.Response || len(m.Answers) == 0 || m.Answers[0].Header.Type != dnsmessage.TypePTR {
				t.Errorf("answer = %+v %v; want the PTR, under the resolver's ID", m.Header, m.Answers)
			}
			if got := r.stats.LegacyReplies.Load(); got != 1 {
				t.Errorf("legacy_replies = %d; want 1", got)
			}
		})
	}
}
