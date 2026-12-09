// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package integration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration/testcontrol"
)

// TestLocalServices verifies that a peer can reach and find a service
// that a program registered with tailscaled if it belongs
// to the same user or holds the app capability named like the service,
// even though the tailnet policy does not allow access to the service's port,
// that other peers cannot, and that both end with the registration.
// The port is one that tailscaled assigns, or one that the program
// listens on already and asks for.
func TestLocalServices(t *testing.T) {
	// Not parallel, as it sets an environment variable for the tailscaleds.
	// Without it, n1 would remember n2's answers for longer than the test runs.
	t.Setenv("TS_DEBUG_LOCAL_SERVICES_PEER_CACHE_TTL", "1ms")

	const (
		name      = "example.com/echo"
		otherName = "example.com/other"
	)

	t.Run("same-user", func(t *testing.T) {
		lt := newLocalServicesTest(t, true)
		lt.setFilter()

		reg := lt.register(name)
		defer reg.Close()
		if err := lt.echo(reg.Port); err == nil {
			t.Error("n1 can connect to the service before its activation")
		}
		lt.checkNotOffered(name)
		if err := reg.Activate(t.Context(), lt.n1.AwaitIP4()); err == nil {
			t.Error("the service was activated with an address of another node")
		}
		if err := reg.Activate(t.Context()); err != nil {
			t.Fatal(err)
		}
		lt.listens = lt.n2IPs
		for _, ip := range lt.n2IPs {
			if err := lt.echoTo(ip, reg.Port); err != nil {
				t.Errorf("n1 cannot connect to the service of a node of its user on %v: %v", ip, err)
			}
		}
		lt.checkResolve(name, reg.Port)
		lt.checkNotOffered(otherName)
		lt.checkPeers(lt.n1, name, reg.Port, false)
		lt.checkPeers(lt.n2, name, reg.Port, true)
		if got := lt.peers(lt.n1, otherName); len(got) != 0 {
			t.Errorf("n1's peers offering %s = %+v, want none", otherName, got)
		}

		if err := reg.Close(); err != nil {
			t.Fatal(err)
		}
		lt.awaitNoEcho(reg.Port)
		lt.checkNotOffered(name)
		for _, n := range []*TestNode{lt.n1, lt.n2} {
			if got := lt.peers(n, name); len(got) != 0 {
				t.Errorf("peers after n2 unregistered = %+v, want none", got)
			}
		}
	})

	t.Run("requested-port", func(t *testing.T) {
		lt := newLocalServicesTest(t, true)
		lt.setFilter()

		// The program listens before it registers the service,
		// on a port that tailscaled would not assign.
		port := lt.serveEcho(0)
		if err := lt.echo(port); err == nil {
			t.Error("n1 can connect to the port before the registration")
		}
		// The test runs as the user that tailscaled runs as,
		// who has write access, and so may choose the port.
		reg, err := lt.n2.LocalClient().RegisterLocalServiceOnPort(t.Context(), name, port, []string{"tcp"}, "echo 1.0")
		if err != nil {
			t.Fatal(err)
		}
		defer reg.Close()
		if reg.Port != port {
			t.Fatalf("registered on port %v, want %v", reg.Port, port)
		}
		if err := lt.echo(port); err == nil {
			t.Error("n1 can connect to the service before its activation")
		}
		if err := reg.Activate(t.Context()); err != nil {
			t.Fatal(err)
		}
		lt.listens = lt.n2IPs
		for _, ip := range lt.n2IPs {
			if err := lt.echoTo(ip, port); err != nil {
				t.Errorf("n1 cannot connect to the service on %v: %v", ip, err)
			}
		}
		lt.checkResolve(name, port)
		lt.checkPeers(lt.n1, name, port, false)

		// The port is held, and so is the name.
		if other, err := lt.n2.LocalClient().RegisterLocalServiceOnPort(t.Context(), otherName, port, []string{"tcp"}, ""); err == nil {
			other.Close()
			t.Error("another service was registered on the same port")
		}
		if other, err := lt.n2.LocalClient().RegisterLocalService(t.Context(), name, []string{"tcp"}, ""); err == nil {
			other.Close()
			t.Error("the service was registered twice")
		}

		if err := reg.Close(); err != nil {
			t.Fatal(err)
		}
		// The program still listens, but its port is closed to n1 again.
		lt.awaitNoEcho(port)
		lt.checkNotOffered(name)
	})

	t.Run("capability", func(t *testing.T) {
		lt := newLocalServicesTest(t, false)
		lt.setFilter()

		reg := lt.register(name)
		defer reg.Close()
		// The service only listens on the first address of n2.
		lt.listens = lt.n2IPs[:1]
		if err := reg.Activate(t.Context(), lt.listens...); err != nil {
			t.Fatal(err)
		}
		// n1 belongs to another user and has no capability.
		if err := lt.echo(reg.Port); err == nil {
			t.Error("n1 can connect to the service of another user's node")
		}
		lt.checkNotOffered(name)

		lt.setFilter(name)
		lt.awaitEcho(reg.Port)
		for _, ip := range lt.n2IPs[1:] {
			if err := lt.echoTo(ip, reg.Port); err == nil {
				t.Errorf("n1 can connect to the service on %v, which it does not listen on", ip)
			}
		}
		lt.checkResolve(name, reg.Port)
		lt.checkPeers(lt.n2, name, reg.Port, true)
		// The nodes of other users are not asked.
		if got := lt.peers(lt.n1, name); len(got) != 0 {
			t.Errorf("n1's peers = %+v, want none", got)
		}

		// The capability for another service does not count.
		lt.setFilter(otherName)
		lt.awaitNoEcho(reg.Port)
		lt.checkNotOffered(name)

		lt.setFilter(otherName, name)
		lt.awaitEcho(reg.Port)
		if err := reg.Close(); err != nil {
			t.Fatal(err)
		}
		lt.awaitNoEcho(reg.Port)
		lt.checkNotOffered(name)
	})
}

// localServicesTest is two nodes, of which n2 runs a local service
// that n1 uses.
type localServicesTest struct {
	t      *testing.T
	env    *TestEnv
	n1, n2 *TestNode
	n2IPs  []netip.Addr
	// listens are the addresses of n2 that the service
	// was activated with.
	listens []netip.Addr
}

// newLocalServicesTest starts two connected nodes
// that belong to the same user, or to one each.
func newLocalServicesTest(t *testing.T, sameUser bool) *localServicesTest {
	env := NewTestEnv(t, ConfigureControl(func(control *testcontrol.Server) {
		// Only peers that are online are asked for their services.
		control.AllOnline = true
		control.AllNodesSameUser = sameUser
	}))
	n1 := NewTestNode(t, env, TUNMode(false))
	d1 := n1.StartDaemon()
	t.Cleanup(func() { d1.MustCleanShutdown(t) })
	n2 := NewTestNode(t, env, TUNMode(false))
	d2 := n2.StartDaemon()
	t.Cleanup(func() { d2.MustCleanShutdown(t) })

	n1.AwaitListening()
	n2.AwaitListening()
	n1.MustUp()
	n2.MustUp()
	n1.AwaitRunning()
	n2.AwaitRunning()
	if err := tstest.WaitFor(20*time.Second, func() error { return n1.Ping(n2) }); err != nil {
		t.Fatal(err)
	}
	return &localServicesTest{t: t, env: env, n1: n1, n2: n2, n2IPs: n2.MustStatus().TailscaleIPs}
}

// setFilter has n2 accept connections from its peers to nothing but
// one port that nothing listens on, and grants the peers the named
// app capabilities. PeerAPI, which is how n1 asks n2 for its services,
// needs no rule: its access checks are its own.
func (lt *localServicesTest) setFilter(caps ...string) {
	lt.t.Helper()
	st := lt.n2.MustStatus()
	// A packet filter with no rules cannot be told from no change.
	rule := tailcfg.FilterRule{SrcIPs: []string{"*"}}
	for _, ip := range lt.n2IPs {
		rule.DstPorts = append(rule.DstPorts, tailcfg.NetPortRange{
			IP:    ip.String(),
			Ports: tailcfg.PortRange{First: 9, Last: 9},
		})
	}
	rules := []tailcfg.FilterRule{rule}
	if len(caps) != 0 {
		grant := tailcfg.CapGrant{CapMap: make(tailcfg.PeerCapMap)}
		for _, ip := range lt.n2IPs {
			grant.Dsts = append(grant.Dsts, netip.PrefixFrom(ip, ip.BitLen()))
		}
		for _, c := range caps {
			grant.CapMap[tailcfg.PeerCapability(c)] = nil
		}
		rules = append(rules, tailcfg.FilterRule{SrcIPs: []string{"*"}, CapGrant: []tailcfg.CapGrant{grant}})
	}
	// This also stops control from sending n2 the netmaps
	// that would put its own packet filter back.
	if !lt.env.Control.AddRawMapResponse(st.Self.PublicKey, &tailcfg.MapResponse{PacketFilter: rules}) {
		lt.t.Fatal("failed to send a map response to n2")
	}
}

// register registers the named TCP service with n2
// and starts an echo server on the port it is assigned.
// The caller activates the registration.
func (lt *localServicesTest) register(name string) *local.LocalServiceRegistration {
	lt.t.Helper()
	reg, err := lt.n2.LocalClient().RegisterLocalService(lt.t.Context(), name, []string{"tcp"}, "echo 1.0")
	if err != nil {
		lt.t.Fatal(err)
	}
	lt.t.Cleanup(func() { reg.Close() })
	lt.serveEcho(reg.Port)
	return reg
}

// serveEcho starts an echo server for n2 on the given port,
// or if port is zero, on one that the system picks
// below the ports that tailscaled assigns, and returns the port.
func (lt *localServicesTest) serveEcho(port uint16) uint16 {
	lt.t.Helper()
	// The first of the dynamic ports, which tailscaled assigns.
	const firstAssigned = 49152
	// n2's netstack forwards connections made to its Tailscale addresses
	// to the same port on localhost.
	var ln net.Listener
	for range 100 {
		var err error
		ln, err = net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
		if err != nil {
			lt.t.Fatal(err)
		}
		if port != 0 || netip.MustParseAddrPort(ln.Addr().String()).Port() < firstAssigned {
			break
		}
		ln.Close()
		ln = nil
	}
	if ln == nil {
		lt.t.Fatalf("the system only picks ports from %v on", firstAssigned)
	}
	lt.t.Cleanup(func() { ln.Close() })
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
	return netip.MustParseAddrPort(ln.Addr().String()).Port()
}

// echo reports whether n1 can connect to the port
// via n2's first Tailscale address and get back what it sends.
func (lt *localServicesTest) echo(port uint16) error {
	return lt.echoTo(lt.n2IPs[0], port)
}

// echoTo is like echo, via the given Tailscale address of n2.
func (lt *localServicesTest) echoTo(ip netip.Addr, port uint16) error {
	ctx, cancel := context.WithTimeout(lt.t.Context(), 3*time.Second)
	defer cancel()
	c, err := lt.n1.LocalClient().DialTCP(ctx, ip.String(), port)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	const msg = "hello"
	if _, err := io.WriteString(c, msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if string(got) != msg {
		return fmt.Errorf("got %q, want %q", got, msg)
	}
	return nil
}

// awaitEcho waits for n2 to accept n1's connections to the port.
// A changed packet filter takes a moment to get to n2.
func (lt *localServicesTest) awaitEcho(port uint16) {
	lt.t.Helper()
	if err := tstest.WaitFor(30*time.Second, func() error { return lt.echo(port) }); err != nil {
		lt.t.Fatalf("n1 cannot connect to the service: %v", err)
	}
}

// awaitNoEcho waits for n2 to refuse n1's connections to the port.
func (lt *localServicesTest) awaitNoEcho(port uint16) {
	lt.t.Helper()
	if err := tstest.WaitFor(30*time.Second, func() error {
		if lt.echo(port) == nil {
			return errors.New("n1 can connect to the service")
		}
		return nil
	}); err != nil {
		lt.t.Fatal(err)
	}
}

// checkN2 checks that p is n2 offering the named TCP service on the port,
// on the addresses the service was activated with.
func (lt *localServicesTest) checkN2(p apitype.LocalServicePeer, name string, port uint16, isSelf bool) {
	lt.t.Helper()
	want := apitype.LocalService{Name: name, Proto: "tcp", Port: port, Addrs: lt.listens, Description: "echo 1.0"}
	if p.StableID != lt.n2.MustStatus().Self.ID || !p.Online || p.IsSelf != isSelf ||
		len(p.Addrs) == 0 || p.Addrs[0] != lt.n2IPs[0] ||
		len(p.Services) != 1 || !reflect.DeepEqual(p.Services[0], want) {
		lt.t.Errorf("peer = %+v, want n2 with %+v and IsSelf=%v", p, want, isSelf)
	}
}

// checkResolve checks that n1 finds the named service of n2,
// by n2's address and by its stable node ID.
func (lt *localServicesTest) checkResolve(name string, port uint16) {
	lt.t.Helper()
	for _, peer := range []string{lt.n2IPs[0].String(), string(lt.n2.MustStatus().Self.ID)} {
		ctx, cancel := context.WithTimeout(lt.t.Context(), 30*time.Second)
		defer cancel()
		p, err := lt.n1.LocalClient().ResolveLocalService(ctx, name, peer)
		if err != nil {
			lt.t.Errorf("ResolveLocalService(%q, %q): %v", name, peer, err)
			continue
		}
		lt.checkN2(*p, name, port, false)
	}
}

// checkNotOffered checks that n1 is not told of the named service of n2.
func (lt *localServicesTest) checkNotOffered(name string) {
	lt.t.Helper()
	ctx, cancel := context.WithTimeout(lt.t.Context(), 30*time.Second)
	defer cancel()
	p, err := lt.n1.LocalClient().ResolveLocalService(ctx, name, lt.n2IPs[0].String())
	if err != nil {
		lt.t.Errorf("ResolveLocalService(%q): %v", name, err)
		return
	}
	if p.StableID != lt.n2.MustStatus().Self.ID || len(p.Services) != 0 {
		lt.t.Errorf("ResolveLocalService(%q) = %+v, want n2 with no services", name, p)
	}
}

// peers returns n's view of the nodes that offer the named service.
func (lt *localServicesTest) peers(n *TestNode, name string) []apitype.LocalServicePeer {
	lt.t.Helper()
	ctx, cancel := context.WithTimeout(lt.t.Context(), 30*time.Second)
	defer cancel()
	peers, err := n.LocalClient().LocalServicePeers(ctx, name)
	if err != nil {
		lt.t.Fatal(err)
	}
	return peers
}

// checkPeers checks that n finds n2, and only n2, offering the named service.
func (lt *localServicesTest) checkPeers(n *TestNode, name string, port uint16, isSelf bool) {
	lt.t.Helper()
	peers := lt.peers(n, name)
	if len(peers) != 1 {
		lt.t.Fatalf("peers = %+v, want only n2", peers)
	}
	lt.checkN2(peers[0], name, port, isSelf)
}
