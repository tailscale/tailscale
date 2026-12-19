// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build (linux || darwin) && !ts_omit_mdnsrelay

package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/tstest"
)

// mdnsRelayDebug is the JSON served by the feature's debug LocalAPI endpoint.
type mdnsRelayDebug struct {
	Enabled bool `json:"enabled"`
	Running bool `json:"running"`
	Status  *struct {
		Interfaces []string         `json:"interfaces"`
		Peers      []string         `json:"peers"`
		Stats      map[string]int64 `json:"stats"`
	} `json:"status"`
}

func (d mdnsRelayDebug) stat(name string) int64 {
	if d.Status == nil {
		return 0
	}
	return d.Status.Stats[name]
}

func getMDNSRelayDebug(t testing.TB, n *TestNode) mdnsRelayDebug {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+apitype.LocalAPIHost+"/localapi/v0/debug-mdns-relay", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := n.LocalClient().DoLocalRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("debug-mdns-relay: %v", resp.Status)
	}
	var d mdnsRelayDebug
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		t.Fatal(err)
	}
	return d
}

// pickLANInterface returns a real LAN interface of this machine, like the one
// the relay will choose.
func pickLANInterface(t testing.TB) *net.Interface {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var best *net.Interface
	for i := range ifs {
		ifc := &ifs[i]
		const want = net.FlagUp | net.FlagMulticast
		if ifc.Flags&want != want || ifc.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		skip := false
		for _, p := range []string{"awdl", "llw", "anpi", "ap", "gif", "stf", "utun", "ipsec", "XHC", "docker", "veth", "br-", "tailscale"} {
			if strings.HasPrefix(ifc.Name, p) {
				skip = true
			}
		}
		if skip {
			continue
		}
		addrs, _ := ifc.Addrs()
		var has4, hasTS bool
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			has4 = has4 || ip.Is4()
			hasTS = hasTS || tsaddr.IsTailscaleIP(ip)
		}
		if !has4 || hasTS {
			continue
		}
		if best == nil || ifc.Name == "en0" {
			best = ifc
		}
	}
	return best
}

// mdnsLANSender sends mDNS queries onto the LAN from the mDNS port, like a
// device on the network would.
type mdnsLANSender struct {
	pc *ipv4.PacketConn
}

func newMDNSLANSender(t testing.TB, ifc *net.Interface) *mdnsLANSender {
	t.Helper()
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); serr != nil {
				return
			}
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	conn, err := lc.ListenPacket(context.Background(), "udp4", "0.0.0.0:5353")
	if err != nil {
		t.Skipf("cannot bind the mDNS port: %v", err)
	}
	pc := ipv4.NewPacketConn(conn)
	if err := pc.SetMulticastInterface(ifc); err != nil {
		conn.Close()
		t.Skipf("cannot select multicast interface %s: %v", ifc.Name, err)
	}
	pc.SetMulticastLoopback(true)
	pc.SetMulticastTTL(255)
	t.Cleanup(func() { conn.Close() })
	return &mdnsLANSender{pc: pc}
}

func (s *mdnsLANSender) query(t testing.TB, ifc *net.Interface, name string) {
	t.Helper()
	m := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name:  dnsmessage.MustNewName(name),
		Type:  dnsmessage.TypePTR,
		Class: dnsmessage.ClassINET | 1<<15, // QU
	}}}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	dst := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	cm := &ipv4.ControlMessage{IfIndex: ifc.Index}
	if _, err := s.pc.WriteTo(b, cm, dst); err != nil {
		t.Skipf("cannot multicast on %s: %v", ifc.Name, err)
	}
}

// TestMDNSRelayTwoNodes runs two real tailscaled processes with the relay
// enabled, over real WireGuard and PeerAPI, with the real LAN interface of the
// machine, and checks that:
//
//   - the relay is off by default and does nothing until enabled;
//   - nodes of different users are not relay targets unless the ACL grants
//     them the mdns-relay capability;
//   - once granted, a datagram heard on the LAN by one node is delivered to
//     the other over PeerAPI.
//
// The two nodes share this machine's LAN, so the receiving node has also heard
// the datagram itself. That is the "same LAN" case, which must not put a
// second copy on the wire.
func TestMDNSRelayTwoNodes(t *testing.T) {
	testMDNSRelayTwoNodes(t, peercap.MDNSRelay, "")
}

// TestMDNSRelayTwoNodesCustomCap is TestMDNSRelayTwoNodes for a tailnet whose
// control plane rejects the built-in capability ("capability name must not be
// in the tailscale.com domain"): the ACL grants a capability of its own name,
// and the nodes are told that name in TS_MDNS_RELAY_CAP. Granting only that
// name must be enough for the relay to deliver.
func TestMDNSRelayTwoNodesCustomCap(t *testing.T) {
	const name = "example.com/cap/mdns-relay"
	testMDNSRelayTwoNodes(t, name, name)
}

// testMDNSRelayTwoNodes is the body of the two tests above. grant is the
// capability the control server grants in phase 2, and envCap, if not empty,
// is the value of TS_MDNS_RELAY_CAP for both daemons.
func testMDNSRelayTwoNodes(t *testing.T, grant peercap.Cap, envCap string) {
	if envCap != "" {
		t.Setenv("TS_MDNS_RELAY_CAP", envCap) // inherited by the daemons
	}
	ifc := pickLANInterface(t)
	if ifc == nil {
		t.Skip("no LAN interface with an IPv4 address")
	}
	t.Logf("using LAN interface %s", ifc.Name)

	env := NewTestEnv(t)
	n1 := NewTestNode(t, env)
	d1 := n1.StartDaemon()
	n2 := NewTestNode(t, env)
	d2 := n2.StartDaemon()
	_, _ = d1, d2

	n1.AwaitListening()
	n2.AwaitListening()
	n1.MustUp()
	n2.MustUp()
	n1.AwaitRunning()
	n2.AwaitRunning()
	n1.AwaitIP4()
	n2.AwaitIP4()

	// Off by default.
	for i, n := range []*TestNode{n1, n2} {
		if d := getMDNSRelayDebug(t, n); d.Enabled || d.Running {
			t.Fatalf("node %d: relay enabled=%v running=%v by default; want off", i+1, d.Enabled, d.Running)
		}
	}

	for i, n := range []*TestNode{n1, n2} {
		if out, err := n.Tailscale("set", "--mdns-relay").CombinedOutput(); err != nil {
			t.Fatalf("node %d: tailscale set --mdns-relay: %v\n%s", i+1, err, out)
		}
	}
	for i, n := range []*TestNode{n1, n2} {
		if err := tstest.WaitFor(15*time.Second, func() error {
			d := getMDNSRelayDebug(t, n)
			if !d.Enabled {
				return fmt.Errorf("not enabled")
			}
			if !d.Running || d.Status == nil {
				return fmt.Errorf("not running")
			}
			if len(d.Status.Interfaces) == 0 {
				return fmt.Errorf("no LAN sockets open")
			}
			return nil
		}); err != nil {
			t.Fatalf("node %d: relay did not start: %v", i+1, err)
		}
	}
	t.Logf("relays running on: %v", getMDNSRelayDebug(t, n1).Status.Interfaces)

	sender := newMDNSLANSender(t, ifc)

	// Phase 1: different users, no grant. The relays hear the LAN but have
	// nobody to relay to.
	sender.query(t, ifc, "_tsrelaytest-nogrant._tcp.local.")
	if err := tstest.WaitFor(10*time.Second, func() error {
		for i, n := range []*TestNode{n1, n2} {
			if getMDNSRelayDebug(t, n).stat("lan_rx") < 1 {
				return fmt.Errorf("node %d has not captured the LAN datagram", i+1)
			}
		}
		return nil
	}); err != nil {
		t.Skipf("relay did not hear multicast on %s (multicast unavailable here?): %v", ifc.Name, err)
	}
	time.Sleep(time.Second)
	for i, n := range []*TestNode{n1, n2} {
		d := getMDNSRelayDebug(t, n)
		if d.stat("queued") != 0 || d.stat("sent") != 0 || d.stat("peer_rx") != 0 || len(d.Status.Peers) != 0 {
			t.Errorf("node %d without an ACL grant: queued=%d sent=%d peer_rx=%d peers=%v; want all zero",
				i+1, d.stat("queued"), d.stat("sent"), d.stat("peer_rx"), d.Status.Peers)
		}
	}

	// Phase 2: the ACL grants every node the capability to relay to every
	// other.
	env.Control.SetGlobalAppCaps(tailcfg.PeerCapMap{grant: nil})
	var seq int
	if err := tstest.WaitFor(30*time.Second, func() error {
		seq++
		sender.query(t, ifc, fmt.Sprintf("_tsrelaytest-granted%d._tcp.local.", seq))
		time.Sleep(time.Second)
		d1, d2 := getMDNSRelayDebug(t, n1), getMDNSRelayDebug(t, n2)
		if d1.stat("sent") < 1 || d2.stat("sent") < 1 {
			return fmt.Errorf("not delivered yet: n1 sent=%d queued=%d errors=%d; n2 sent=%d queued=%d errors=%d",
				d1.stat("sent"), d1.stat("queued"), d1.stat("send_errors"),
				d2.stat("sent"), d2.stat("queued"), d2.stat("send_errors"))
		}
		if d1.stat("peer_rx") < 1 || d2.stat("peer_rx") < 1 {
			return fmt.Errorf("sent but not received: n1 peer_rx=%d n2 peer_rx=%d", d1.stat("peer_rx"), d2.stat("peer_rx"))
		}
		return nil
	}); err != nil {
		t.Fatalf("no delivery after the grant: %v", err)
	}

	time.Sleep(time.Second)
	for i, n := range []*TestNode{n1, n2} {
		d := getMDNSRelayDebug(t, n)
		t.Logf("node %d final stats: %v peers=%v", i+1, d.Status.Stats, d.Status.Peers)
		if d.stat("send_errors") != 0 {
			t.Errorf("node %d: %d send errors", i+1, d.stat("send_errors"))
		}
		if d.stat("peer_invalid") != 0 {
			t.Errorf("node %d: %d datagrams rejected as invalid", i+1, d.stat("peer_invalid"))
		}
		// Every datagram that arrived from the peer was one this node had
		// already heard on the shared LAN. A relay that shares the LAN must
		// not put copies of it back on the wire. This is where datagrams
		// delayed by tunnel setup would show up: they are dropped as stale
		// by the sender, and the receiver remembers what it captured for
		// long enough to recognize everything else. The tolerance below is
		// only for the unavoidable race in which a peer's copy overtakes the
		// LAN's by a few milliseconds.
		same := d.stat("peer_same_lan")
		if same < 1 {
			t.Errorf("node %d: peer_same_lan=%d; want the shared-LAN datagrams to be recognized", i+1, same)
		}
		if inj := d.stat("injected"); inj > d.stat("peer_rx")/2 {
			t.Errorf("node %d injected %d of %d datagrams onto a LAN the peer already shares", i+1, inj, d.stat("peer_rx"))
		}
	}
}
