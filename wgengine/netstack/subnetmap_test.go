// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package netstack

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"tailscale.com/ipn"
	"tailscale.com/net/netmon"
	"tailscale.com/net/packet"
	"tailscale.com/tsd"
	"tailscale.com/tstest"
)

const testSubnetMap = "192.168.23.0/24=192.168.0.0/24"

func testMappingConfig(t *testing.T) tsd.SubnetMappingConfig {
	t.Helper()
	pair, err := ipn.ParseSubnetMapping(testSubnetMap)
	if err != nil {
		t.Fatal(err)
	}
	return tsd.SubnetMappingConfig{Mapping: pair, NodeID: 1, ProfileID: "a", Active: true}
}

func TestSubnetMappingTarget(t *testing.T) {
	pair, err := ipn.ParseSubnetMapping("172.20.8.0/21=10.1.16.0/21")
	if err != nil {
		t.Fatal(err)
	}
	m := &subnetMapping{}
	m.Mapping = pair
	for _, tc := range []struct{ ip, want string }{
		{"172.20.8.1", "10.1.16.1"}, {"172.20.11.255", "10.1.19.255"},
		{"172.20.12.0", "10.1.20.0"}, {"172.20.15.254", "10.1.23.254"},
		{"172.20.8.0", ""}, {"172.20.15.255", ""}, {"172.20.16.1", ""},
		{"10.1.16.1", ""}, {"::ffff:172.20.8.1", ""}, {"fd00::1", ""},
	} {
		got, ok := m.target(netip.MustParseAddr(tc.ip))
		if ok != (tc.want != "") || ok && got.String() != tc.want {
			t.Errorf("target(%s) = %v, %v; want %q", tc.ip, got, ok, tc.want)
		}
	}
}

func TestSubnetMappingLAN(t *testing.T) {
	cfg := testMappingConfig(t)
	ns := &Impl{ctx: t.Context()}
	s := subnetTestLAN()
	other := &net.Interface{Name: "other", Index: 2, Flags: net.FlagUp}
	s.Interface["other"] = netmon.Interface{Interface: other}
	for i := range 2 {
		if ns.UpdateSubnetMapping(cfg, nil) {
			t.Fatalf("update %d reported a LAN without interface state", i+1)
		}
	}
	for i := range 2 {
		if !ns.UpdateSubnetMapping(cfg, s) {
			t.Fatalf("update %d did not report the recovered LAN", i+1)
		}
	}
	first := ns.subnetMapping.Load()
	alias := netip.MustParseAddr("192.168.23.42")
	if target, err := first.resolve(alias); err != nil || target.String() != "192.168.0.42" {
		t.Fatalf("target = %v, %v", target, err)
	}
	if _, err := first.resolve(netip.MustParseAddr("192.168.23.1")); err == nil {
		t.Fatal("accepted router's own address")
	}
	for _, addr := range []string{"192.168.0.42/32", "192.168.0.2/24", "192.168.0.3/26", "192.168.23.9/24"} {
		s.InterfaceIPs["other"] = []netip.Prefix{netip.MustParsePrefix(addr)}
		ns.UpdateSubnetMapping(cfg, s)
		if _, err := ns.subnetMapping.Load().resolve(alias); err == nil {
			t.Errorf("accepted ambiguous LAN %v", addr)
		}
	}
	if first.ctx.Err() == nil {
		t.Fatal("losing LAN left mapping active")
	}
	delete(s.InterfaceIPs, "other")
	for _, flags := range []net.Flags{0, net.FlagUp | net.FlagLoopback, net.FlagUp | net.FlagPointToPoint} {
		s.Interface["lan0"].Flags = flags
		ns.UpdateSubnetMapping(cfg, s)
		if _, err := ns.subnetMapping.Load().resolve(alias); err == nil {
			t.Errorf("accepted interface with flags %v", flags)
		}
	}
}

func TestSubnetMappingSecondaryAddress(t *testing.T) {
	ns := &Impl{ctx: t.Context()}
	cfg := testMappingConfig(t)
	s := subnetTestLAN()
	host := netip.MustParsePrefix("192.168.0.99/32")
	primary := s.InterfaceIPs["lan0"][0]
	for _, addrs := range [][]netip.Prefix{{host, primary}, {primary, host}, {host}} {
		s.InterfaceIPs["lan0"] = addrs
		ns.UpdateSubnetMapping(cfg, s)
		m := ns.subnetMapping.Load()
		if _, err := m.resolve(netip.MustParseAddr("192.168.23.99")); err == nil {
			t.Fatal("forwarded to a secondary router address")
		}
		if _, err := m.resolve(netip.MustParseAddr("192.168.23.42")); (err == nil) != (len(addrs) == 2) {
			t.Fatalf("LAN with %v: resolve returned %v", addrs, err)
		}
	}
}

func TestSubnetMappingUnroutableUDP(t *testing.T) {
	ns := &Impl{ctx: t.Context(), linkEP: new(linkEndpoint)}
	ns.atomicIsLocalIPFunc.Store(looksLikeATailscaleSelfAddress)
	ns.atomicIsVIPServiceIPFunc.Store(func(netip.Addr) bool { return false })
	delivered := false
	ns.linkEP.Attach(&mockDispatcher{onDeliverNetworkPacket: func(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
		delivered = true
	}})

	cfg := testMappingConfig(t)
	src := netip.MustParseAddr("100.101.102.103")
	for _, tt := range []struct {
		name, dst             string
		active, wantDelivered bool
	}{
		{"lan-host", "192.168.23.42", true, true},
		{"router", "192.168.23.1", true, false},
		{"withdrawn", "192.168.23.42", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg.Active = tt.active
			ns.UpdateSubnetMapping(cfg, subnetTestLAN())
			h := packet.UDP4Header{
				IP4Header: packet.IP4Header{Src: src, Dst: netip.MustParseAddr(tt.dst)},
				SrcPort:   3456, DstPort: 443,
			}
			var p packet.Parsed
			p.Decode(packet.Generate(h, []byte("test")))
			delivered = false
			ns.injectMappedInbound(ns.subnetMapping.Load(), &p)
			if delivered != tt.wantDelivered {
				t.Errorf("delivered UDP to gVisor = %v, want %v", delivered, tt.wantDelivered)
			}
		})
	}
}

func TestSubnetMappingGeneration(t *testing.T) {
	cfg := testMappingConfig(t)
	ns := &Impl{ctx: t.Context()}
	s := subnetTestLAN()
	ns.UpdateSubnetMapping(cfg, s)
	current := ns.subnetMapping.Load()
	s.InterfaceIPs["other"] = []netip.Prefix{netip.MustParsePrefix("10.0.1.1/24")}
	ns.UpdateSubnetMapping(cfg, s)
	if ns.subnetMapping.Load() != current || current.ctx.Err() != nil {
		t.Fatal("unrelated update canceled flows")
	}
	checkChange := func() {
		t.Helper()
		ns.UpdateSubnetMapping(cfg, s)
		if current.ctx.Err() == nil {
			t.Fatal("old generation still live")
		}
		current = ns.subnetMapping.Load()
	}
	cfg.ProfileID = "b"
	checkChange()
	cfg.NodeID++
	checkChange()
	cfg.Active = false
	checkChange()
	if ns.mappingFor(netip.MustParseAddr("192.168.23.42")) == nil {
		t.Fatal("released inactive prefix")
	}
	cfg.Active = true
	checkChange()
	s = subnetTestLAN() // netmon snapshots are immutable
	s.Interface["lan0"].Index++
	checkChange()
	cfg = tsd.SubnetMappingConfig{}
	checkChange()
	if current != nil {
		t.Fatal("mapping not removed")
	}
}

func TestSubnetMappingWithdrawalDuringDial(t *testing.T) {
	for _, change := range []string{"withdraw", "different-node", "different-profile", "remove"} {
		t.Run(change, func(t *testing.T) {
			cfg := testMappingConfig(t)
			s := subnetTestLAN()
			ns := &Impl{ctx: t.Context()}
			ns.UpdateSubnetMapping(cfg, s)
			m := ns.subnetMapping.Load()
			client, peer := net.Pipe()
			defer client.Close()
			defer peer.Close()
			ns.forwardDialFunc = func(_ context.Context, network, addr string) (net.Conn, error) {
				if network != "tcp" || addr != "192.168.0.42:8443" {
					t.Fatalf("dialed %s %s", network, addr)
				}
				switch change {
				case "withdraw":
					cfg.Active = false
				case "different-node":
					cfg.NodeID++
				case "different-profile":
					cfg.ProfileID = "b"
				case "remove":
					cfg = tsd.SubnetMappingConfig{}
				}
				ns.UpdateSubnetMapping(cfg, s)
				return client, nil
			}
			if c, err := ns.dialMapped(m.ctx, m, "tcp", netip.MustParseAddrPort("192.168.23.42:8443")); err == nil || c != nil {
				t.Fatal("accepted client after withdrawal")
			}
			peer.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("backend read error = %v, want EOF", err)
			}
		})
	}
}

// A SYN admitted before a profile switch must keep its original
// generation until the asynchronous acceptTCP runs.
func TestSubnetMappingPendingTCP(t *testing.T) {
	ns := makeNetstack(t, nil)
	ns.atomicIsLocalIPFunc.Store(looksLikeATailscaleSelfAddress)
	cfg := testMappingConfig(t)
	ns.UpdateSubnetMapping(cfg, subnetTestLAN())
	first := ns.subnetMapping.Load()
	id := stack.TransportEndpointID{
		LocalAddress: tcpip.AddrFrom4([4]byte{192, 168, 23, 42}), LocalPort: 443,
		RemoteAddress: tcpip.AddrFrom4([4]byte{100, 101, 102, 103}), RemotePort: 3456,
	}
	handle := ns.wrapTCPProtocolHandler(func(stack.TransportEndpointID, *stack.PacketBuffer) bool {
		cfg.ProfileID = "b"
		ns.UpdateSubnetMapping(cfg, subnetTestLAN())
		return true
	})
	if !handle(id, nil) {
		t.Fatal("SYN not handled")
	}
	ns.mu.Lock()
	pinned := ns.packetsInFlight[id]
	ns.mu.Unlock()
	if pinned != first || pinned.ctx.Err() == nil {
		t.Fatal("pending TCP request lost its retired mapping")
	}
	ns.decrementInFlightTCPForward(id, netaddrIPFromNetstackIP(id.RemoteAddress))
}

// The forwarder consumes a SYN at capacity without dispatching acceptTCP.
// A concurrent ordinary flow must not reserve the mapped flow's slot forever.
func TestSubnetMappingSharedTCPLimit(t *testing.T) {
	maxInFlightConnectionAttemptsForTest.Store(1)
	maxInFlightConnectionAttemptsPerClientForTest.Store(1)
	t.Cleanup(func() {
		maxInFlightConnectionAttemptsForTest.Store(0)
		maxInFlightConnectionAttemptsPerClientForTest.Store(0)
	})
	dial, started := makeHangDialer(t)
	ns := makeNetstack(t, func(ns *Impl) {
		ns.ProcessSubnets = true
		ns.forwardDialFunc = dial
	})
	ns.atomicIsLocalIPFunc.Store(looksLikeATailscaleSelfAddress)
	ns.UpdateSubnetMapping(testMappingConfig(t), subnetTestLAN())
	send := func(src, dst string, flags header.TCPFlags) {
		var p packet.Parsed
		p.Decode(tcp4WithFlags(t, netip.MustParseAddr(src), netip.MustParseAddr(dst), 3456, 443, flags))
		ns.linkEP.injectInbound(&p)
	}
	startMapped := func() {
		t.Helper()
		send("100.101.102.103", "192.168.23.42", header.TCPFlagSyn)
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("mapped connection did not start")
		}
	}
	startMapped()
	// An unmatched ACK must still take the normal reset path.
	send("100.101.102.104", "192.0.2.1", header.TCPFlagAck)
	send("100.101.102.104", "192.0.2.1", header.TCPFlagSyn)
	if got := ns.ipstack.Stats().TCP.ForwardMaxInFlightDrop.Value(); got != 1 {
		t.Fatalf("global drops = %d, want 1", got)
	}
	ns.UpdateSubnetMapping(tsd.SubnetMappingConfig{}, nil)
	if err := tstest.WaitFor(5*time.Second, func() error {
		ns.mu.Lock()
		defer ns.mu.Unlock()
		if len(ns.packetsInFlight) != 0 || len(ns.connsInFlightByClient) != 0 || len(ns.connsOpenBySubnetIP) != 0 {
			return fmt.Errorf("retained pending requests %v, clients %v, addresses %v", ns.packetsInFlight, ns.connsInFlightByClient, ns.connsOpenBySubnetIP)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ns.UpdateSubnetMapping(testMappingConfig(t), subnetTestLAN())
	defer ns.UpdateSubnetMapping(tsd.SubnetMappingConfig{}, nil)
	startMapped()
}

// cancelPingListener retires the generation while a probe is being opened.
// No raw socket privileges or network access are needed.
type cancelPingListener struct{ cancel context.CancelFunc }

func (listener cancelPingListener) ListenPacket(ctx context.Context, _, _ string) (net.PacketConn, error) {
	listener.cancel()
	if ctx.Err() == nil {
		return nil, errors.New("probe outlived its subnet mapping")
	}
	return nil, ctx.Err()
}

func TestSubnetMappingPingCancellation(t *testing.T) {
	ns := &Impl{ctx: t.Context(), logf: t.Logf}
	cfg := testMappingConfig(t)
	ns.UpdateSubnetMapping(cfg, subnetTestLAN())
	m := ns.subnetMapping.Load()
	called := false
	listener := cancelPingListener{func() {
		called = true
		cfg.Active = false
		ns.UpdateSubnetMapping(cfg, subnetTestLAN())
	}}
	if err := ns.sendMappedPing(m, netip.MustParseAddr("192.168.23.1"), listener); err == nil || called {
		t.Fatal("tried to ping the router itself")
	}
	if err := ns.sendMappedPing(m, netip.MustParseAddr("192.168.23.42"), listener); !errors.Is(err, context.Canceled) || !called {
		t.Fatalf("withdrawn ping: %v, called=%v", err, called)
	}
}
