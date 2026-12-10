// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package vmtest_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/natlab/vmtest"
	"tailscale.com/tstest/natlab/vnet"
)

// waitForEndpoint waits until node advertises an endpoint whose IP matches
// wantIP (visible in Status().Self.Addrs).
func waitForEndpoint(t *testing.T, env *vmtest.Env, n *vmtest.Node, wantIP netip.Addr) uint16 {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		st := env.Status(n)
		for _, s := range st.Self.Addrs {
			if ap, err := netip.ParseAddrPort(s); err == nil && ap.Addr() == wantIP {
				return ap.Port()
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("[%s] timed out waiting for endpoint with IP %v (have: %v)", n.Name(), wantIP, env.Status(n).Self.Addrs)
	return 0
}

// assertBidirectionalDirect verifies that direct disco paths (wantRoute:
// PingRouteDirect or PingRouteLocal) are established in both directions and
// that WireGuard transport traffic (TSMP ping) flows over the expected server
// IP.
func assertBidirectionalDirect(t *testing.T, env *vmtest.Env, client, server *vmtest.Node, wantRoute vmtest.PingRoute, wantServerIP netip.Addr) {
	t.Helper()
	ep, err := env.PingExpect(client, server, wantRoute, 20*time.Second)
	if err != nil {
		t.Fatalf("client -> server failed to establish %q path: %v", wantRoute, err)
	}
	t.Logf("client -> server %s via %s", wantRoute, ep)
	if wantServerIP.IsValid() {
		ap, err := netip.ParseAddrPort(ep)
		if err != nil || ap.Addr() != wantServerIP {
			t.Errorf("client -> server endpoint = %q, want IP %v", ep, wantServerIP)
		}
	}

	epRev, err := env.PingExpect(server, client, wantRoute, 20*time.Second)
	if err != nil {
		t.Fatalf("server -> client failed to establish %q path: %v", wantRoute, err)
	}
	t.Logf("server -> client %s via %s", wantRoute, epRev)

	if err := env.Ping(client, server, tailcfg.PingTSMP, 15*time.Second); err != nil {
		t.Fatalf("TSMP (WireGuard) ping client -> server failed: %v", err)
	}
}

// TestSourceBindingSameLANConntrack tests two Linux nodes on the same LAN with
// ZERO simulated NAT and real Linux nf_conntrack active on BOTH nodes:
//   - client has a stateful nftables HostFirewall (ct state established,related accept; drop default).
//   - client drops outbound UDP to server's primary IP at raw priority (before
//     nf_conntrack) so client only opens a conntrack pinhole for server's
//     secondary IP (as occurs when the primary IP is not known/reachable or
//     after an unused conntrack entry expires).
//   - server has two IPv4 addresses on eth0 (primary .102, secondary .202) and
//     nftables with nf_conntrack active that permits inbound UDP to .202 and
//     permits all outbound traffic.
//
// Without IP_PKTINFO source binding in magicsock, Linux's routing table picks
// the primary IP (.102) as the source of server's disco pong and WireGuard
// packets (nf_conntrack on server does NOT rewrite the source IP to .202), and
// client's stateful firewall drops the mismatched packets.
func TestSourceBindingSameLANConntrack(t *testing.T) {
	env := vmtest.New(t)

	lan := env.AddNetwork("2.1.1.1", "192.168.10.1/24", vnet.EasyNAT)
	client := env.AddNode("client", lan, vnet.HostFirewall, vmtest.OS(vmtest.Gokrazy))
	server := env.AddNode("server", lan, vmtest.OS(vmtest.Gokrazy))

	env.Start()

	primaryIP := server.LanIP(lan)
	secondaryIP := netip.MustParseAddr("192.168.10.202")
	env.AddNodeIP(server, lan, netip.PrefixFrom(secondaryIP, 24))
	env.BlockInboundUDP(server, primaryIP)
	env.BlockOutboundUDPRaw(client, primaryIP)
	// Prevent NAT hairpinning via the LAN router's WAN IP so traffic stays
	// strictly on the same LAN with zero NAT involvement.
	env.BlockOutboundUDPRaw(client, netip.MustParseAddr("2.1.1.1"))

	// Confirm kernel still prefers primaryIP when sending to client.
	pref := env.PreferredSrc(server, client.LanIP(lan))
	t.Logf("server primary=%v secondary=%v preferredSrcToClient=%v", primaryIP, secondaryIP, pref)
	if pref != primaryIP {
		t.Fatalf("expected kernel preferred src to be %v, got %v", primaryIP, pref)
	}

	waitForEndpoint(t, env, server, secondaryIP)
	assertBidirectionalDirect(t, env, client, server, vmtest.PingRouteLocal, secondaryIP)
}

// TestSourceBindingEasyNATSecondaryVIP tests a client behind EasyNAT
// (address+port dependent filtering, like Linux NAT) talking to a server whose
// eth0 has a private primary IP (behind EasyNAT) plus a publicly routed /32
// secondary VIP (e.g. BGP/floating IP/keepalived).
//
// Without source binding, server receives disco pings on the secondary VIP
// (2.20.0.202) but replies from its primary IP (192.168.20.102), which gets
// SNATed to 2.20.0.1:<ephemeral> and dropped by client's EasyNAT.
func TestSourceBindingEasyNATSecondaryVIP(t *testing.T) {
	env := vmtest.New(t)

	vip := netip.MustParseAddr("2.20.0.202")

	clientNet := env.AddNetwork("2.10.0.1", "192.168.10.1/24", vnet.EasyNAT)
	serverNet := env.AddNetwork("2.20.0.1", "192.168.20.1/24", vnet.EasyNAT)
	// Route vip directly to/from server without NAT (like a routed /32 VIP).
	serverNet.AddStaticNAT(vip, vip)

	client := env.AddNode("client", clientNet, vmtest.OS(vmtest.Gokrazy))
	server := env.AddNode("server", serverNet, vmtest.OS(vmtest.Gokrazy))

	env.Start()

	primaryIP := server.LanIP(serverNet)
	env.AddNodeIP(server, serverNet, netip.PrefixFrom(vip, 32))
	env.BlockInboundUDP(server, primaryIP)
	// Also ensure client does not open a pinhole to server's EasyNAT WAN IP.
	env.BlockOutboundUDPRaw(client, netip.MustParseAddr("2.20.0.1"))

	waitForEndpoint(t, env, server, vip)
	assertBidirectionalDirect(t, env, client, server, vmtest.PingRouteDirect, vip)
}

// TestSourceBindingHardNATPublicMultiIPv4 tests a client behind HardNAT
// (endpoint-dependent mapping + address+port dependent filtering) talking to a
// publicly routed IPv4 server with primary and secondary IPv4 addresses on eth0
// where only the secondary IP accepts inbound UDP.
//
// Because HardNAT allocates a distinct WAN port per destination IP, even when
// client probes both server IPs, server's reply from its primary IP to the
// WAN port allocated for its secondary IP is dropped by HardNAT.
func TestSourceBindingHardNATPublicMultiIPv4(t *testing.T) {
	env := vmtest.New(t)

	clientNet := env.AddNetwork("2.11.0.1", "10.0.11.1/24", vnet.HardNAT)
	serverNet := env.AddNetwork("2.21.0.1/24", vnet.NoNAT)

	client := env.AddNode("client", clientNet, vmtest.OS(vmtest.Gokrazy))
	server := env.AddNode("server", serverNet, vmtest.OS(vmtest.Gokrazy))

	env.Start()

	primaryIP := server.LanIP(serverNet)
	secondaryIP := netip.MustParseAddr("2.21.0.202")
	env.AddNodeIP(server, serverNet, netip.PrefixFrom(secondaryIP, 24))
	env.BlockInboundUDP(server, primaryIP)

	waitForEndpoint(t, env, server, secondaryIP)
	assertBidirectionalDirect(t, env, client, server, vmtest.PingRouteDirect, secondaryIP)
}

// TestSourceBindingStaticNATSecondaryIP models a cloud VM (e.g. EC2 secondary
// private IP + secondary Elastic IP) or a server behind a router with a static
// 1:1 NAT / port-forward to a secondary IP on eth0:
//   - client is behind HardNAT (so EasyNAT-to-HardNAT traversal cannot succeed via server's primary EasyNAT).
//   - server is behind EasyNAT (primary WAN 2.22.0.1 <-> primary LAN .102) PLUS
//     a static 1:1 NAT (secondary WAN 2.22.0.2 <-> secondary LAN .202).
//
// Without source binding, inbound disco pings to 2.22.0.2 (DNATed to .202) are
// answered from primary LAN .102, which misses the static NAT mapping and gets
// SNATed out as 2.22.0.1:<ephemeral>, which client's HardNAT drops.
func TestSourceBindingStaticNATSecondaryIP(t *testing.T) {
	env := vmtest.New(t)

	secondaryLAN := netip.MustParseAddr("192.168.22.202")
	secondaryWAN := netip.MustParseAddr("2.22.0.2")

	clientNet := env.AddNetwork("2.12.0.1", "10.0.12.1/24", vnet.HardNAT)
	serverNet := env.AddNetwork("2.22.0.1", "192.168.22.1/24", vnet.EasyNAT)
	serverNet.AddStaticNAT(secondaryWAN, secondaryLAN)

	client := env.AddNode("client", clientNet, vmtest.OS(vmtest.Gokrazy))
	server := env.AddNode("server", serverNet, vmtest.OS(vmtest.Gokrazy))

	env.Start()

	primaryLAN := server.LanIP(serverNet)
	env.AddNodeIP(server, serverNet, netip.PrefixFrom(secondaryLAN, 24))
	env.BlockInboundUDP(server, primaryLAN)

	serverPort := waitForEndpoint(t, env, server, secondaryLAN)

	// Advertise the static secondary WAN endpoint persistently in control (like
	// a cloud EIP or StaticEndpoints config), surviving subsequent MapRequests.
	serverKey := env.Status(server).Self.PublicKey
	env.ControlServer().SetExtraEndpoints(serverKey, []netip.AddrPort{netip.AddrPortFrom(secondaryWAN, serverPort)})

	assertBidirectionalDirect(t, env, client, server, vmtest.PingRouteDirect, secondaryWAN)
}

// TestSourceBindingIPv6MultiAddr tests an IPv6 client with a stateful IPv6
// host firewall (nftables ct state established,related accept) talking to an
// IPv6 server with two global IPv6 addresses on eth0, where client only opens
// a stateful pinhole for server's non-preferred IPv6 address (mirroring e.g.
// RFC 6724 temporary vs stable addresses or a secondary IPv6 VIP).
//
// Without IPV6_PKTINFO source binding, server replies from its kernel-preferred
// IPv6 address and client's stateful IPv6 firewall drops the reply.
func TestSourceBindingIPv6MultiAddr(t *testing.T) {
	env := vmtest.New(t)

	clientNet := env.AddNetwork("2000:30::1/64")
	serverNet := env.AddNetwork("2000:31::1/64")

	client := env.AddNode("client", clientNet, vmtest.OS(vmtest.Gokrazy))
	server := env.AddNode("server", serverNet, vmtest.OS(vmtest.Gokrazy))

	env.Start()

	// Find client's global IPv6 address and server's initial SLAAC IPv6 address.
	findGlobalV6 := func(n *vmtest.Node, prefix string) netip.Addr {
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			for _, s := range env.Status(n).Self.Addrs {
				if ap, err := netip.ParseAddrPort(s); err == nil && ap.Addr().Is6() && strings.HasPrefix(ap.Addr().String(), prefix) {
					return ap.Addr()
				}
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatalf("[%s] timed out waiting for IPv6 address with prefix %s (have: %v)", n.Name(), prefix, env.Status(n).Self.Addrs)
		return netip.Addr{}
	}

	clientV6 := findGlobalV6(client, "2000:30:")
	serverV6A := findGlobalV6(server, "2000:31:")
	serverV6B := netip.MustParseAddr("2000:31::202")

	env.AddNodeIP(server, serverNet, netip.PrefixFrom(serverV6B, 64))
	waitForEndpoint(t, env, server, serverV6B)

	// Query which of the two IPv6 addresses Linux prefers when sending to
	// client, and ensure discovery only contacts the non-preferred address.
	preferred := env.PreferredSrc(server, clientV6)
	var nonPreferred netip.Addr
	switch preferred {
	case serverV6A:
		nonPreferred = serverV6B
	case serverV6B:
		nonPreferred = serverV6A
	default:
		t.Fatalf("unexpected preferred IPv6 src %v (want %v or %v)", preferred, serverV6A, serverV6B)
	}
	t.Logf("server IPv6 addrs: preferred=%v nonPreferred=%v (client=%v)", preferred, nonPreferred, clientV6)

	env.EnableHostFirewallV6(client)
	env.BlockInboundUDP(server, preferred)
	env.BlockOutboundUDPRaw(client, preferred)

	assertBidirectionalDirect(t, env, client, server, vmtest.PingRouteDirect, nonPreferred)
}
