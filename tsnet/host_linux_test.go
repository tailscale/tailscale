// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/netlink"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store"
	"tailscale.com/net/dns"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
	"tailscale.com/util/dnsname"
)

// Run only through testdata/run-host-isolated.sh, which hides host /run and
// /etc in mount namespaces and creates fresh user/network/PID namespaces.
func TestHostNetworkKernelRoutingDNSAndCLI(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("requires isolated host test wrapper")
	}
	if os.Geteuid() != 0 {
		t.Fatal("isolation wrapper must supply namespace root")
	}
	cli := os.Getenv("HOST_TEST_CLI")
	if cli == "" {
		t.Fatal("CLI binary required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	homeURL, homeControl := startControl(t)
	homeControl.MagicDNSDomain = "home.ts.net"
	var filteringQueries atomic.Int32
	filteringResolver := networkDNSFixture(t, &filteringQueries, netip.MustParseAddr("192.0.2.42"))
	homeControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: filteringResolver}}})
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	caps := tailcfg.NodeCapMap{nodecap.MagicDNSPeerAAAA: {}}
	workControl.DefaultNodeCapabilities = &caps
	homePeer, homeIP, homePeerKey := startServer(t, ctx, homeURL, "peer")
	workPeer, workIP, workPeerKey := startServer(t, ctx, workURL, "peer")
	if homeIP != workIP {
		t.Fatal("conflict fixture required")
	}
	// Approved work subnet routes can collide with host Ethernet addresses.
	// They must not turn a work DNS lookup into a connection to a local service.
	lan4 := netip.MustParseAddr("198.18.0.10")
	lan6 := netip.MustParseAddr("2001:db8:42::10")
	uplink, err := netlink.LinkByName("test-uplink")
	if err != nil {
		t.Fatal(err)
	}
	lanAddr, err := netlink.ParseAddr(lan6.String() + "/64")
	if err != nil {
		t.Fatal(err)
	}
	lanAddr.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(uplink, lanAddr); err != nil {
		t.Fatal(err)
	}
	workControl.SetSubnetRoutes(workPeer.lb.NodeKey(), []netip.Prefix{netip.PrefixFrom(lan4, 32), netip.PrefixFrom(lan6, 128)})
	workControl.AddDNSRecords(
		tailcfg.DNSRecord{Name: "local.work.ts.net", Type: "A", Value: lan4.String()},
		tailcfg.DNSRecord{Name: "local.work.ts.net", Type: "AAAA", Value: lan6.String()},
	)
	primary, homeID, workID, homeKey, workKey, statePath := savedNetworkFixture(t, ctx, homeURL, workURL)
	// Enroll unique peer after the saved clients; its address must not collide
	// with the primary's local address, which has kernel local-table precedence.
	workOnly, workOnlyIP, workOnlyKey := startServer(t, ctx, workURL, "unique")
	workDNS, err := workPeer.ListenPacket("udp", net.JoinHostPort(workIP.String(), "53"))
	if err != nil {
		t.Fatal(err)
	}
	defer workDNS.Close()
	go serveOneAnswerDNS(workDNS, workOnlyIP)
	workControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Domains: []string{"work.ts.net"}, Routes: map[string][]*dnstype.Resolver{"apps.example": {{Addr: workIP.String()}}}})
	serveNetworkIdentity(t, homePeer, "home")
	serveNetworkIdentity(t, workPeer, "work")
	serveNetworkIdentity(t, workOnly, "unique-work")

	for _, fixture := range []struct {
		server *Server
		peer   *tailcfg.Node
		update func(*tailcfg.Node)
		text   string
	}{
		{homePeer, homeControl.Node(homePeerKey), homeControl.UpdateNode, "home-ssh"},
		{workPeer, workControl.Node(workPeerKey), workControl.UpdateNode, "work-ssh"},
		{workOnly, workControl.Node(workOnlyKey), workControl.UpdateNode, "unique-work-ssh"},
	} {
		key := serveHostTestSSH(t, fixture.server, fixture.text)
		hi := fixture.peer.Hostinfo.AsStruct()
		hi.SSH_HostKeys = []string{key}
		fixture.peer.Hostinfo = hi.View()
		fixture.update(fixture.peer)
	}
	dir := primary.Dir
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	// Pre-existing administrator rules may resemble ours; never adopt them.
	for _, bin := range []string{"iptables", "ip6tables"} {
		if b, err := exec.Command(bin, "-w", "-I", "INPUT", "-i", "tshost0", "-j", "ACCEPT").CombinedOutput(); err != nil {
			t.Fatalf("sentinel: %s: %v", b, err)
		}
		// Simulate a marked rule left after an interrupted run. Successful
		// startup must recover ownership without duplicating or leaking it.
		if b, err := exec.Command(bin, "-w", "-I", "INPUT", "-i", "tshost0", "-j", "ACCEPT", "-m", "comment", "--comment", "tailscale-multi-profile").CombinedOutput(); err != nil {
			t.Fatalf("owned sentinel: %s: %v", b, err)
		}
	}
	sockDir := t.TempDir()
	socket := sockDir + "/daemon.sock"
	opts := HostOptions{StatePath: statePath, StateDir: dir, Socket: socket, TunName: "tshost0", Logf: logger.Discard}
	launch := func() (context.CancelFunc, chan error) {
		hostCtx, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		if binary := os.Getenv("HOST_TEST_DAEMON"); binary != "" {
			logFile, err := os.CreateTemp(t.TempDir(), "daemon-log")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = logFile.Close() })
			cmd := exec.Command(binary, "--experimental-multi-profile", "--state="+statePath, "--statedir="+dir, "--socket="+socket, "--tun="+opts.TunName, "--port=0", "--encrypt-state=false", "--no-logs-no-support")
			cmd.Stdout = logFile
			cmd.Stderr = logFile
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			go func() { <-hostCtx.Done(); _ = cmd.Process.Signal(os.Interrupt) }()
			go func() { done <- cmd.Wait() }()
			t.Cleanup(func() {
				if t.Failed() {
					b, _ := os.ReadFile(logFile.Name())
					if len(b) > 12000 {
						b = b[len(b)-12000:]
					}
					t.Log(string(b))
				}
			})
		} else {
			go func() { done <- ServeHost(hostCtx, opts) }()
		}
		return stop, done
	}
	spoofListener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("198.18.0.10")})
	if err != nil {
		t.Fatal(err)
	}
	defer spoofListener.Close()
	spoofPort := uint16(spoofListener.LocalAddr().(*net.UDPAddr).Port)
	injectHostLAN(t, homeIP, netip.MustParseAddr("198.18.0.10"), spoofPort)
	_ = spoofListener.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err := spoofListener.ReadFromUDP(make([]byte, 128)); err != nil {
		t.Fatal("LAN spoof positive control failed", err)
	}
	netns.SetEnabled(true) // exercise real underlay marking in embedded mode too.
	stop, done := launch()
	stopped := false
	stopHost := func() error {
		if stopped {
			return nil
		}
		stopped = true
		stop()
		select {
		case err := <-done:
			return err
		case <-time.After(15 * time.Second):
			return fmt.Errorf("host daemon did not stop")
		}
	}
	defer func() {
		if err := stopHost(); err != nil {
			t.Error(err)
		}
	}()
	command := func(args ...string) ([]byte, error) {
		c := exec.CommandContext(ctx, cli, append([]string{"--socket=" + socket}, args...)...)
		return c.CombinedOutput()
	}
	if err := tstest.WaitFor(10*time.Second, func() error {
		b, err := command("network", "status")
		if err != nil {
			return fmt.Errorf("%s: %w", b, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if b, err := command("network", "connect", string(workID)); err != nil {
		t.Fatalf("connect: %s: %v", b, err)
	}
	t.Run("multi-profile-ssh", func(t *testing.T) {
		lc := &local.Client{Socket: socket, UseSocketOnly: true}
		var peer *ipnstate.ProfileSSHPeer
		if err := tstest.WaitFor(3*time.Second, func() error {
			var err error
			peer, err = lc.ProfileSSHPeer(ctx, "peer.work.ts.net")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if peer == nil || peer.Profile != string(workID) || peer.Node != workPeerKey || peer.IP != workIP {
			t.Fatalf("work hostname selected the wrong SSH peer: %+v", peer)
		}
		if c, err := lc.DialProfileSSH(ctx, peer.IP.String(), 22, peer.Profile, homePeerKey.String()); err == nil {
			c.Close()
			t.Fatal("dial accepted another profile's peer key")
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if _, err := exec.LookPath("ssh"); err != nil {
			// Where OpenSSH is absent, still exercise the profile-bound dial.
			conn, err := lc.DialProfileSSH(ctx, peer.IP.String(), 22, peer.Profile, peer.Node.String())
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			banner, err := bufio.NewReader(conn).ReadString('\n')
			conn.Close()
			if err != nil || !strings.HasPrefix(banner, "SSH-2.0-") {
				t.Fatalf("profile-bound dial got banner %q, %v", banner, err)
			}
			return
		}
		// Attaching waits for Running, which can precede the unique peer's
		// DNS and advertised keys arriving together.
		if err := tstest.WaitFor(3*time.Second, func() error {
			peer, err := lc.ProfileSSHPeer(ctx, "unique")
			if err != nil {
				return err
			}
			if peer == nil || peer.Node != workOnlyKey {
				return errors.New("work short name did not select the unique peer")
			}
			return nil
		}); err != nil {
			exact, exactErr := lc.ProfileSSHPeer(ctx, "unique.work.ts.net")
			t.Fatalf("short SSH name: %v (fully qualified: %v, %v)", err, exact, exactErr)
		}
		t.Setenv("SHELL", os.Getenv("HOST_TEST_SHELL"))
		for _, tt := range []struct{ host, want string }{
			{"peer.work.ts.net", "work-ssh"},
			{"unique", "unique-work-ssh"},
			{"peer.home.ts.net", "home-ssh"},
			{homeIP.String(), "home-ssh"},
		} {
			cmd := exec.CommandContext(ctx, cli, "--socket="+socket, "ssh", "test@"+tt.host, "check-identity")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil || string(out) != tt.want {
				t.Errorf("tailscale ssh %s: got %q, %v (stderr: %s); want %q", tt.host, out, err, &stderr, tt.want)
			}
		}
	})
	injectHostLAN(t, homeIP, netip.MustParseAddr("198.18.0.10"), spoofPort)
	_ = spoofListener.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, _, err := spoofListener.ReadFromUDP(make([]byte, 128)); err == nil {
		t.Fatal("LAN source spoof reached a host service")
	}
	readHost := func(ip, want string) error {
		c, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(ip, "8080"))
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			return err
		}
		if string(buf[:n]) != want {
			return fmt.Errorf("host reached %q, want %q", buf[:n], want)
		}
		return nil
	}
	if err := tstest.WaitFor(5*time.Second, func() error { return readHost(homeIP.String(), "home") }); err != nil {
		t.Fatal(err)
	}
	if err := readHost(workOnlyIP.String(), "unique-work"); err != nil {
		t.Fatal("unique work route", err)
	}
	// A host TCP reply must return through the ingress identity even though
	// both peers and both host addresses overlap and home remains preferred.
	hostLink, err := netlink.LinkByName("tshost0")
	if err != nil {
		t.Fatal(err)
	}
	hostAddresses, err := netlink.AddrList(hostLink, netlink.FAMILY_V4)
	if err != nil || len(hostAddresses) == 0 {
		t.Fatal("host addresses", err)
	}
	hostIP := hostAddresses[0].IP.String()
	tcpListener, err := net.Listen("tcp4", net.JoinHostPort(hostIP, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer tcpListener.Close()
	accepted := make(chan error, 1)
	go func() {
		c, err := tcpListener.Accept()
		if err != nil {
			accepted <- err
			return
		}
		defer c.Close()
		_, err = c.Write([]byte("work-reply"))
		accepted <- err
		if err != nil {
			return
		}
		buf := make([]byte, 32)
		for {
			if _, err := c.Read(buf); err != nil {
				return
			}
			if _, err := c.Write([]byte("work-reply")); err != nil {
				return
			}
		}
	}()
	inboundCtx, inboundCancel := context.WithTimeout(ctx, 3*time.Second)
	workConnection, err := workPeer.Dial(inboundCtx, "tcp4", tcpListener.Addr().String())
	inboundCancel()
	if err != nil {
		for _, args := range [][]string{{"ip", "rule"}, {"ip", "route", "show", "table", "all"}, {"iptables", "-t", "mangle", "-vxnL"}, {"iptables", "-vxnL"}} {
			out, _ := exec.Command(args[0], args[1:]...).CombinedOutput()
			t.Log(string(out))
		}
		flows, _ := netlink.ConntrackTableList(netlink.ConntrackTable, netlink.FAMILY_V4)
		t.Logf("conntrack: %+v", flows)
		t.Fatal("overlapping work TCP ingress", err)
	}
	_ = workConnection.SetDeadline(time.Now().Add(3 * time.Second))
	reply := make([]byte, 32)
	count, err := io.ReadFull(workConnection, reply[:len("work-reply")])
	defer workConnection.Close()
	if err != nil || string(reply[:count]) != "work-reply" {
		t.Fatal("TCP reply changed identity", string(reply[:count]), err)
	}
	if err := <-accepted; err != nil {
		t.Fatal(err)
	}
	// A different state directory may not reinterpret marks held by this live
	// connection. This probe must refuse before writing the namespace manifest.
	otherCoordinator := &hostNetwork{opts: HostOptions{StatePath: t.TempDir() + "/other.state"}}
	if err := otherCoordinator.checkMarkNamespace(); err == nil {
		t.Fatal("unrelated state adopted live connection identity marks")
	}
	assertWorkConnection := func() {
		t.Helper()
		_ = workConnection.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := workConnection.Write([]byte("same-identity")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 32)
		count, err := io.ReadFull(workConnection, buf[:len("work-reply")])
		if err != nil || string(buf[:count]) != "work-reply" {
			t.Fatal("existing connection lost work identity", string(buf[:count]), err)
		}
	}
	for _, preferred := range []ipn.ProfileID{workID, homeID} {
		if b, err := command("network", "prefer", string(preferred)); err != nil {
			t.Fatal(string(b), err)
		}
		assertWorkConnection()
	}
	// Let the running coordinator repair isolated rule deletion. Membership
	// alone misses DROP-before-ACCEPT and restore-before-assignment failures.
	for _, table := range []string{"filter", "mangle"} {
		out, err := exec.Command("iptables", "-w", "-t", table, "-S").CombinedOutput()
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.HasPrefix(line, "-N tsmp-") {
				continue
			}
			chain := strings.Fields(line)[1]
			before, err := exec.Command("iptables", "-w", "-t", table, "-S", chain).CombinedOutput()
			if err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("iptables", "-w", "-t", table, "-D", chain, "2").CombinedOutput(); err != nil {
				t.Fatal(string(out), err)
			}
			// Model a network manager's combined policy/firewall reload. The
			// deletion event requests immediate full repair; silent firewall-only
			// changes use the deliberately slower fallback inspection timer.
			removed := netlink.NewRule()
			removed.Family, removed.Priority, removed.Table = unix.AF_INET, hostRulePriority, hostRouteTable
			if err := netlink.RuleDel(removed); err != nil {
				t.Fatal(err)
			}
			if err := tstest.WaitFor(3*time.Second, func() error {
				got, err := exec.Command("iptables", "-w", "-t", table, "-S", chain).CombinedOutput()
				if err != nil {
					return err
				}
				if !bytes.Equal(got, before) {
					return fmt.Errorf("ordered %s chain not repaired: %s", table, got)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			assertWorkConnection()
		}
	}
	// Kernel echo replies must also preserve ingress identity under overlap.
	workPeerClient, err := workPeer.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	pingCtx, pingCancel := context.WithTimeout(ctx, 3*time.Second)
	pingResult, pingErr := workPeerClient.Ping(pingCtx, netip.MustParseAddr(hostIP), tailcfg.PingICMP)
	pingCancel()
	if pingErr != nil || pingResult.Err != "" {
		t.Fatal("overlapping ICMP reply changed identity", pingResult, pingErr)
	}
	// The system socket cannot authenticate an ambiguous source IP by routing
	// preference; it must refuse instead of returning the home peer's user.
	systemClient := &local.Client{Socket: socket, UseSocketOnly: true}
	if _, err := systemClient.WhoIs(ctx, workIP.String()); err == nil {
		t.Fatal("WhoIs authenticated an ambiguous peer")
	}
	who, err := systemClient.WhoIs(ctx, workOnlyIP.String())
	if err != nil || who.Node.Key != workOnly.lb.NodeKey() {
		t.Fatal("WhoIs failed to select unique work identity", err)
	}
	// Kernel UDP under overlap is explicitly refused, including bound services,
	// so a wildcard application's response can never leak to the other tailnet.
	hostUDP, err := net.ListenPacket("udp4", net.JoinHostPort(hostIP, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer hostUDP.Close()
	homeUDP, err := homePeer.ListenPacket("udp", net.JoinHostPort(homeIP.String(), "19456"))
	if err != nil {
		t.Fatal(err)
	}
	defer homeUDP.Close()
	workUDP, err := workPeer.ListenPacket("udp", net.JoinHostPort(workIP.String(), "19456"))
	if err != nil {
		t.Fatal(err)
	}
	defer workUDP.Close()
	if _, err := workUDP.WriteTo([]byte("private-work-request"), hostUDP.LocalAddr()); err != nil {
		t.Logf("ambiguous UDP send rejected: %v", err)
	}
	_ = hostUDP.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, _, err := hostUDP.ReadFrom(make([]byte, 64)); err == nil {
		t.Fatal("ambiguous UDP reached shared host service")
	}
	// Removing a policy rule must be repaired without restarting the daemon.
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range rules {
			if rule.Priority == hostRulePriority {
				remove := netlink.NewRule()
				remove.Family, remove.Priority, remove.Table = family, hostRulePriority, hostRouteTable
				if err := netlink.RuleDel(remove); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := tstest.WaitFor(2*time.Second, func() error {
		rules, err := netlink.RuleList(unix.AF_INET)
		if err != nil {
			return err
		}
		for _, rule := range rules {
			if rule.Priority == hostRulePriority && rule.Table == hostRouteTable {
				return nil
			}
		}
		return fmt.Errorf("policy rule not repaired")
	}); err != nil {
		if raw, statusErr := command("network", "status"); statusErr == nil {
			t.Logf("status after missing rule: %s", raw)
		}
		t.Fatal(err)
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.3:53")
	}}
	checkPTR := func(ip netip.Addr, want string) {
		t.Helper()
		names, err := resolver.LookupAddr(ctx, ip.String())
		if err != nil || len(names) != 1 || names[0] != want {
			t.Fatalf("PTR %s: %v, %v, want %s", ip, names, err, want)
		}
	}
	for _, family := range []string{"ip4", "ip6"} {
		if ips, err := resolver.LookupIP(ctx, family, "local.work.ts.net."); err == nil && len(ips) != 0 {
			t.Fatalf("work DNS exposed host Ethernet address (%s): %v", family, ips)
		}
	}
	checkPTR(homeIP, "peer.home.ts.net.")
	checkPTR(workOnlyIP, "unique.work.ts.net.")
	_, unique6 := workOnly.TailscaleIPs()
	checkPTR(unique6, "unique.work.ts.net.")
	ips, err := resolver.LookupIP(ctx, "ip4", "unique.work.ts.net.")
	if err != nil || len(ips) != 1 || ips[0].String() != workOnlyIP.String() {
		t.Fatal("work system DNS", ips, err)
	}
	if ips, err := resolver.LookupIP(ctx, "ip4", "private.apps.example."); err != nil || len(ips) != 1 || ips[0].String() != workOnlyIP.String() {
		t.Fatal("split DNS through overlapping work resolver", ips, err)
	}
	if ips, err := resolver.LookupIP(ctx, "ip4", "public.example."); err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.42" {
		t.Fatal("primary filtering resolver", ips, err)
	}
	if ips, err := resolver.LookupIP(ctx, "ip4", "blocked.example."); err == nil || len(ips) != 0 {
		t.Fatal("primary NXDOMAIN was bypassed", ips, err)
	}
	if filteringQueries.Load() == 0 {
		t.Fatal("filtering resolver was not queried")
	}
	// The normal host resolver must use the installed system DNS configuration.
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", "unique.work.ts.net."); err != nil || len(ips) != 1 || ips[0].String() != workOnlyIP.String() {
		t.Fatal("installed system DNS", ips, err)
	}
	_, workV6 := workOnly.TailscaleIPs()
	if err := readHost(workV6.String(), "unique-work"); err != nil {
		t.Fatal("IPv6 host route", err)
	}
	for _, ip := range []string{workOnlyIP.String(), workV6.String()} {
		conn, err := net.DialTimeout("udp", net.JoinHostPort(ip, "8080"), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = conn.Write([]byte("host UDP"))
		buf := make([]byte, 64)
		count, readErr := conn.Read(buf)
		conn.Close()
		if err != nil || readErr != nil || string(buf[:count]) != "unique-work" {
			t.Fatal("host UDP", ip, err, readErr)
		}
	}
	for _, ip := range []netip.Addr{workOnlyIP, workV6} {
		network, bind, protocol := "ip4:icmp", "0.0.0.0", 1
		var echoType icmp.Type = ipv4.ICMPTypeEcho
		var replyType icmp.Type = ipv4.ICMPTypeEchoReply
		if ip.Is6() {
			network, bind, protocol = "ip6:ipv6-icmp", "::", 58
			echoType = ipv6.ICMPTypeEchoRequest
			replyType = ipv6.ICMPTypeEchoReply
		}
		pc, err := icmp.ListenPacket(network, bind)
		if err != nil {
			t.Fatal(err)
		}
		_ = pc.SetDeadline(time.Now().Add(2 * time.Second))
		packet, err := (&icmp.Message{Type: echoType, Body: &icmp.Echo{ID: 123, Seq: 1, Data: []byte("isolated-host")}}).Marshal(nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pc.WriteTo(packet, &net.IPAddr{IP: net.IP(ip.AsSlice())}); err != nil {
			pc.Close()
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		count, _, err := pc.ReadFrom(buf)
		pc.Close()
		if err != nil {
			t.Fatal("host ICMP", ip, err)
		}
		reply, err := icmp.ParseMessage(protocol, buf[:count])
		if err != nil || reply.Type != replyType {
			t.Fatal("host ICMP reply", ip, reply, err)
		}
	}
	// The losing conflicting DNS address must not reach the wrong identity.
	if ips, err := resolver.LookupIP(ctx, "ip4", "peer.work.ts.net."); err == nil && len(ips) > 0 {
		t.Fatal("conflicting nonpreferred DNS address was exposed", ips)
	}
	if b, err := command("network", "prefer", string(workID)); err != nil {
		t.Fatalf("prefer: %s: %v", b, err)
	}
	checkPTR(workIP, "peer.work.ts.net.")
	// Both fixture clients have the same local address. Preference cannot
	// override the host's local table, so do not expose that work DNS address.
	if ips, err := resolver.LookupIP(ctx, "ip4", "client-work.work.ts.net."); err == nil && len(ips) != 0 {
		t.Fatalf("DNS exposed an address assigned to another profile: %v", ips)
	}
	if err := readHost(workIP.String(), "work"); err != nil {
		t.Fatal("preferred work route", err)
	}
	raw, err := command("network", "status")
	if err != nil {
		t.Fatal(string(raw), err)
	}
	var status ProfileNetworkStatus
	if err := json.Unmarshal(raw, &status); err != nil {
		t.Fatal(err)
	}
	for _, lan := range []netip.Addr{lan4, lan6} {
		found := false
		for _, conflict := range status.LocalAddressConflicts {
			if conflict.Address == lan && conflict.RouteProfile == workID && slices.Contains(conflict.LocalInterfaces, "test-uplink") {
				found = true
			}
		}
		if !found {
			t.Fatalf("host Ethernet collision %s missing from status: %+v", lan, status.LocalAddressConflicts)
		}
	}
	if len(status.LocalAddressConflicts) == 0 {
		t.Fatal("local address collisions missing from host status")
	}
	if status.Primary != homeID || status.Preferred != workID || len(status.Overlaps) == 0 {
		t.Fatal("profile status", status)
	}
	// Restart the actual host path and restore both attached profiles and IP
	// preference from the original catalog without new login or key material.
	if err := stopHost(); err != nil {
		t.Fatal(err)
	}
	stop, done = launch()
	stopped = false
	if err := tstest.WaitFor(10*time.Second, func() error {
		b, err := command("network", "status")
		if err != nil {
			return err
		}
		var restored ProfileNetworkStatus
		if err := json.Unmarshal(b, &restored); err != nil {
			return err
		}
		if len(restored.Profiles) != 2 || restored.Preferred != workID {
			return fmt.Errorf("profiles not restored yet")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error { return readHost(workIP.String(), "work") }); err != nil {
		t.Fatal("restored preferred route", err)
	}
	assertWorkConnection() // persisted mark meanings survive daemon restart.

	if b, err := command("network", "disconnect", string(workID)); err != nil {
		t.Fatalf("disconnect: %s: %v", b, err)
	}
	if err := readHost(homeIP.String(), "home"); err != nil {
		t.Fatal("disconnect broke primary", err)
	}
	assertHostPrimaryHeld(t, ctx, &local.Client{Socket: socket, UseSocketOnly: true})
	updatedRoute := netip.MustParsePrefix("10.91.0.0/16")
	homeControl.SetSubnetRoutes(homePeer.lb.NodeKey(), []netip.Prefix{updatedRoute})
	homeControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: filteringResolver}}, Routes: map[string][]*dnstype.Resolver{"after-detach.example": nil}})
	assertHostPrimaryClaimUpdated(t, statePath, homeID, updatedRoute, "after-detach.example.")
	// Reusing the profile's interface name must initialize its new link, not
	// reuse the address cache of the closed device.
	if b, err := command("network", "connect", string(workID)); err != nil {
		t.Fatal(string(b), err)
	}
	sum := sha256.Sum256([]byte(workID))
	link, err := netlink.LinkByName(fmt.Sprintf("tsmp%x", sum[:4]))
	if err != nil {
		t.Fatal(err)
	}
	assigned, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil || len(assigned) == 0 {
		t.Fatal("reattached TUN lost its addresses", err)
	}
	if err := readHost(workOnlyIP.String(), "unique-work"); err != nil {
		t.Fatal("reattached work route", err)
	}
	// Intentional primary down releases its default filtering authority while
	// the independently running work profile continues to provide its routes.
	baseLink, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	baseAddr := &netlink.Addr{IPNet: prefixIPNet(netip.MustParsePrefix("192.0.2.53/32"))}
	if err := netlink.AddrAdd(baseLink, baseAddr); err != nil {
		t.Fatal(err)
	}
	defer netlink.AddrDel(baseLink, baseAddr)
	baseDNS, err := net.ListenPacket("udp4", "192.0.2.53:53")
	if err != nil {
		t.Fatal(err)
	}
	defer baseDNS.Close()
	go func() {
		buffer := make([]byte, 4096)
		for {
			size, from, err := baseDNS.ReadFrom(buffer)
			if err != nil {
				return
			}
			var question dnsmessage.Message
			if question.Unpack(buffer[:size]) != nil || len(question.Questions) != 1 {
				continue
			}
			question.Response = true
			if question.Questions[0].Type == dnsmessage.TypeA {
				question.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, 99}}}}
			}
			wire, _ := question.Pack()
			_, _ = baseDNS.WriteTo(wire, from)
		}
	}()
	// Use a fresh transport after restart; embedded ipnserver connections may
	// outlive its listener and still reference the previous stopped backend.
	systemClient = &local.Client{Socket: socket, UseSocketOnly: true}
	if prefs, err := systemClient.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: false}, WantRunningSet: true}); err != nil || prefs.WantRunning {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		queryCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		ips, err := resolver.LookupIP(queryCtx, "ip4", "public-after-down.example.")
		if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.99" {
			return fmt.Errorf("primary down retained default DNS: %v, %v", ips, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := readHost(workOnlyIP.String(), "unique-work"); err != nil {
		t.Fatal("primary down stopped work", err)
	}
	if _, err := systemClient.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: true}, WantRunningSet: true}); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error { return readHost(homeIP.String(), "home") }); err != nil {
		t.Fatal(err)
	}
	// Primary MagicDNS and extra records remain native with no default DNS
	// override. They must never escape to the captured pre-VPN resolver.
	if b, err := command("network", "prefer", string(homeID)); err != nil {
		t.Fatal(string(b), err)
	}
	homeControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Routes: map[string][]*dnstype.Resolver{"authoritative.example": nil}})
	homeControl.AddDNSRecords(tailcfg.DNSRecord{Name: "native-only.home.ts.net", Type: "A", Value: homeIP.String()})
	if err := tstest.WaitFor(5*time.Second, func() error {
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		ips, err := resolver.LookupIP(c, "ip4", "native-only.home.ts.net.")
		if err != nil || len(ips) != 1 || ips[0].String() != homeIP.String() {
			return fmt.Errorf("native primary DNS: %v: %v", ips, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	negativeCtx, negativeCancel := context.WithTimeout(ctx, 2*time.Second)
	_, negativeErr := resolver.LookupIP(negativeCtx, "ip4", "missing.authoritative.example.")
	negativeCancel()
	var negativeDNS *net.DNSError
	if !errors.As(negativeErr, &negativeDNS) || !negativeDNS.IsNotFound {
		t.Fatal("primary authoritative negative escaped native DNS", negativeErr)
	}
	// No default resolver is also a supported steady state, not just an
	// intentional-down escape hatch. An attached account's default resolver
	// must not replace the OS resolver while its own MagicDNS still works.
	workControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true,
		Resolvers: []*dnstype.Resolver{{Addr: filteringResolver}},
		Routes:    map[string][]*dnstype.Resolver{"apps.example": {{Addr: workIP.String()}}},
	})
	workControl.AddDNSRecords(tailcfg.DNSRecord{Name: "default-ready.work.ts.net", Type: "A", Value: workOnlyIP.String()})
	if err := tstest.WaitFor(5*time.Second, func() error {
		queryCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		ips, err := resolver.LookupIP(queryCtx, "ip4", "default-ready.work.ts.net.")
		if err != nil || len(ips) != 1 || ips[0].String() != workOnlyIP.String() {
			return fmt.Errorf("secondary DNS update not applied: %v, %v", ips, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	beforeDefaultQuery := filteringQueries.Load()
	if ips, err := resolver.LookupIP(ctx, "ip4", "public-without-global-dns.example."); err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.99" {
		t.Fatal("attached default resolver replaced system DNS", ips, err)
	}
	if filteringQueries.Load() != beforeDefaultQuery {
		t.Fatal("unclaimed public question reached the attached default resolver")
	}
	// Losing a preferred TUN must retain blackhole ownership rather than
	// silently redirect its conflicting addresses through the primary.
	if b, err := command("network", "prefer", string(workID)); err != nil {
		t.Fatal(string(b), err)
	}
	if err := netlink.LinkDel(link); err != nil {
		t.Fatal(err)
	}
	if routes, err := netlink.RouteGet(net.IP(workIP.AsSlice())); err == nil && len(routes) != 0 {
		uplink, _ := netlink.LinkByName("test-uplink")
		if routes[0].LinkIndex == uplink.Attrs().Index {
			t.Fatal("lost TUN immediately leaked to underlay before reconciliation")
		}
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: hostRouteTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		for _, r := range routes {
			if r.Dst != nil && r.Dst.Contains(net.IP(workIP.AsSlice())) && r.Type == unix.RTN_BLACKHOLE {
				return nil
			}
		}
		return fmt.Errorf("lost TUN ownership is not blackholed")
	}); err != nil {
		t.Fatal(err)
	}
	if err := readHost(workIP.String(), "home"); err == nil {
		t.Fatal("lost work TUN fell back to home")
	}
	if err := stopHost(); err != nil {
		t.Fatal(err)
	}
	persisted, err := store.NewFileStore(logger.Discard, statePath)
	if err != nil {
		t.Fatal(err)
	}
	catalogBytes, err := persisted.ReadState(ipn.KnownProfilesStateKey)
	if err != nil {
		t.Fatal(err)
	}
	var catalog map[ipn.ProfileID]ipn.LoginProfile
	if err := json.Unmarshal(catalogBytes, &catalog); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[ipn.ProfileID]string{homeID: homeKey.String(), workID: workKey.String()} {
		bs, err := persisted.ReadState(catalog[id].Key)
		if err != nil {
			t.Fatal(err)
		}
		prefs := ipn.NewPrefs()
		if err := ipn.PrefsFromBytes(bs, prefs); err != nil {
			t.Fatal(err)
		}
		if prefs.Persist == nil || prefs.Persist.PrivateNodeKey.Public().String() != want {
			t.Fatal("host integration changed saved identity", id)
		}
	}
	for _, bin := range []string{"iptables", "ip6tables"} {
		if b, err := exec.Command(bin, "-w", "-C", "INPUT", "-i", "tshost0", "-j", "ACCEPT").CombinedOutput(); err != nil {
			t.Fatalf("administrator firewall rule removed: %s: %v", b, err)
		}
		for _, table := range []string{"filter", "mangle"} {
			b, err := exec.Command(bin, "-w", "-t", table, "-S").CombinedOutput()
			if err != nil || strings.Contains(string(b), "tailscale-multi-profile") {
				t.Fatalf("coordinator firewall rules survived shutdown: %s: %v", b, err)
			}
		}
	}
	after, err := os.ReadFile("/etc/resolv.conf")
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("OS resolver was not restored", string(after), err)
	}
	routes, err := exec.Command("ip", "route", "show", "table", fmt.Sprint(hostRouteTable)).CombinedOutput()
	if err == nil && strings.TrimSpace(string(routes)) != "" {
		t.Fatal("owned routes survived shutdown", string(routes))
	}
}

func TestHostDNSConfiguration(t *testing.T) {
	policies := []networkPolicy{
		{routes: []dnsname.FQDN{"home.ts.net."}, search: []dnsname.FQDN{"home.ts.net.", "search-only.example."}},
		{routes: []dnsname.FQDN{"work.ts.net.", "apps.example."}, search: []dnsname.FQDN{"work.ts.net.", "build.apps.example."}},
	}
	address := netip.MustParseAddr("127.0.0.3")
	cfg := hostOSDNSConfig(address, policies, true, true, true, false)
	wantDomains := []dnsname.FQDN{"home.ts.net.", "work.ts.net.", "apps.example."}
	wantSearch := []dnsname.FQDN{"home.ts.net.", "work.ts.net."}
	if !slices.Equal(cfg.MatchDomains, wantDomains) || !slices.Equal(cfg.SearchDomains, wantSearch) {
		t.Fatal("search suffixes changed the host's explicit split zones", cfg)
	}
	policies[0].defaultRoute = true
	cfg = hostOSDNSConfig(address, policies, true, true, true, false)
	if len(cfg.MatchDomains) != 0 || len(cfg.Nameservers) != 1 {
		t.Fatal("primary default filtering was not installed", cfg)
	}
	// A resolved catch-all alone loses to a link with a more-specific
	// routing domain. Preserve the exact claims alongside the root.
	cfg = hostOSDNSConfig(address, policies, true, true, true, true)
	want := []dnsname.FQDN{".", "home.ts.net.", "work.ts.net.", "apps.example."}
	if !slices.Equal(cfg.MatchDomains, want) || !slices.Equal(cfg.SearchDomains, wantSearch) {
		t.Fatalf("resolved default with split zones: got %+v, want match %q and search %q", cfg, want, wantSearch)
	}
	if cfg := hostOSDNSConfig(address, policies, false, true, true, false); len(cfg.Nameservers) != 0 {
		t.Fatal("accept-dns=false was ignored")
	}
	if cfg := hostOSDNSConfig(address, policies, true, false, true, false); len(cfg.Nameservers) != 0 {
		t.Fatal("stopped network did not release DNS")
	}
}

func TestHostDNSReplyValidation(t *testing.T) {
	query := mustDNSQuery(t, "example.test.")
	var reply dnsmessage.Message
	if err := reply.Unpack(query); err != nil {
		t.Fatal(err)
	}
	reply.Response = true
	bs, _ := reply.Pack()
	if err := validateHostDNSReply(query, bs); err != nil {
		t.Fatal(err)
	}
	reply.ID++
	bs, _ = reply.Pack()
	if validateHostDNSReply(query, bs) == nil {
		t.Fatal("wrong transaction accepted")
	}
	reply.ID--
	reply.Questions[0].Name, _ = dnsmessage.NewName("other.test.")
	bs, _ = reply.Pack()
	if validateHostDNSReply(query, bs) == nil {
		t.Fatal("wrong question accepted")
	}
}

func TestHostRouteOwnership(t *testing.T) {
	// Member 1 has a broad route and member 2 has a specific overlapping route.
	// Neither is preferred or primary. The specific route must win, regardless
	// of attachment order, or DNS's IPRoute check can approve the wrong identity.
	broad := netip.MustParsePrefix("10.0.0.0/24")
	narrow := netip.MustParsePrefix("10.0.0.0/25")
	for _, tt := range []struct {
		name          string
		broadPriority int
		narrowType    int
		wantLink      int
		wantType      int
	}{
		{name: "secondary-specificity", broadPriority: 2, wantLink: 2},
		{name: "primary-wins", broadPriority: 1, wantLink: 1},
		{name: "preferred-wins", broadPriority: 0, wantLink: 1},
		{name: "offline-specific-stays-blackholed", broadPriority: 2, narrowType: unix.RTN_BLACKHOLE, wantLink: 2, wantType: unix.RTN_BLACKHOLE},
	} {
		t.Run(tt.name, func(t *testing.T) {
			claims := []hostRouteClaim{
				{prefix: broad, route: netlink.Route{LinkIndex: 1}, priority: tt.broadPriority},
				{prefix: narrow, route: netlink.Route{LinkIndex: 2, Type: tt.narrowType}, priority: 2},
			}
			routes := partitionHostRoutes(claims)
			for address, wantLink := range map[string]int{"10.0.0.1": tt.wantLink, "10.0.0.200": 1} {
				matches := 0
				for _, r := range routes {
					if r.Dst.Contains(net.ParseIP(address)) {
						matches++
						if r.LinkIndex != wantLink {
							t.Fatalf("%s routed to link %d, want %d", address, r.LinkIndex, wantLink)
						}
						if address == "10.0.0.1" && r.Type != tt.wantType {
							t.Fatalf("wrong route type: %v", r)
						}
					}
				}
				if matches != 1 {
					t.Fatalf("%s has %d owners", address, matches)
				}
			}
		})
	}
}

func TestHostDNSRejectsNetworkChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, _ := startControl(t)
	primary, _, _ := startServer(t, ctx, homeURL, "home")
	work, _, _ := startServer(t, ctx, workURL, "work")
	for _, change := range []string{"membership", "preference"} {
		t.Run(change, func(t *testing.T) {
			n, err := NewNetwork(primary, work)
			if err != nil {
				t.Fatal(err)
			}
			upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			go func() {
				buf := make([]byte, 4096)
				size, from, err := upstream.ReadFrom(buf)
				if err != nil {
					return
				}
				close(entered)
				<-release
				var reply dnsmessage.Message
				if reply.Unpack(buf[:size]) != nil {
					return
				}
				reply.Response = true
				bs, _ := reply.Pack()
				_, _ = upstream.WriteTo(bs, from)
			}()
			h := &hostNetwork{primary: primary, base: dns.OSConfig{Resolvers: []*dnstype.Resolver{{Addr: upstream.LocalAddr().String()}}}}
			h.network.store(n)
			done := make(chan error, 1)
			query := mustDNSQuery(t, "public.example.")
			go func() { _, err := h.dnsQuery(ctx, query, "udp"); done <- err }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("DNS did not reach upstream")
			}
			if change == "membership" {
				replacement, err := NewNetwork(primary)
				if err != nil {
					t.Fatal(err)
				}
				h.network.store(replacement)
			} else {
				if err := n.SetPreferredServer(work); err != nil {
					t.Fatal(err)
				}
			}
			release <- struct{}{}
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "network changed") {
					t.Fatalf("stale DNS reply accepted: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("DNS did not complete")
			}
		})
	}
}

func TestHostFirewallRollback(t *testing.T) {
	setupErr := fmt.Errorf("injected insert failure")
	deleteErr := fmt.Errorf("injected delete failure")
	for fail := 1; fail <= 4; fail++ {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			// Administrator rules matching our untagged shape must survive setup,
			// partial failures, and cleanup. A prior profile must survive rollback.
			rules := map[string]bool{"iptables INPUT -i test0 -j ACCEPT": true}
			inserts, deletes := 0, 0
			h := &hostNetwork{firewallTag: "test-owner"}
			h.firewallCommand = func(bin string, args ...string) ([]byte, error) {
				key := bin + " " + strings.Join(args[2:], " ")
				switch args[1] {
				case "-C":
					if !rules[key] {
						return nil, hostFirewallExitCode(1)
					}
				case "-I":
					inserts++
					if inserts == 4+fail {
						return nil, setupErr
					}
					if rules[key] {
						return nil, fmt.Errorf("duplicate insertion")
					}
					rules[key] = true
				case "-D":
					deletes++
					// One failed deletion must not prevent the rest of rollback, and
					// must remain tracked so shutdown can retry it.
					if fail > 1 && deletes == 1 {
						return nil, deleteErr
					}
					if !rules[key] {
						return nil, fmt.Errorf("deleting unowned rule")
					}
					delete(rules, key)
				default:
					return nil, fmt.Errorf("unexpected command %v", args)
				}
				return nil, nil
			}
			if err := h.firewall("prior0"); err != nil {
				t.Fatal(err)
			}
			err := h.firewall("test0")
			if !errors.Is(err, setupErr) {
				t.Fatalf("setup error lost: %v", err)
			}
			wantPending := 4
			if fail > 1 {
				wantPending++
				if !errors.Is(err, deleteErr) {
					t.Fatalf("rollback error lost: %v", err)
				}
			}
			if len(h.firewallRules) != wantPending {
				t.Fatalf("ledger has %d rules, want %d", len(h.firewallRules), wantPending)
			}
			// A reconciliation retry may encounter a rule whose rollback failed.
			// Reuse its ownership without duplicating ledger entries.
			if err := h.firewall("test0"); err != nil {
				t.Fatal(err)
			}
			if len(h.firewallRules) != 8 {
				t.Fatalf("retry duplicated ownership: %+v", h.firewallRules)
			}
			if err := h.removeFirewallRules(0); err != nil {
				t.Fatal(err)
			}
			if len(h.firewallRules) != 0 || len(rules) != 1 || !rules["iptables INPUT -i test0 -j ACCEPT"] {
				t.Fatalf("cleanup touched other rules or leaked ours: %v", rules)
			}
		})
	}
}

// hostFirewallExitCode simulates iptables command exit statuses without touching
// the real firewall in unit tests.
type hostFirewallExitCode int

func (e hostFirewallExitCode) Error() string { return fmt.Sprintf("iptables exited %d", e) }
func (e hostFirewallExitCode) ExitCode() int { return int(e) }

func TestHostFirewallRecoversOwnedRules(t *testing.T) {
	rules := map[string]bool{"iptables INPUT -i recovered0 -j ACCEPT": true}
	inserts := 0
	command := func(bin string, args ...string) ([]byte, error) {
		key := bin + " " + strings.Join(args[2:], " ")
		switch args[1] {
		case "-C":
			if !rules[key] {
				return nil, hostFirewallExitCode(1)
			}
		case "-I":
			rules[key] = true
			inserts++
		case "-D":
			if !rules[key] {
				return nil, hostFirewallExitCode(1)
			}
			delete(rules, key)
		default:
			return nil, fmt.Errorf("unexpected firewall command: %v", args)
		}
		return nil, nil
	}
	old := &hostNetwork{firewallCommand: command}
	if err := old.firewall("recovered0"); err != nil {
		t.Fatal(err)
	}
	// Lose the in-memory ledger as in a crash, then initialize a fresh owner.
	recovered := &hostNetwork{firewallCommand: command}
	if err := recovered.firewall("recovered0"); err != nil {
		t.Fatal(err)
	}
	if inserts != 4 {
		t.Fatalf("restart duplicated owned rules: %d inserts", inserts)
	}
	if err := recovered.removeFirewallRules(0); err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || !rules["iptables INPUT -i recovered0 -j ACCEPT"] {
		t.Fatalf("recovery leaked rules or removed administrator rule: %v", rules)
	}
}

func TestHostDNSHintsOwnership(t *testing.T) {
	for _, test := range []struct {
		name string
		data []byte
		want bool
	}{
		{"no hints", []byte{0, 1, 0}, true},
		{"ECH without hints", []byte{0, 1, 0, 0, 5, 0, 3, 1, 2, 3}, true},
		{"safe IPv4", []byte{0, 1, 0, 0, 4, 0, 4, 192, 0, 2, 1}, true},
		{"foreign IPv4", []byte{0, 1, 0, 0, 4, 0, 4, 192, 0, 2, 2}, false},
		{"malformed", []byte{0, 1, 0, 0, 4, 0, 4, 192}, false},
		// The wire parser normalizes the target; validation consumes its typed
		// representation and repacking does not retain the incoming compression.
		{"normalized target", []byte{0, 1, 0xc0, 0x0c}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			resource := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("service.example."), Type: 65, Class: dnsmessage.ClassINET}, Body: &dnsmessage.UnknownResource{Type: 65, Data: test.data}}
			wire, err := (&dnsmessage.Message{Answers: []dnsmessage.Resource{resource}}).Pack()
			if err != nil {
				t.Fatal(err)
			}
			var parsed dnsmessage.Message
			if err := parsed.Unpack(wire); err != nil {
				if !test.want {
					return
				}
				t.Fatal(err)
			}
			got := hostDNSHintsSafe(parsed.Answers[0], func(ip netip.Addr) bool { return ip == netip.MustParseAddr("192.0.2.1") })
			if got != test.want {
				t.Fatalf("hints accepted=%v, want %v", got, test.want)
			}
		})
	}
}

func TestProfileNetworkPartialRestoreKeepsOfflineClaims(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux profile runtimes")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	_, _, _ = startServer(t, ctx, workURL, "peer")
	primary, _, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.persistClaims(); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	unavailable := atomic.Bool{}
	unavailable.Store(true)
	workControl.MaybeRejectRequest = func(*http.Request) (int, string, string) {
		if unavailable.Load() {
			return 503, "1", "offline fixture"
		}
		return 0, "", ""
	}
	h := &hostNetwork{primary: primary, opts: HostOptions{Logf: logger.Discard}}
	h.tryRestore(ctx)
	defer func() {
		cancel()
		h.workers.Wait()
		if h.profiles != nil {
			h.profiles.Close()
		}
	}()
	if err := tstest.WaitFor(6*time.Second, func() error {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.profiles == nil {
			return errors.New("no restore manager")
		}
		status, err := h.profiles.Status()
		if err != nil {
			return err
		}
		if status.RestoreErrors[workID] == "" {
			return errors.New("failure not reported")
		}
		if len(h.network.load().pending) != 1 || len(h.network.load().pending[0].claim.Routes) == 0 {
			return errors.New("offline claims lost")
		}
		saved, err := primary.lb.ProfileNetworkConfig()
		if err != nil {
			return err
		}
		if !slices.Contains(saved.Secondary, workID) {
			return errors.New("failed restore lost saved selection")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	unavailable.Store(false)
	h.mu.Lock()
	h.restoreNext = time.Time{}
	for _, state := range h.restoreState {
		state.next = time.Time{}
	}
	h.mu.Unlock()
	h.tryRestore(ctx)
	if err := tstest.WaitFor(6*time.Second, func() error {
		h.mu.Lock()
		defer h.mu.Unlock()
		if len(h.network.load().pending) != 0 {
			return errors.New("profile did not retry")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A stopped primary must neither delay ownership publication nor prevent a
// healthy secondary from authenticating. This test needs no kernel operations.
func TestProfileNetworkRestoreWithStoppedPrimary(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, _ := startControl(t)
	primary, _, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	client, err := primary.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: false}, WantRunningSet: true}); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(3*time.Second, func() error {
		if primary.lb.State() != ipn.Stopped {
			return errors.New("primary not stopped")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg := ipnlocal.ProfileNetworkConfig{Primary: primary.lb.CurrentProfile().ID(), Preferred: workID, Secondary: []ipn.ProfileID{workID}, Claims: map[ipn.ProfileID]ipnlocal.ProfileNetworkClaim{
		workID: {Routes: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}, Domains: []string{"private.example."}},
	}}
	if err := primary.lb.SaveProfileNetworkConfig(cfg); err != nil {
		t.Fatal(err)
	}
	h := &hostNetwork{primary: primary, opts: HostOptions{Logf: logger.Discard}}
	if err := h.loadSavedProfiles(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		h.workers.Wait()
		if h.profiles != nil {
			h.profiles.Close()
		}
	}()
	n := h.network.load()
	if n == nil || len(n.pending) != 1 || n.pending[0].claim.Routes[0] != cfg.Claims[workID].Routes[0] {
		t.Fatal("saved subnet guard missing before authentication")
	}
	dnsCfg := hostOSDNSConfig(netip.MustParseAddr("127.0.0.3"), n.hostDNSPolicies(), true, true, true, false)
	if !slices.Contains(dnsCfg.MatchDomains, dnsname.FQDN("private.example.")) {
		t.Fatal("saved DNS interception missing", dnsCfg)
	}
	h.tryRestore(ctx)
	if err := tstest.WaitFor(6*time.Second, func() error {
		if len(h.network.load().pending) != 0 {
			return errors.New("secondary did not restore")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if primary.lb.State() != ipn.Stopped {
		t.Fatal("restore started primary")
	}
}

func TestHostDNSPendingInterception(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	url, _ := startControl(t)
	primary, _, _ := startServer(t, ctx, url, "pending-dns")
	h := &hostNetwork{primary: primary}
	for _, unknown := range []bool{false, true} {
		n := mustHostNetwork(nil, primary)
		n.pending = []networkPendingClaim{{unknown: unknown, claim: ipnlocal.ProfileNetworkClaim{Domains: []string{"private.example."}, Hosts: []string{"single.private.example."}}}}
		h.network.store(n)
		cfg := hostOSDNSConfig(netip.MustParseAddr("127.0.0.3"), n.hostDNSPolicies(), true, true, true, false)
		for _, name := range []string{"db.private.example.", "single.private.example."} {
			// Model a split resolver: only matched questions reach the VPN DNS.
			intercepted := len(cfg.Nameservers) != 0 && len(cfg.MatchDomains) == 0
			for _, zone := range cfg.MatchDomains {
				intercepted = intercepted || zone.Contains(dnsname.FQDN(name))
			}
			if !intercepted {
				t.Fatalf("private question escaped split resolver (unknown=%v): %s", unknown, name)
			}
			if reply, err := h.dnsQuery(ctx, mustDNSQuery(t, name), "udp"); err == nil || len(reply) != 0 {
				t.Fatal("pending question did not fail closed", name, err)
			}
		}
	}
}

func TestHostIdentityChainRepairAtomicFailure(t *testing.T) {
	injected := errors.New("restore failed")
	h := &hostNetwork{disableIPv6: true, firewallChains: []hostFirewallChain{{"iptables", "tsmp-6127", "filter"}}}
	h.firewallCommand = func(bin string, args ...string) ([]byte, error) {
		if slices.Contains(args, "-S") {
			return []byte("-N tsmp-6127\n-A tsmp-6127 -m comment --comment tailscale-multi-profile-id-6127 -j DROP\n-A tsmp-6127 -m comment --comment tailscale-multi-profile-id-6127 -j ACCEPT\n"), nil
		}
		// Membership checks succeed, but the existing order is wrong. Repair
		// must still run and must never flush the live chain with a separate call.
		if !slices.Contains(args, "-C") {
			t.Fatalf("unexpected non-atomic mutation: %v", args)
		}
		return nil, nil
	}
	h.firewallRestore = func(bin, input string) error {
		if bin != "iptables-restore" || !strings.Contains(input, "*filter\n-F tsmp-6127\n") || strings.Index(input, "-j ACCEPT") > strings.Index(input, "-j DROP") || !strings.HasSuffix(input, "COMMIT\n") {
			t.Fatal("incorrect atomic replacement", bin, input)
		}
		return injected
	}
	if err := h.identityFirewall(&hostIdentity{table: 6127, mark: 0x7f000000, name: "repair0"}); !errors.Is(err, injected) {
		t.Fatal("restore failure lost", err)
	}
	if len(h.firewallRules) != 0 {
		t.Fatal("failed transaction published rules")
	}
}

func TestHostNetworkColdRestoreWithStoppedPrimary(t *testing.T) {
	runHostColdRestore(t, false, false)
}

func TestHostNetworkLegacyRestoreWithdrawsUnknownGuard(t *testing.T) {
	runHostColdRestore(t, true, false)
}

func TestHostNetworkNamedTransportBootstrap(t *testing.T) {
	runHostColdRestore(t, true, true)
}

func runHostColdRestore(t *testing.T, legacy, named bool) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	// Earlier cases intentionally leave marked TCP conntrack entries. This
	// fresh-state fixture shares only the wrapper's disposable namespace.
	if err := netlink.ConntrackTableFlush(netlink.ConntrackTable); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	homeURL, homeControl := startControl(t)
	workURL, workControl := startControl(t)
	primary, homeID, workID, _, _, statePath := savedNetworkFixture(t, ctx, homeURL, workURL)
	lc, err := primary.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	if !named {
		if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: false}, WantRunningSet: true}); err != nil {
			t.Fatal(err)
		}
		// Legacy saved exit settings must block this member, not refuse startup.
		if _, err := lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{AutoExitNode: "any"}, AutoExitNodeSet: true}); err != nil {
			t.Fatal(err)
		}
	}

	cfg := ipnlocal.ProfileNetworkConfig{Primary: homeID, Preferred: workID, Secondary: []ipn.ProfileID{workID}, Claims: map[ipn.ProfileID]ipnlocal.ProfileNetworkClaim{workID: {Routes: []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}, Domains: []string{"private.example."}}}}
	if legacy {
		cfg.Claims = nil
	}
	if err := primary.lb.SaveProfileNetworkConfig(cfg); err != nil {
		t.Fatal(err)
	}
	dir := primary.Dir
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	var bootstrapQueries atomic.Int32
	if named {
		prepareNamedHostBootstrap(t, statePath, &bootstrapQueries, homeControl, workControl)
	}
	var unavailable atomic.Bool
	unavailable.Store(true)
	workControl.MaybeRejectRequest = func(*http.Request) (int, string, string) {
		if unavailable.Load() {
			return 503, "1", "offline fixture"
		}
		return 0, "", ""
	}
	socket := t.TempDir() + "/cold.sock"
	opts := HostOptions{StatePath: statePath, StateDir: dir, Socket: socket, TunName: "tscold0", Logf: logger.Discard}
	hostCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	if binary := os.Getenv("HOST_TEST_DAEMON"); binary != "" {
		log, err := os.CreateTemp(t.TempDir(), "cold-daemon")
		if err != nil {
			t.Fatal(err)
		}
		defer log.Close()
		cmd := exec.Command(binary, "--experimental-multi-profile", "--state="+statePath, "--statedir="+dir, "--socket="+socket, "--tun=tscold0", "--port=0", "--encrypt-state=false", "--no-logs-no-support")
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { <-hostCtx.Done(); cmd.Process.Signal(os.Interrupt) }()
		go func() { done <- cmd.Wait() }()
		t.Cleanup(func() {
			if t.Failed() {
				bs, _ := os.ReadFile(log.Name())
				t.Log(string(bs))
			}
		})
	} else {
		go func() { done <- ServeHost(hostCtx, opts) }()
	}
	defer func() {
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("host did not stop")
		}
	}()
	if err := tstest.WaitFor(5*time.Second, func() error {
		routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: hostRouteTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		for _, route := range routes {
			matches := route.Dst != nil && route.Dst.String() == "10.42.0.0/16"
			if legacy {
				matches = route.Dst == nil || route.Dst.String() == "0.0.0.0/0"
			}
			if matches && route.Type == unix.RTN_BLACKHOLE {
				return nil
			}
		}
		return errors.New("saved non-Tailscale subnet lacks kernel guard before authentication")
	}); err != nil {
		t.Fatal(err)
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.3:53")
	}}
	if ips, err := resolver.LookupIP(ctx, "ip4", "db.private.example."); err == nil || len(ips) != 0 {
		t.Fatal("pending DNS did not fail closed", ips, err)
	}
	unavailable.Store(false)
	client := &local.Client{Socket: socket, UseSocketOnly: true}
	if err := tstest.WaitFor(12*time.Second, func() error {
		req, err := http.NewRequestWithContext(ctx, "GET", "http://local-tailscaled.sock/localapi/v0/profile-network", nil)
		if err != nil {
			return err
		}
		raw, err := client.DoLocalRequest(req)
		if err != nil {
			return err
		}
		defer raw.Body.Close()
		var status ProfileNetworkStatus
		if err := json.NewDecoder(raw.Body).Decode(&status); err != nil {
			return err
		}
		primaryState := ipn.Stopped
		if named {
			primaryState = ipn.Running
		}
		if len(status.Profiles) != 2 || status.Profiles[0].State != primaryState || status.Profiles[1].State != ipn.Running || (!named && status.HostErrors[homeID] == "") {
			return fmt.Errorf("independent restore incomplete: %+v", status.Profiles)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if named {
		if err := tstest.WaitFor(5*time.Second, func() error {
			if bootstrapQueries.Load() != 15 {
				return fmt.Errorf("named control/DERP bootstrap incomplete or application DNS escaped: mask=%d", bootstrapQueries.Load())
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if legacy {
		if err := tstest.WaitFor(5*time.Second, func() error {
			routes, err := netlink.RouteGet(net.ParseIP("198.18.0.1"))
			if err != nil {
				return err
			}
			uplink, err := netlink.LinkByName("test-uplink")
			if err != nil {
				return err
			}
			if len(routes) == 0 || routes[0].LinkIndex != uplink.Attrs().Index {
				return errors.New("restored legacy profile kept unknown default guard")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProfileNetworkSlowRestoreDoesNotDelayHealthySecondary(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	slowURL, slowControl := startControl(t)
	healthyURL, _ := startControl(t)
	primary, homeID, slowID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, slowURL)
	dir, stateStore := primary.Dir, primary.Store
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	catalogBytes, err := stateStore.ReadState(ipn.KnownProfilesStateKey)
	if err != nil {
		t.Fatal(err)
	}
	var catalog map[ipn.ProfileID]*ipn.LoginProfile
	if err := json.Unmarshal(catalogBytes, &catalog); err != nil {
		t.Fatal(err)
	}
	// Enroll a third node on a separate control using the same daemon key.
	machine, err := stateStore.ReadState(ipn.MachineKeyStateKey)
	if err != nil {
		t.Fatal(err)
	}
	other, _, otherID, _, _, _ := savedNetworkFixtureWithOptions(t, ctx, homeURL, healthyURL, savedNetworkFixtureOptions{machineKey: machine})
	otherCatalogBytes, err := other.Store.ReadState(ipn.KnownProfilesStateKey)
	if err != nil {
		t.Fatal(err)
	}
	var otherCatalog map[ipn.ProfileID]*ipn.LoginProfile
	if err := json.Unmarshal(otherCatalogBytes, &otherCatalog); err != nil {
		t.Fatal(err)
	}
	profile := *otherCatalog[otherID]
	prefs, err := other.Store.ReadState(profile.Key)
	if err != nil {
		t.Fatal(err)
	}
	profile.ID, profile.Key = "healthy", "profile-healthy"
	catalog[profile.ID] = &profile
	bs, _ := json.Marshal(catalog)
	if err := stateStore.WriteState(profile.Key, prefs); err != nil {
		t.Fatal(err)
	}
	if err := stateStore.WriteState(ipn.KnownProfilesStateKey, bs); err != nil {
		t.Fatal(err)
	}
	primary = &Server{Dir: dir, Store: stateStore, ControlURL: homeURL, Hostname: "client-home"}
	defer primary.Close()
	if err := primary.Start(); err != nil {
		t.Fatal(err)
	}
	if err := primary.lb.SaveProfileNetworkConfig(ipnlocal.ProfileNetworkConfig{Primary: homeID, Preferred: homeID, Secondary: []ipn.ProfileID{slowID, profile.ID}}); err != nil {
		t.Fatal(err)
	}
	slowControl.MaybeRejectRequest = func(r *http.Request) (int, string, string) {
		select {
		case <-time.After(4 * time.Second):
		case <-r.Context().Done():
		}
		return 0, "", ""
	}
	h := &hostNetwork{primary: primary, opts: HostOptions{Logf: logger.Discard}}
	h.tryRestore(ctx)
	defer func() {
		cancel()
		h.workers.Wait()
		if h.profiles != nil {
			h.profiles.Close()
		}
	}()
	// Healthy attachment must finish before even one slow request can complete.
	if err := tstest.WaitFor(3*time.Second, func() error {
		h.profiles.mu.Lock()
		defer h.profiles.mu.Unlock()
		if h.profiles.children[profile.ID] == nil {
			return errors.New("healthy secondary blocked by slow control")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(15*time.Second, func() error {
		if len(h.network.load().pending) != 0 {
			return errors.New("slow secondary did not restore")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestProfileNetworkRestoreNeedsLoginDoesNotChurn(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	homeURL, _ := startControl(t)
	workURL, _ := startControl(t)
	primary, homeID, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	dir, stateStore := primary.Dir, primary.Store
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	bs, err := stateStore.ReadState("profile-work")
	if err != nil {
		t.Fatal(err)
	}
	prefs := ipn.NewPrefs()
	if err := ipn.PrefsFromBytes(bs, prefs); err != nil {
		t.Fatal(err)
	}
	prefs.LoggedOut = true
	if err := stateStore.WriteState("profile-work", prefs.ToBytes()); err != nil {
		t.Fatal(err)
	}
	var starts atomic.Int32
	primary = &Server{Dir: dir, Store: stateStore, ControlURL: homeURL, Hostname: "client-home", Logf: func(format string, args ...any) {
		if strings.Contains(format, "tsnet starting with hostname") {
			starts.Add(1)
		}
	}}
	defer primary.Close()
	if err := primary.Start(); err != nil {
		t.Fatal(err)
	}
	if err := primary.lb.SaveProfileNetworkConfig(ipnlocal.ProfileNetworkConfig{Primary: homeID, Preferred: homeID, Secondary: []ipn.ProfileID{workID}}); err != nil {
		t.Fatal(err)
	}
	h := &hostNetwork{primary: primary, opts: HostOptions{Logf: logger.Discard}}
	h.tryRestore(ctx)
	defer func() {
		cancel()
		h.workers.Wait()
		if h.profiles != nil {
			h.profiles.Close()
		}
	}()
	h.workers.Wait()
	h.mu.Lock()
	state := h.restoreState[workID]
	if !state.blocked || state.running {
		t.Fatal("NeedsLogin did not suspend restoration", state)
	}
	state.next = time.Time{}
	h.mu.Unlock()
	before := starts.Load()
	h.tryRestore(ctx)
	h.workers.Wait()
	if got := starts.Load(); got != before {
		t.Fatalf("NeedsLogin restarted engine: %d -> %d", before, got)
	}
}

func TestHostIdentityFirewallUsesSharedSnapshot(t *testing.T) {
	h := &hostNetwork{disableIPv6: true, firewallChains: []hostFirewallChain{{"iptables", "tsmp-6001", "filter"}, {"iptables", "tsmp-6001", "mangle"}}}
	h.firewallCommand = func(bin string, args ...string) ([]byte, error) {
		if slices.Contains(args, "-S") {
			return []byte("-N tsmp-6001\n"), nil
		}
		if slices.Contains(args, "-C") {
			return nil, hostFirewallExitCode(1)
		}
		return nil, nil
	}
	h.firewallRestore = func(string, string) error { return nil }
	identity := &hostIdentity{table: 6001, mark: 0x1000000, name: "snapshot0"}
	if err := h.identityFirewall(identity); err != nil {
		t.Fatal(err)
	}
	h.firewallSnapshot = map[string]map[string][][]string{}
	for _, r := range h.firewallRules {
		table := r.table
		if table == "" {
			table = "filter"
		}
		key := r.bin + "/" + table
		if h.firewallSnapshot[key] == nil {
			h.firewallSnapshot[key] = map[string][][]string{}
		}
		h.firewallSnapshot[key][r.args[0]] = append(h.firewallSnapshot[key][r.args[0]], r.args)
	}
	h.firewallCommand = func(bin string, args ...string) ([]byte, error) {
		t.Fatalf("repeated per-rule inspection: %s %v", bin, args)
		return nil, nil
	}
	h.firewallRestore = func(string, string) error { t.Fatal("unchanged rules rewritten"); return nil }
	if err := h.identityFirewall(identity); err != nil {
		t.Fatal(err)
	}
}

func TestHostIdentitySlotsExhaustionPreservesExisting(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	url, _ := startControl(t)
	primary, _, _ := startServer(t, ctx, url, "slots")
	existing, _, _ := startServer(t, ctx, url, "existing-slot")
	h := &hostNetwork{identities: map[string]*hostIdentity{}}
	for i := range 127 {
		h.identities[fmt.Sprint(i)] = &hostIdentity{table: 6001 + i, mark: (i + 1) << 24}
	}
	kept := h.identities["0"]
	kept.name, kept.installed = "slots0", true
	delete(h.identities, "0")
	h.identities[hostIdentityKey(existing)] = kept
	before := map[string]hostIdentity{}
	for id, identity := range h.identities {
		before[id] = *identity
	}
	if _, err := h.ensureIdentity(primary, "slots0", true); !errors.Is(err, errHostIdentitySlots) {
		t.Fatal("slot exhaustion not classified", err)
	}
	if len(before) != len(h.identities) {
		t.Fatal("slot exhaustion changed the allocation inventory")
	}
	for id, want := range before {
		if got := h.identities[id]; got == nil || *got != want {
			t.Fatal("existing slot meaning changed", id)
		}
	}
	if got, err := h.ensureIdentity(existing, "slots0", false); err != nil || got != kept || got.mark != 1<<24 || got.table != 6001 {
		t.Fatal("exhaustion prevented use of an existing allocation", err)
	}
}

func serveHostTestSSH(t *testing.T, peer *Server, text string) string {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)
	ln, err := peer.Listen("tcp", ":22")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
				conn, channels, requests, err := ssh.NewServerConn(raw, config)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(requests)
				for channel := range channels {
					if channel.ChannelType() != "session" {
						_ = channel.Reject(ssh.UnknownChannelType, "session required")
						continue
					}
					c, reqs, err := channel.Accept()
					if err != nil {
						return
					}
					for req := range reqs {
						if req.Type == "exec" {
							_ = req.Reply(true, nil)
							_, _ = io.WriteString(c, text)
							_, _ = c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{}))
							break
						}
						_ = req.Reply(false, nil)
					}
					_ = c.Close()
					return
				}
			}()
		}
	}()
	return string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
}
