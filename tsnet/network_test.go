// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/netmap"
	"tailscale.com/util/dnsname"
)

func TestNetworkPendingDNSOwnership(t *testing.T) {
	for _, tt := range []struct {
		name       string
		query      dnsname.FQDN
		claim      ipnlocal.ProfileNetworkClaim
		unknown    bool
		primary    networkPolicy
		activeWork bool
		wantErr    error
	}{
		{name: "pending-route", query: "peer.other.ts.net.", claim: ipnlocal.ProfileNetworkClaim{Domains: []string{"other.ts.net."}}},
		{name: "pending-host", query: "peer.other.ts.net.", claim: ipnlocal.ProfileNetworkClaim{Hosts: []string{"peer.other.ts.net."}}},
		{name: "pending-magic", query: "peer.work.ts.net.", claim: ipnlocal.ProfileNetworkClaim{Magic: "work.ts.net.", Domains: []string{"work.ts.net."}}, wantErr: errPendingDNSOwner},
		{name: "primary-route", query: "peer.work.ts.net.", claim: ipnlocal.ProfileNetworkClaim{Magic: "work.ts.net.", Domains: []string{"work.ts.net."}}, primary: networkPolicy{routes: []dnsname.FQDN{"work.ts.net."}}},
		{name: "primary-host", query: "peer.work.ts.net.", claim: ipnlocal.ProfileNetworkClaim{Magic: "work.ts.net.", Domains: []string{"work.ts.net."}}, primary: networkPolicy{hosts: []dnsname.FQDN{"peer.work.ts.net."}}},
		{name: "matching-active-and-pending", query: "peer.work.ts.net.", claim: ipnlocal.ProfileNetworkClaim{Magic: "work.ts.net.", Domains: []string{"work.ts.net."}}, activeWork: true, wantErr: ErrAmbiguousTailnet},
		{name: "narrower-pending-magic", query: "peer.nested.work.ts.net.", claim: ipnlocal.ProfileNetworkClaim{Magic: "nested.work.ts.net.", Domains: []string{"nested.work.ts.net."}}, activeWork: true, wantErr: errPendingDNSOwner},
		{name: "unknown-primary-name", query: "peer.home.ts.net.", unknown: true},
		{name: "unknown-public-name", query: "public.example.", unknown: true, wantErr: errUnknownDNSOwner},
		{name: "pending-default", query: "public.example.", claim: ipnlocal.ProfileNetworkClaim{DefaultDNS: true, Domains: []string{"private.example."}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			snapshot := &ipnlocal.NetworkSnapshot{DNSAccepted: true, WantRunning: true}
			primary := tt.primary
			primary.magic = "home.ts.net."
			primary.routes = append(primary.routes, "home.ts.net.", "ts.net.")
			n := &Network{members: []*networkMember{{server: &Server{}, snapshot: func() *ipnlocal.NetworkSnapshot { return snapshot }, policy: primary}}, pending: []networkPendingClaim{{id: "pending", unknown: tt.unknown, claim: tt.claim}}}
			if tt.activeWork {
				work := networkPolicy{magic: "work.ts.net.", routes: []dnsname.FQDN{"work.ts.net."}}
				n.members = append(n.members, &networkMember{server: &Server{}, snapshot: func() *ipnlocal.NetworkSnapshot { return snapshot }, policy: work, secondaryPolicy: work})
			}
			owner, err := n.dnsOwner(tt.query, dnsmessage.TypeA)
			if !errors.Is(err, tt.wantErr) || (err == nil && owner != 0) {
				t.Fatalf("owner = %d, error = %v; want primary or %v", owner, err, tt.wantErr)
			}
		})
	}
}

func TestNetworkRestoredPrimaryOwnership(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprint("legacy=", legacy), func(t *testing.T) {
			var live atomic.Pointer[ipnlocal.NetworkSnapshot]
			live.Store(&ipnlocal.NetworkSnapshot{DNSAccepted: true, WantRunning: true})
			prefix := netip.MustParsePrefix("10.90.0.0/16")
			claim := ipnlocal.ProfileNetworkClaim{Routes: []netip.Prefix{prefix}, DefaultDNS: !legacy, DNSKnown: !legacy}
			member := &networkMember{server: &Server{hostMode: true}, snapshot: live.Load}
			member.restoreClaim(claim, true)
			if first := member.snapshot(); first != member.snapshot() {
				t.Fatal("unchanged saved ownership lost its immutable snapshot identity")
			}
			n := &Network{members: []*networkMember{member}}
			if !n.policies()[0].defaultRoute || !member.snapshot().RouteSet.Contains(prefix.Addr()) {
				t.Fatal("cold primary lost its filtering or route ownership")
			}
			_, err := n.dnsOwner("public.example.", dnsmessage.TypeA)
			if (legacy && !errors.Is(err, errUnknownDNSOwner)) || (!legacy && err != nil) {
				t.Fatalf("legacy default authority was not distinguished: %v", err)
			}
			live.Store(&ipnlocal.NetworkSnapshot{DNSAccepted: true, WantRunning: false})
			if n.policies()[0].defaultRoute || !member.snapshot().RouteSet.Contains(prefix.Addr()) {
				t.Fatal("intentional stop must release DNS authority while retaining subnet ownership")
			}
			live.Store(&ipnlocal.NetworkSnapshot{DNSAccepted: true, WantRunning: true, NetMap: &netmap.NetworkMap{}})
			if n.policies()[0].defaultRoute || len(member.snapshot().Routes) != 0 {
				t.Fatal("authenticated policy did not replace saved ownership")
			}
		})
	}
}

func TestNetworkDNSOwnership(t *testing.T) {
	p := []networkPolicy{
		{magic: "home.ts.net.", routes: []dnsname.FQDN{"home.ts.net.", "home.example.", "shared.example."}, hosts: []dnsname.FQDN{"override.app.example."}},
		{magic: "work.ts.net.", routes: []dnsname.FQDN{"work.ts.net.", "app.example.", "shared.example.", "nested.home.ts.net."}},
		{routes: []dnsname.FQDN{"app.example.", "unique.app.example."}},
	}
	for _, tt := range []struct {
		name      string
		want      int
		ambiguous bool
	}{
		{"public.example.", 0, false},
		{"a.home.ts.net.", 0, false},
		{"a.nested.home.ts.net.", 0, false},
		{"a.work.ts.net.", 1, false},
		{"a.shared.example.", 0, false},
		{"a.app.example.", 0, true},
		{"override.app.example.", 0, false},
		{"nested.override.app.example.", 0, true},
		{"a.unique.app.example.", 2, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := networkDNSOwner(dnsname.FQDN(tt.name), p)
			if got != tt.want || errors.Is(err, ErrAmbiguousTailnet) != tt.ambiguous {
				t.Fatalf("owner = %d, %v; want %d, ambiguous=%v", got, err, tt.want, tt.ambiguous)
			}
		})
	}
}

func TestNetworkRejectsPublicSuffixMagicDNS(t *testing.T) {
	primary := networkPolicy{magic: "home.ts.net.", routes: []dnsname.FQDN{"home.ts.net.", "ts.net."}}
	for _, suffix := range []string{"ts.net", "com", "co.uk"} {
		t.Run(suffix, func(t *testing.T) {
			nm := &netmap.NetworkMap{SelfNode: (&tailcfg.Node{Name: "host." + suffix + "."}).View(), DNS: tailcfg.DNSConfig{Proxied: true}}
			secondary := secondaryDNSPolicy(networkPolicyFromNetmap(nm))
			if secondary.magic != "" {
				t.Fatal("public-suffix MagicDNS survived route filtering", secondary.magic)
			}
			for _, name := range []dnsname.FQDN{"peer.other-tailnet.ts.net.", "service.other-tailnet.ts.net."} {
				if owner, err := networkDNSOwner(name, []networkPolicy{primary, secondary}); err != nil || owner != 0 {
					t.Fatalf("hostile suffix captured %s: owner=%d error=%v", name, owner, err)
				}
			}
		})
	}
}

func TestNetworkPolicyUsesAdvertisedConfiguration(t *testing.T) {
	nm := &netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{Name: "client.work.ts.net."}).View(),
		DNS: tailcfg.DNSConfig{
			Proxied: true,
			Domains: []string{"corp.example"},
			Routes:  map[string][]*dnstype.Resolver{".": {{Addr: "192.0.2.53"}}, "App.Example": {{Addr: "100.64.1.2"}}},
		},
	}
	p := networkPolicyFromNetmap(nm)
	if want := []dnsname.FQDN{"corp.example.", "work.ts.net."}; !slices.Equal(p.search, want) {
		t.Fatalf("search suffixes: got %v, want %v", p.search, want)
	}
	if got, err := networkDNSOwner("x.corp.example.", []networkPolicy{{}, secondaryDNSPolicy(p)}); got != 0 || err != nil {
		t.Fatal("secondary search suffix claimed a zone", got, err)
	}
	if got, err := networkDNSOwner("x.corp.example.", []networkPolicy{p, {routes: []dnsname.FQDN{"corp.example."}}}); got != 1 || err != nil {
		t.Fatal("primary search suffix masked an explicit secondary split route", got, err)
	}
	if got, err := networkDNSOwner("peer.work.ts.net.", []networkPolicy{{}, secondaryDNSPolicy(p)}); got != 1 || err != nil {
		t.Fatal("secondary lost MagicDNS ownership", got, err)
	}
	for _, reverse := range []dnsname.FQDN{"1.0.64.100.in-addr.arpa.", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa."} {
		if owner, err := networkDNSOwner(reverse, []networkPolicy{{}, p}); err != nil || owner != 1 {
			t.Fatalf("native reverse scope lost: %s: %d, %v", reverse, owner, err)
		}
	}
	for _, d := range p.routes {
		if d == "." {
			t.Fatal("secondary default DNS took ownership")
		}
	}
	if got, err := networkDNSOwner("x.app.example.", []networkPolicy{{}, p}); err != nil || got != 1 {
		t.Fatal(got, err)
	}
}

func TestNetworkConstructorValidation(t *testing.T) {
	if _, err := NewNetwork(nil); err == nil {
		t.Fatal("nil primary accepted")
	}
	s := new(Server)
	if _, err := NewNetwork(s, s); err == nil {
		t.Fatal("duplicate server accepted")
	}
}

func TestNetworkDNSPreferences(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, homeControl := startControl(t)
	workURL, workControl := startControl(t)
	var homeQueries, workQueries atomic.Int32
	homeDNS := networkDNSFixture(t, &homeQueries, netip.MustParseAddr("192.0.2.1"))
	workDNS := networkDNSFixture(t, &workQueries, netip.MustParseAddr("192.0.2.2"))
	homeControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: homeDNS}}})
	workControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Routes: map[string][]*dnstype.Resolver{"app.example": {{Addr: workDNS}}}})
	home, _, _ := startServer(t, ctx, homeURL, "home")
	work, _, _ := startServer(t, ctx, workURL, "work")
	n, err := NewNetwork(home, work)
	if err != nil {
		t.Fatal(err)
	}
	for _, accepted := range []bool{false, true, false} {
		if _, err := work.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{CorpDNS: accepted}, CorpDNSSet: true}); err != nil {
			t.Fatal(err)
		}
		wantOwner := 0
		if accepted {
			wantOwner = 1
		}
		owner, err := n.dnsOwner("service.app.example.", dnsmessage.TypeA)
		if err != nil || owner != wantOwner {
			t.Fatalf("accept-dns=%v: owner=%d, err=%v", accepted, owner, err)
		}
		if !accepted {
			before := workQueries.Load()
			ips, err := n.LookupIP(ctx, "ip4", "service.app.example.")
			if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.1") || workQueries.Load() != before {
				t.Fatalf("disabled secondary DNS still participated: %v, %v", ips, err)
			}
		}
	}
	if _, err := home.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: false}, WantRunningSet: true}); err != nil {
		t.Fatal(err)
	}
	if n.members[0].snapshot().WantRunning {
		t.Fatal("ownership snapshot missed stopped preference")
	}
	if !n.policies()[0].defaultRoute {
		t.Fatal("userspace API lost retained primary authority")
	}
}

func serveNetworkIdentity(t *testing.T, s *Server, identity string) {
	t.Helper()
	ln, err := s.Listen("tcp", ":8080")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, identity)
			_ = c.Close()
		}
	}()
	ip4, ip6 := s.TailscaleIPs()
	for _, ip := range []netip.Addr{ip4, ip6} {
		if !ip.IsValid() {
			continue
		}
		pc, err := s.ListenPacket("udp", net.JoinHostPort(ip.String(), "8080"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			buf := make([]byte, 64)
			for {
				_, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo([]byte(identity), from)
			}
		}()
	}

}

func readNetworkIdentity(ctx context.Context, n interface {
	Dial(context.Context, string, string) (net.Conn, error)
}, network, address, want string) error {
	c, err := n.Dial(ctx, network, address)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	var b []byte
	if strings.HasPrefix(network, "udp") {
		if _, err := c.Write([]byte("identity")); err != nil {
			return err
		}
		buf := make([]byte, 64)
		n, readErr := c.Read(buf)
		b, err = buf[:n], readErr
	} else {
		b, err = io.ReadAll(c)
	}
	if err != nil {
		return err
	}
	if string(b) != want {
		return fmt.Errorf("%s reached %q, want %q", address, b, want)
	}
	return nil
}

// This exercises four real WireGuard engines, two separate control servers,
// native MagicDNS, and independent tailnets with deliberately overlapping IPs.
// No host TUN, system resolver, real credentials or external control is used.
func TestNetworkIndependentTailnets(t *testing.T) {
	tstest.ResourceCheck(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	primaryURL, primaryControl := startControl(t)
	primaryControl.MagicDNSDomain = "home.ts.net"
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	caps := tailcfg.NodeCapMap{nodecap.MagicDNSPeerAAAA: {}}
	workControl.DefaultNodeCapabilities = &caps
	primaryPeer, primaryIP, _ := startServer(t, ctx, primaryURL, "peer")
	primary, _, _ := startServer(t, ctx, primaryURL, "client")
	workPeer, workIP, _ := startServer(t, ctx, workURL, "peer")
	work, _, _ := startServer(t, ctx, workURL, "client")
	if primaryIP != workIP {
		t.Fatalf("fixture must exercise IP overlap: home %s, work %s", primaryIP, workIP)
	}
	if primary.lb.NodeKey() == work.lb.NodeKey() {
		t.Fatal("independent identities share a node key")
	}
	serveNetworkIdentity(t, primaryPeer, "home")
	serveNetworkIdentity(t, workPeer, "work")
	n, err := NewNetwork(primary, work)
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]string{
		"peer.home.ts.net:8080": "home",
		"peer.work.ts.net:8080": "work",
		"peer:8080":             "home", // search order remains deterministic
	} {
		if err := tstest.WaitFor(10*time.Second, func() error { return readNetworkIdentity(ctx, n, "tcp", address, want) }); err != nil {
			t.Fatal(err)
		}
	}
	literal := net.JoinHostPort(primaryIP.String(), "8080")
	if route := n.IPRoute(primaryIP); len(route.Candidates) != 2 || route.Selected.Member != 0 {
		t.Fatal("overlap not reported with primary preference", route)
	}
	if len(n.Overlaps()) == 0 {
		t.Fatal("potential overlaps not flagged")
	}
	if err := readNetworkIdentity(ctx, n, "tcp4", literal, "home"); err != nil {
		t.Fatal(err)
	}
	if err := n.SetPreferredServer(work); err != nil {
		t.Fatal(err)
	}
	if err := readNetworkIdentity(ctx, n, "tcp4", literal, "work"); err != nil {
		t.Fatal(err)
	}
	if err := readNetworkIdentity(ctx, n, "tcp4", "peer.home.ts.net:8080", "home"); err != nil {
		t.Fatal("preference redirected named connection", err)
	}
	bs, err := n.QueryDNS(ctx, "peer.work.ts.net.", dnsmessage.TypeAAAA)
	if err != nil {
		t.Fatal(err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(bs); err != nil || len(reply.Answers) == 0 {
		t.Fatalf("work AAAA: %+v, %v", reply, err)
	}
	if err := readNetworkIdentity(ctx, n, "tcp6", "peer.work.ts.net:8080", "work"); err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"udp4", "udp6"} {
		if err := readNetworkIdentity(ctx, n, network, "peer.work.ts.net:8080", "work"); err != nil {
			t.Fatal(err)
		}
	}
	workControl.AddDNSRecords(tailcfg.DNSRecord{Name: "workonly.work.ts.net", Type: "A", Value: workIP.String()})
	if err := tstest.WaitFor(5*time.Second, func() error { return readNetworkIdentity(ctx, n, "tcp4", "workonly:8080", "work") }); err != nil {
		t.Fatal(err)
	}
	// Work stops without changing the primary's connection or DNS ownership.
	if _, err := work.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: false}, WantRunningSet: true}); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		if work.lb.State() != ipn.Stopped {
			return fmt.Errorf("work state = %v", work.lb.State())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Dial(ctx, "tcp4", literal); err == nil {
		t.Fatal("offline preferred network fell back to another identity")
	}
	if _, err := n.QueryDNS(ctx, "peer.work.ts.net.", dnsmessage.TypeA); err == nil {
		t.Fatal("stopped work query escaped to another identity")
	}
	if err := readNetworkIdentity(ctx, n, "tcp", "peer.home.ts.net:8080", "home"); err != nil {
		t.Fatal(err)
	}
}

func TestNetworkPrimaryFilteringAndWorkSplitDNS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	primaryURL, primaryControl := startControl(t)
	primaryControl.MagicDNSDomain = "home.ts.net"
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	var primaryQueries, workQueries atomic.Int32
	primaryDNS := networkDNSFixture(t, &primaryQueries, netip.MustParseAddr("192.0.2.1"))
	workDNS := networkDNSFixture(t, &workQueries, netip.MustParseAddr("192.0.2.2"))
	primaryControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Resolvers: []*dnstype.Resolver{{Addr: primaryDNS}}})
	workControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true,
		Resolvers: []*dnstype.Resolver{{Addr: workDNS}},
		Routes:    map[string][]*dnstype.Resolver{"apps.example": {{Addr: workDNS}}},
	})
	primary, _, _ := startServer(t, ctx, primaryURL, "client")
	var escapedDials atomic.Int32
	work := &Server{Dir: t.TempDir(), Store: new(mem.Store), ControlURL: workURL, Hostname: "client", Ephemeral: true,
		SystemDial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if strings.HasSuffix(address, ":8080") {
				escapedDials.Add(1)
				return nil, errors.New("secondary application dial escaped onto host")
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	}
	t.Cleanup(func() { work.Close() })
	if _, err := work.Up(ctx); err != nil {
		t.Fatal(err)
	}
	waitForHomeDERPConnected(t, ctx, work)
	n, err := NewNetwork(primary, work)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{"public.example.": "192.0.2.1", "svc.apps.example.": "192.0.2.2"} {
		ips, err := n.LookupIP(ctx, "ip4", host)
		if err != nil || len(ips) != 1 || ips[0].String() != want {
			t.Fatalf("%s: %v, %v", host, ips, err)
		}
	}
	pBefore, wBefore := primaryQueries.Load(), workQueries.Load()
	if _, err := n.LookupIP(ctx, "ip4", "blocked.example."); err == nil {
		t.Fatal("filtered NXDOMAIN lost")
	}
	if primaryQueries.Load() <= pBefore || workQueries.Load() != wBefore {
		t.Fatal("primary filtering retried through work DNS")
	}
	pBefore = primaryQueries.Load()
	for _, name := range []string{"broken.apps.example.", "refused.apps.example."} {
		if _, err := n.LookupIP(ctx, "ip4", name); err == nil {
			t.Fatal("work failure lost", name)
		}
	}
	if primaryQueries.Load() != pBefore {
		t.Fatal("work failure retried through primary DNS")
	}
	// A work DNS answer alone cannot authorize dialing the same address directly
	// on the host network. This also covers missing app-connector routes.
	short, stop := context.WithTimeout(ctx, 50*time.Millisecond)
	defer stop()
	if _, err := n.Dial(short, "tcp4", "svc.apps.example:8080"); err == nil || !strings.Contains(err.Error(), "no accepted tailnet route") {
		t.Fatalf("unrouted secondary address escaped: %v", err)
	}
	if escapedDials.Load() != 0 {
		t.Fatal("secondary dial used host networking")
	}
	// A later control-plane DNS update must invalidate the cached ownership.
	workControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true,
		Routes: map[string][]*dnstype.Resolver{"new-apps.example": {{Addr: workDNS}}},
	})
	if err := tstest.WaitFor(5*time.Second, func() error {
		ips, err := n.LookupIP(ctx, "ip4", "svc.new-apps.example.")
		if err != nil {
			return err
		}
		if len(ips) != 1 || ips[0].String() != "192.0.2.2" {
			return fmt.Errorf("new work policy returned %v", ips)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The removed suffix has returned to ordinary primary DNS ownership.
	ips, err := n.LookupIP(ctx, "ip4", "svc.apps.example.")
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" {
		t.Fatal("withdrawn DNS route retained", ips, err)
	}

}

func networkDNSFixture(t *testing.T, count *atomic.Int32, answer netip.Addr) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(b[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			count.Add(1)
			r := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true}, Questions: q.Questions}
			switch q.Questions[0].Name.String() {
			case "blocked.example.", "unique.home.ts.net.", "unique.":
				r.RCode = dnsmessage.RCodeNameError
			case "broken.apps.example.":
				r.RCode = dnsmessage.RCodeServerFailure
			case "refused.apps.example.":
				r.RCode = dnsmessage.RCodeRefused
			default:
				if q.Questions[0].Type == dnsmessage.TypeA {
					r.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: answer.As4()}}}
				}
			}
			out, err := r.Pack()
			if err == nil {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestNetworkReverseNames(t *testing.T) {
	for _, tt := range []struct{ name, ip string }{
		{"4.3.2.1.in-addr.arpa.", "1.2.3.4"},
		{"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", "2001:db8::1"},
		{"1.2.3.in-addr.arpa.", ""}, {"1.2.3.256.in-addr.arpa.", ""},
		{"01.2.3.4.in-addr.arpa.", ""}, {"x.2.3.4.in-addr.arpa.", ""},
		{"_dns-sd._udp.0.64.100.in-addr.arpa.", ""},
		{"1..0.ip6.arpa.", ""},
		{"g.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", ""},
	} {
		got := networkReverseIP(dnsname.FQDN(tt.name))
		if tt.ip == "" {
			if got.IsValid() {
				t.Errorf("%q parsed as %v", tt.name, got)
			}
		} else if got.String() != tt.ip {
			t.Errorf("%q = %v, want %s", tt.name, got, tt.ip)
		}
	}
}

func reverseName(t *testing.T, ip netip.Addr) string {
	t.Helper()
	result, err := dns.ReverseAddr(ip.String())
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestNetworkReverseDNSOwnership(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, homeControl := startControl(t)
	homeControl.MagicDNSDomain = "home.ts.net"
	homeControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true})
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	workControl.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true})
	primary, _, _ := startServer(t, ctx, homeURL, "client")
	_, homeIP, _ := startServer(t, ctx, homeURL, "peer")
	work, _, _ := startServer(t, ctx, workURL, "client")
	_, workIP, _ := startServer(t, ctx, workURL, "peer")
	unique, uniqueIP, _ := startServer(t, ctx, workURL, "unique")
	if homeIP != workIP {
		t.Fatal("fixture must overlap")
	}
	n, err := NewNetwork(primary, work)
	if err != nil {
		t.Fatal(err)
	}
	check := func(ip netip.Addr, want string) {
		t.Helper()
		if err := tstest.WaitFor(5*time.Second, func() error {
			bs, err := n.QueryDNS(ctx, reverseName(t, ip), dnsmessage.TypePTR)
			if err != nil {
				return err
			}
			var reply dnsmessage.Message
			if err := reply.Unpack(bs); err != nil {
				return err
			}
			for _, rr := range reply.Answers {
				if ptr, ok := rr.Body.(*dnsmessage.PTRResource); ok && ptr.PTR.String() == want {
					return nil
				}
			}
			return fmt.Errorf("PTR %s: got %+v, want %s", ip, reply, want)
		}); err != nil {
			t.Fatal(err)
		}
	}
	check(homeIP, "peer.home.ts.net.")
	check(uniqueIP, "unique.work.ts.net.")
	_, unique6 := unique.TailscaleIPs()
	check(unique6, "unique.work.ts.net.")
	if err := n.SetPreferredServer(work); err != nil {
		t.Fatal(err)
	}
	check(workIP, "peer.work.ts.net.")
	// Snapshot ownership before stopping; reverse queries must not leak to home.
	_ = n.Overlaps()
	if _, err := work.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: false}, WantRunningSet: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := n.QueryDNS(ctx, reverseName(t, workIP), dnsmessage.TypePTR); err == nil {
		t.Fatal("offline reverse lookup changed identity")
	}
}

func TestNetworkLateRouteRetainsOfflineOwnership(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, homeControl := startControl(t)
	homeControl.MagicDNSDomain = "home.ts.net"
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	primary, _, _ := startServer(t, ctx, homeURL, "client")
	work, _, _ := startServer(t, ctx, workURL, "client")
	n, err := NewNetwork(primary, work)
	if err != nil {
		t.Fatal(err)
	}
	if err = n.SetPreferredServer(work); err != nil {
		t.Fatal(err)
	}
	_, homeIP, _ := startServer(t, ctx, homeURL, "late-peer")
	_, workIP, _ := startServer(t, ctx, workURL, "late-peer")
	if homeIP != workIP {
		t.Fatal("fixture did not overlap")
	}
	if err = tstest.WaitFor(5*time.Second, func() error {
		r := n.IPRoute(workIP)
		if len(r.Candidates) != 2 || r.Selected.Member != 1 {
			return fmt.Errorf("not ready: %+v", r)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = work.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: false}, WantRunningSet: true}); err != nil {
		t.Fatal(err)
	}
	if err = tstest.WaitFor(5*time.Second, func() error {
		if work.lb.State() != ipn.Stopped {
			return errors.New("not stopped")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r := n.IPRoute(workIP)
	if r.Selected.Member != 1 || r.Selected.Running {
		t.Fatalf("offline ownership changed identity: %+v", r)
	}
}

func TestNetworkPrimaryDNSAuthority(t *testing.T) {
	primary := networkPolicy{routes: []dnsname.FQDN{"corp.example."}, hosts: []dnsname.FQDN{"primary.example."}}
	secondary := secondaryDNSPolicy(networkPolicy{routes: []dnsname.FQDN{"db.corp.example.", "com.", "work.example."}, hosts: []dnsname.FQDN{"pypi.org.", "own.work.example."}})
	for name, want := range map[dnsname.FQDN]int{"db.corp.example.": 0, "github.com.": 0, "pypi.org.": 0, "own.work.example.": 1, "primary.example.": 0} {
		got, err := networkDNSOwner(name, []networkPolicy{primary, secondary})
		if err != nil || got != want {
			t.Fatalf("DNS owner %s=%d,%v want %d", name, got, err, want)
		}
	}
}

func TestNetworkAttachedMagicDNSUnderPrimaryUmbrella(t *testing.T) {
	primary := networkPolicy{magic: "home.ts.net.", routes: []dnsname.FQDN{"home.ts.net.", "ts.net.", "private.example."}}
	work := networkPolicy{magic: "work.ts.net.", routes: []dnsname.FQDN{"work.ts.net.", "nested.home.ts.net.", "nested.private.example."}}
	for name, want := range map[dnsname.FQDN]int{"agent.work.ts.net.": 1, "agent.home.ts.net.": 0, "agent.nested.home.ts.net.": 0, "app.nested.private.example.": 0, "unknown.ts.net.": 0} {
		got, err := networkDNSOwner(name, []networkPolicy{primary, work})
		if err != nil || got != want {
			t.Fatalf("owner %s = %d,%v want %d", name, got, err, want)
		}
	}
	if primaryDNSAuthority(primary, "agent.work.ts.net.") {
		t.Fatal("umbrella must not bypass pending-owner guards")
	}
}

func TestNetworkPrimaryUmbrellaProtectsOtherNames(t *testing.T) {
	primary := networkPolicy{magic: "home.ts.net.", routes: []dnsname.FQDN{"ts.net.", "blocked.work.ts.net."}, hosts: []dnsname.FQDN{"pinned.work.ts.net."}}
	work := networkPolicy{magic: "work.ts.net.", routes: []dnsname.FQDN{"work.ts.net.", "other.ts.net."}, hosts: []dnsname.FQDN{"extra.other.ts.net."}}
	for name, want := range map[dnsname.FQDN]int{"peer.work.ts.net.": 1, "pinned.work.ts.net.": 0, "peer.blocked.work.ts.net.": 0, "peer.other.ts.net.": 0, "extra.other.ts.net.": 0, "unknown.ts.net.": 0} {
		got, err := networkDNSOwner(name, []networkPolicy{primary, work})
		if err != nil || got != want {
			t.Fatalf("owner %s = %d,%v want %d", name, got, err, want)
		}
	}
	if _, err := networkDNSOwner("peer.work.ts.net.", []networkPolicy{primary, work, work}); err != ErrAmbiguousTailnet {
		t.Fatalf("duplicate MagicDNS ownership: %v", err)
	}
}

func TestNetworkPrimaryUmbrellaUsesSpecificAttachedMagicDNS(t *testing.T) {
	p := networkPolicy{routes: []dnsname.FQDN{"ts.net."}}
	work := networkPolicy{magic: "work.ts.net."}
	nested := networkPolicy{magic: "nested.work.ts.net."}
	got, err := networkDNSOwner("peer.nested.work.ts.net.", []networkPolicy{p, work, work, nested})
	if err != nil || got != 3 {
		t.Fatalf("specific attached MagicDNS owner: %d, %v", got, err)
	}
}
