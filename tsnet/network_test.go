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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/netmap"
	"tailscale.com/util/dnsname"
)

func TestNetworkDNSOwnership(t *testing.T) {
	p := []networkPolicy{
		{magic: "home.ts.net.", routes: []dnsname.FQDN{"home.ts.net.", "ts.net.", "home.example.", "shared.example."}, hosts: []dnsname.FQDN{"override.app.example."}},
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
	if len(p.routes) != 2 || len(p.search) != 2 {
		t.Fatalf("policy = %+v", p)
	}
	if got, err := networkDNSOwner("x.corp.example.", []networkPolicy{{}, p}); got != 0 || err != nil {
		t.Fatal("search domain claimed a DNS suffix", got, err)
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
			case "blocked.example.":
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

func TestNetworkOverlapWithPartiallyPreferredPrefix(t *testing.T) {
	shared := netip.MustParsePrefix("192.0.2.0/24")
	nested := netip.MustParsePrefix("192.0.2.0/25")
	n := &Network{members: []*networkMember{
		{id: "A", routes: []netip.Prefix{shared}},
		{id: "B", routes: []netip.Prefix{shared}},
		{id: "C", routes: []netip.Prefix{nested}},
	}}
	n.preferred.Store(n.members[2])
	overlaps := n.Overlaps()
	if len(overlaps) != 3 {
		t.Fatalf("overlaps = %+v", overlaps)
	}
	first := overlaps[0]
	if first.Profiles != [2]ipn.ProfileID{"A", "B"} || first.Prefix != shared || first.Selected != "" {
		t.Fatalf("partial winner reported for entire overlap: %+v", first)
	}
	for _, overlap := range overlaps[1:] {
		if overlap.Prefix != nested || overlap.Selected != "C" {
			t.Fatalf("missing stable selection for complete overlap: %+v", overlap)
		}
	}
}
