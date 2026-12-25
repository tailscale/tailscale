// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/net/dns"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/netmap"
)

func TestHostNetworkSystemDNSOwnershipChange(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("requires isolated host test wrapper")
	}
	for _, change := range []string{"unchanged", "secondary-zone", "primary-default", "primary-zone", "primary-record"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			entered, release := make(chan struct{}), make(chan struct{})
			defer close(release)
			dialer := new(tsdial.Dialer)
			defer dialer.Close()
			dialer.SetSystemDialer(func(context.Context, string, string) (net.Conn, error) {
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					server.SetDeadline(time.Now().Add(5 * time.Second))
					buf := make([]byte, 4096)
					size, err := server.Read(buf)
					if err != nil {
						return
					}
					var q dnsmessage.Message
					if q.Unpack(buf[:size]) != nil || len(q.Questions) != 1 {
						return
					}
					close(entered)
					select {
					case <-release:
					case <-ctx.Done():
						return
					}
					q.Response = true
					q.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}, Body: &dnsmessage.TXTResource{TXT: []string{"old-system-answer"}}}}
					wire, err := q.Pack()
					if err == nil {
						server.Write(wire)
					}
				}()
				return client, nil
			})
			primary := &Server{sys: new(tsd.System), dialer: dialer}
			var home, work atomic.Pointer[ipnlocal.NetworkSnapshot]
			home.Store(&ipnlocal.NetworkSnapshot{DNSAccepted: true, WantRunning: true})
			work.Store(&ipnlocal.NetworkSnapshot{DNSAccepted: true, WantRunning: true})
			n := &Network{members: []*networkMember{{server: primary, snapshot: home.Load}, {server: new(Server), snapshot: work.Load}}}
			n.preferred.Store(primary)
			h := &hostNetwork{primary: primary}
			h.network.store(n)
			h.transportDNS.Store(&hostTransportDNSConfig{base: dns.OSConfig{Nameservers: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}})
			q := dnsmessage.Message{Header: dnsmessage.Header{ID: 123}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("service.private.example."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}}}
			wire, err := q.Pack()
			if err != nil {
				t.Fatal(err)
			}
			type result struct {
				wire []byte
				err  error
			}
			done := make(chan result, 1)
			go func() { reply, err := h.dnsQuery(ctx, wire, "udp"); done <- result{reply, err} }()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("query did not reach system DNS")
			}
			config := tailcfg.DNSConfig{}
			target := &home
			switch change {
			case "secondary-zone":
				target = &work
				config.Routes = map[string][]*dnstype.Resolver{"private.example": nil}
			case "primary-default":
				config.Resolvers = []*dnstype.Resolver{{Addr: "192.0.2.54"}}
			case "primary-zone":
				config.Routes = map[string][]*dnstype.Resolver{"private.example": nil}
			case "primary-record":
				config.ExtraRecords = []tailcfg.DNSRecord{{Name: "service.private.example", Type: "TXT", Value: "new-private-answer"}}
			}
			if change != "unchanged" {
				target.Store(&ipnlocal.NetworkSnapshot{DNSAccepted: true, WantRunning: true, NetMap: &netmap.NetworkMap{DNS: config}})
			}
			release <- struct{}{}
			select {
			case got := <-done:
				if change != "unchanged" {
					if !errors.Is(got.err, errHostDNSOwnershipChanged) || len(got.wire) != 0 {
						t.Fatalf("stale system answer accepted: %v", got.err)
					}
					return
				}
				var answer dnsmessage.Message
				if got.err != nil || answer.Unpack(got.wire) != nil || len(answer.Answers) != 1 {
					t.Fatal("unchanged system DNS failed", got.err)
				}
				if rr, ok := answer.Answers[0].Body.(*dnsmessage.TXTResource); !ok || len(rr.TXT) != 1 || rr.TXT[0] != "old-system-answer" {
					t.Fatal("system DNS positive control returned an unrelated answer")
				}
			case <-ctx.Done():
				t.Fatal("query did not complete after releasing its reply")
			}
		})
	}
}

func TestHostDNSControlBootstrapSelection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	url, _ := startControl(t)
	primary, _, _ := startServer(t, ctx, url, "bootstrap-selection")
	if _, err := primary.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{ControlURL: "https://bootstrap.example"}, ControlURLSet: true}); err != nil {
		t.Fatal(err)
	}
	n, err := NewNetwork(primary)
	if err != nil {
		t.Fatal(err)
	}
	n.pending = []networkPendingClaim{{id: "missing", unknown: true}}
	h := &hostNetwork{primary: primary}
	selection, err := h.selectDNS(n, "bootstrap.example.", dnsmessage.TypeA)
	if err != nil || !selection.system || !selection.bootstrap {
		t.Fatal("explicit control bootstrap was not permitted", selection, err)
	}
	if err := h.validateDNSSelection(n, "bootstrap.example.", dnsmessage.TypeA, selection); err != nil {
		t.Fatal("unchanged explicit bootstrap was rejected", err)
	}
	if _, err := h.selectDNS(n, "unrelated.example.", dnsmessage.TypeA); !errors.Is(err, errUnknownDNSOwner) {
		t.Fatal("bootstrap exception escaped to an unrelated name", err)
	}
}

func TestHostDNSSelectionUsesOnePolicyView(t *testing.T) {
	zone := tailcfg.DNSConfig{Routes: map[string][]*dnstype.Resolver{"private.example": nil}}
	before := &ipnlocal.NetworkSnapshot{DNSAccepted: true, WantRunning: true, NetMap: &netmap.NetworkMap{DNS: zone}}
	after := &ipnlocal.NetworkSnapshot{DNSAccepted: true, WantRunning: true, NetMap: &netmap.NetworkMap{}}
	var reads atomic.Int32
	primary := &Server{sys: new(tsd.System)}
	n := &Network{members: []*networkMember{
		{server: primary, snapshot: func() *ipnlocal.NetworkSnapshot {
			if reads.Add(1) == 1 {
				return before
			}
			return after
		}},
		{server: new(Server), snapshot: func() *ipnlocal.NetworkSnapshot { return before }},
	}}
	h := &hostNetwork{primary: primary}
	first, err := h.selectDNS(n, "service.private.example.", dnsmessage.TypeTXT)
	if err != nil || first.owner != 0 || first.system {
		t.Fatal("primary ownership was combined with a newer system-DNS permission", first, err)
	}
	next, err := h.selectDNS(n, "service.private.example.", dnsmessage.TypeTXT)
	if err != nil || next.owner != 1 || next.system {
		t.Fatal("new policy did not select the secondary", next, err)
	}
}
