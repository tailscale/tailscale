// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"go4.org/mem"
	"go4.org/netipx"
	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/net/dns"
	"tailscale.com/net/dns/resolver"
	"tailscale.com/net/netmon"
	"tailscale.com/net/routecheck"
	"tailscale.com/net/tsdial"
	"tailscale.com/net/tstun"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/tsd"
	"tailscale.com/tstest"
	"tailscale.com/types/appctype"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/opt"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/must"
	"tailscale.com/util/set"
)

func mustIPSetFromPrefix(s string) *netipx.IPSet {
	b := &netipx.IPSetBuilder{}
	b.AddPrefix(netip.MustParsePrefix(s))
	set, err := b.IPSet()
	if err != nil {
		panic(err)
	}
	return set
}

func mustValidDstToken(t *testing.T, c *connector, app string, dst netip.Addr) string {
	return base64.StdEncoding.EncodeToString(mustMint(t, c, app, dst))
}

func withValidDstToken(t *testing.T, c *connector, tipr TransitIPRequest) TransitIPRequest {
	tipr.Token = mustValidDstToken(t, c, tipr.App, tipr.DestinationIP)
	return tipr
}

// TestHandleConnectorTransitIPRequest tests that if sent a
// request with a transit addr and a destination addr we store that mapping
// and can retrieve it.
func TestHandleConnectorTransitIPRequest(t *testing.T) {
	const appName = "TestApp"
	const invalidAppName = "InvalidApp"

	type v4OrV6 int
	const (
		v4 v4OrV6 = 1
		v6 v4OrV6 = 2
	)

	ipGenerator := func(name string, first4, first6 netip.Addr) func(ver v4OrV6, idx int) netip.Addr {
		if !first4.Is4() {
			panic("first4 is not ipv4")
		}
		if !first6.Is6() {
			panic("first6 is not ipv6")
		}

		// We don't want to deal with carries
		maxAddrs := math.MaxUint8 - int(max(first4.As4()[3], first6.As16()[15]))

		return func(ver v4OrV6, idx int) netip.Addr {
			if idx < 0 || idx > maxAddrs {
				panic(fmt.Sprintf("%s out of range", name))
			}

			switch ver {
			case v4:
				addr := first4.As4()
				addr[3] += byte(idx)
				return netip.AddrFrom4(addr)
			case v6:
				addr := first6.As16()
				addr[15] += byte(idx)
				return netip.AddrFrom16(addr)
			}
			panic("unknown address type")
		}
	}

	// Peer IPs:
	// v4 100.101.101.100 - 100.101.101.255
	// v6 fd7a:115c:a1e0::0100 - fd7a:115c:a1e0::01ff
	pip := ipGenerator("pip", netip.MustParseAddr("100.101.101.100"), netip.MustParseAddr("fd7a:115c:a1e0::0100"))

	// Transit IPs, from the pools configured on the connector below.
	// v4 169.254.0.0 - 169.254.0.255
	// v6 fe80:: - fe80::ff
	tip := ipGenerator("tip", netip.MustParseAddr("169.254.0.0"), netip.MustParseAddr("fe80::"))

	// Transit IPs from outside of the configured pools.
	tipV4Outside := netip.MustParseAddr("192.0.2.1")
	tipV6Outside := netip.MustParseAddr("2001:db8::1")

	// tip(v4, 1) written in its IPv4-in-IPv6 form; the same address as tip(v4, 1).
	tipV4_1In6 := netip.MustParseAddr("::ffff:169.254.0.1")

	// Destination IPs. These have to be globally routable: conn25 rejects
	// private destinations.
	// v4 203.0.113.0 - 203.0.113.255
	// v6 2001:db8:dd:: - 2001:db8:dd::ff
	dip := ipGenerator("dip", netip.MustParseAddr("203.0.113.0"), netip.MustParseAddr("2001:db8:dd::"))

	// Peer nodes
	peerV4V6 := (&tailcfg.Node{
		ID:        tailcfg.NodeID(1),
		Addresses: []netip.Prefix{netip.PrefixFrom(pip(v4, 1), 32), netip.PrefixFrom(pip(v6, 1), 128)},
	}).View()

	peerV4Only := (&tailcfg.Node{
		ID:        tailcfg.NodeID(2),
		Addresses: []netip.Prefix{netip.PrefixFrom(pip(v4, 2), 32)},
	}).View()

	peerV6Only := (&tailcfg.Node{
		ID:        tailcfg.NodeID(3),
		Addresses: []netip.Prefix{netip.PrefixFrom(pip(v6, 3), 128)},
	}).View()

	tests := []struct {
		name           string
		ctipReqPeers   []tailcfg.NodeView          // One entry per request and the other
		ctipReqs       []ConnectorTransitIPRequest // arrays in this struct must have the same
		missingPeerCap bool
		wants          []ConnectorTransitIPResponse // cardinality
		// For checking lookups:
		//	The outer array needs to correspond to the number of requests,
		//	can be nil if no lookups need to be done after the request is processed.
		//
		//	The middle array is the set of lookups for the corresponding request.
		//
		//	The inner array is a tuple of (PeerIP, TransitIP, ExpectedDestinationIP)
		wantLookups [][][]netip.Addr
	}{
		// Single peer, single request with success ipV4
		{
			name:         "one-peer-one-req-ipv4",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: appName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tip(v4, 1), dip(v4, 1)}},
			},
		},
		// Single peer, single request with success ipV6
		{
			name:         "one-peer-one-req-ipv6",
			ctipReqPeers: []tailcfg.NodeView{peerV6Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v6, 1), DestinationIP: dip(v6, 1), App: appName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v6, 3), tip(v6, 1), dip(v6, 1)}},
			},
		},
		// Single peer, multi request with success, ipV4
		{
			name:         "one-peer-multi-req-ipv4",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only, peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: appName}}},
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 2), DestinationIP: dip(v4, 2), App: appName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}}},
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tip(v4, 1), dip(v4, 1)}},
				{{pip(v4, 2), tip(v4, 2), dip(v4, 2)}},
			},
		},
		// Single peer, multi request remap tip, ipV4
		{
			name:         "one-peer-remap-tip",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only, peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: appName}}},
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 2), App: appName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}}},
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tip(v4, 1), dip(v4, 1)}},
				{{pip(v4, 2), tip(v4, 1), dip(v4, 2)}},
			},
		},
		// Single peer, multi request with success, ipV4 and ipV6
		{
			name:         "one-peer-multi-req-ipv4-ipv6",
			ctipReqPeers: []tailcfg.NodeView{peerV4V6, peerV4V6},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: appName}}},
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v6, 1), DestinationIP: dip(v6, 1), App: appName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}}},
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 1), tip(v4, 1), dip(v4, 1)}},
				{{pip(v4, 1), tip(v4, 1), dip(v4, 1)}, {pip(v6, 1), tip(v6, 1), dip(v6, 1)}, {pip(v4, 1), tip(v6, 1), netip.Addr{}}},
			},
		},
		// Single peer, multi map with success, ipV4
		{
			name:         "one-peer-multi-map-ipv4",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{
					{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: appName},
					{TransitIP: tip(v4, 2), DestinationIP: dip(v4, 2), App: appName},
				}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}, {Code: OK, Message: ""}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tip(v4, 1), dip(v4, 1)}, {pip(v4, 2), tip(v4, 2), dip(v4, 2)}},
			},
		},
		// Single peer, error reuse same tip in one request, ensure all non-dup requests are processed
		{
			name:         "one-peer-multi-map-duplicate-tip",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{
					{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: appName},
					{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 2), App: appName},
					{TransitIP: tip(v4, 2), DestinationIP: dip(v4, 3), App: appName},
				}},
			},
			wants: []ConnectorTransitIPResponse{
				{
					TransitIPs: []TransitIPResponse{
						{Code: OK, Message: ""},
						{Code: DuplicateTransitIP, Message: dupeTransitIPMessage},
						{Code: OK, Message: ""},
					},
				},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tip(v4, 1), dip(v4, 1)}, {pip(v4, 2), tip(v4, 2), dip(v4, 3)}},
			},
		},
		// Multi peer, success reuse same tip in one request
		{
			name:         "multi-peer-duplicate-tip",
			ctipReqPeers: []tailcfg.NodeView{peerV4V6, peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: appName}}},
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 2), App: appName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}}},
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 1), tip(v4, 1), dip(v4, 1)}},
				{{pip(v4, 1), tip(v4, 1), dip(v4, 1)}, {pip(v4, 2), tip(v4, 1), dip(v4, 2)}},
			},
		},
		// Single peer, multi map, multiple tip to same dip
		{
			name:         "one-peer-multi-map-multi-tip-to-dip",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{
					{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: appName},
					{TransitIP: tip(v4, 2), DestinationIP: dip(v4, 1), App: appName},
				}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}, {Code: OK, Message: ""}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tip(v4, 1), dip(v4, 1)}, {pip(v4, 2), tip(v4, 2), dip(v4, 1)}},
			},
		},
		// Single peer, ipv4 tip, no ipv4 pip, but ipv6 tip works
		{
			name:         "one-peer-missing-ipv4-family",
			ctipReqPeers: []tailcfg.NodeView{peerV6Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{
					{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: appName},
					{TransitIP: tip(v6, 1), DestinationIP: dip(v6, 1), App: appName},
				}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{
					{Code: NoMatchingPeerIPFamily, Message: noMatchingPeerIPFamilyMessage},
					{Code: OK, Message: ""},
				}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v6, 3), tip(v4, 1), netip.Addr{}}, {pip(v6, 3), tip(v6, 1), dip(v6, 1)}},
			},
		},
		// Single peer, ipv6 tip, no ipv6 pip, but ipv4 tip works
		{
			name:         "one-peer-missing-ipv6-family",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{
					{TransitIP: tip(v6, 1), DestinationIP: dip(v6, 1), App: appName},
					{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: appName},
				}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{
					{Code: NoMatchingPeerIPFamily, Message: noMatchingPeerIPFamilyMessage},
					{Code: OK, Message: ""},
				}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tip(v6, 1), netip.Addr{}}, {pip(v4, 2), tip(v4, 1), dip(v4, 1)}},
			},
		},
		// Single peer, mismatched transit and destination ips
		{
			name:         "one-peer-mismatched-tip-dip",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v6, 1), App: appName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: AddrFamilyMismatch, Message: addrFamilyMismatchMessage}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tip(v4, 1), netip.Addr{}}},
			},
		},
		// Single peer, host-scoped destinations
		{
			name:         "one-peer-host-scoped-dip",
			ctipReqPeers: []tailcfg.NodeView{peerV4V6},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{
					{TransitIP: tip(v4, 1), DestinationIP: netip.MustParseAddr("127.0.0.123"), App: appName},
					{TransitIP: tip(v4, 2), DestinationIP: netip.MustParseAddr("169.254.255.255"), App: appName},
					{TransitIP: tip(v4, 3), DestinationIP: netip.MustParseAddr("224.0.0.1"), App: appName},
					{TransitIP: tip(v4, 4), DestinationIP: netip.IPv4Unspecified(), App: appName},
					{TransitIP: tip(v4, 5), DestinationIP: netip.MustParseAddr("255.255.255.255"), App: appName},
					{TransitIP: tip(v6, 1), DestinationIP: netip.MustParseAddr("::1"), App: appName},
					{TransitIP: tip(v6, 2), DestinationIP: netip.MustParseAddr("fe80::1"), App: appName},
					{TransitIP: tip(v6, 3), DestinationIP: netip.MustParseAddr("ff00::1"), App: appName},
					{TransitIP: tip(v6, 4), DestinationIP: netip.IPv6Unspecified(), App: appName},
				}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: slices.Repeat([]TransitIPResponse{{Code: DisallowedDestination, Message: disallowedDestinationMessage}}, 9)},
			},
			wantLookups: [][][]netip.Addr{
				{
					{pip(v4, 1), tip(v4, 1), netip.Addr{}},
					{pip(v4, 1), tip(v4, 2), netip.Addr{}},
					{pip(v4, 1), tip(v4, 3), netip.Addr{}},
					{pip(v4, 1), tip(v4, 4), netip.Addr{}},
					{pip(v4, 1), tip(v4, 5), netip.Addr{}},
					{pip(v6, 1), tip(v6, 1), netip.Addr{}},
					{pip(v6, 1), tip(v6, 2), netip.Addr{}},
					{pip(v6, 1), tip(v6, 3), netip.Addr{}},
					{pip(v6, 1), tip(v6, 4), netip.Addr{}},
				},
			},
		},
		// Single peer, private destinations
		{
			name:         "one-peer-private-dip",
			ctipReqPeers: []tailcfg.NodeView{peerV4V6},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{
					{TransitIP: tip(v4, 1), DestinationIP: netip.MustParseAddr("10.1.2.3"), App: appName},
					{TransitIP: tip(v4, 2), DestinationIP: netip.MustParseAddr("172.16.0.9"), App: appName},
					{TransitIP: tip(v4, 3), DestinationIP: netip.MustParseAddr("172.31.255.254"), App: appName},
					{TransitIP: tip(v4, 4), DestinationIP: netip.MustParseAddr("192.168.1.1"), App: appName},
					{TransitIP: tip(v6, 1), DestinationIP: netip.MustParseAddr("fc00::1"), App: appName},
					{TransitIP: tip(v6, 2), DestinationIP: netip.MustParseAddr("fd12:3456:789a::1"), App: appName},
				}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: slices.Repeat([]TransitIPResponse{{Code: DisallowedDestination, Message: disallowedDestinationMessage}}, 6)},
			},
			wantLookups: [][][]netip.Addr{
				{
					{pip(v4, 1), tip(v4, 1), netip.Addr{}},
					{pip(v4, 1), tip(v4, 2), netip.Addr{}},
					{pip(v4, 1), tip(v4, 3), netip.Addr{}},
					{pip(v4, 1), tip(v4, 4), netip.Addr{}},
					{pip(v6, 1), tip(v6, 1), netip.Addr{}},
					{pip(v6, 1), tip(v6, 2), netip.Addr{}},
				},
			},
		},
		// Single peer, destinations just outside the private ranges are allowed
		{
			name:         "one-peer-near-private-dip",
			ctipReqPeers: []tailcfg.NodeView{peerV4V6},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{
					{TransitIP: tip(v4, 1), DestinationIP: netip.MustParseAddr("172.15.255.254"), App: appName},
					{TransitIP: tip(v4, 2), DestinationIP: netip.MustParseAddr("172.32.0.1"), App: appName},
					{TransitIP: tip(v6, 1), DestinationIP: netip.MustParseAddr("fb00::1"), App: appName},
					{TransitIP: tip(v6, 2), DestinationIP: netip.MustParseAddr("fe00::1"), App: appName},
				}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: slices.Repeat([]TransitIPResponse{{Code: OK, Message: ""}}, 4)},
			},
			wantLookups: [][][]netip.Addr{
				{
					{pip(v4, 1), tip(v4, 1), netip.MustParseAddr("172.15.255.254")},
					{pip(v4, 1), tip(v4, 2), netip.MustParseAddr("172.32.0.1")},
					{pip(v6, 1), tip(v6, 1), netip.MustParseAddr("fb00::1")},
					{pip(v6, 1), tip(v6, 2), netip.MustParseAddr("fe00::1")},
				},
			},
		},
		// Single peer, invalid app name
		{
			name:         "one-peer-invalid-app",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: invalidAppName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: UnknownAppName, Message: unknownAppNameMessage}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tip(v4, 1), netip.Addr{}}},
			},
		},
		// Missing PeerCap
		{
			name:         "missing-peercap",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: appName}}},
			},
			missingPeerCap: true,
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: MissingAppPermission, Message: missingAppPermissionMessage}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tip(v4, 1), netip.Addr{}}},
			},
		},
		{
			name:         "invalid-app-with-peercap",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: invalidAppName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: UnknownAppName, Message: unknownAppNameMessage}}},
			},
			wantLookups: [][][]netip.Addr{
				{},
			},
		},
		{
			name:         "invalid-app-without-peercap",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tip(v4, 1), DestinationIP: dip(v4, 1), App: invalidAppName}}},
			},
			missingPeerCap: true,
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: MissingAppPermission, Message: missingAppPermissionMessage}}},
			},
			wantLookups: [][][]netip.Addr{
				{},
			},
		},
		// Single peer, ipv4 transit IP from outside the configured pool
		{
			name:         "one-peer-tip-not-in-pool-ipv4",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tipV4Outside, DestinationIP: dip(v4, 1), App: appName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: TransitIPNotInPool, Message: transitIPNotInPoolMessage}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tipV4Outside, netip.Addr{}}},
			},
		},
		// Single peer, ipv6 transit IP from outside the configured pool
		{
			name:         "one-peer-tip-not-in-pool-ipv6",
			ctipReqPeers: []tailcfg.NodeView{peerV6Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tipV6Outside, DestinationIP: dip(v6, 1), App: appName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: TransitIPNotInPool, Message: transitIPNotInPoolMessage}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v6, 3), tipV6Outside, netip.Addr{}}},
			},
		},
		// Single peer, an out of pool transit IP does not stop the other
		// mappings in the request from being processed.
		{
			name:         "one-peer-multi-map-tip-not-in-pool",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{
					{TransitIP: tipV4Outside, DestinationIP: dip(v4, 1), App: appName},
					{TransitIP: tip(v4, 2), DestinationIP: dip(v4, 2), App: appName},
				}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{
					{Code: TransitIPNotInPool, Message: transitIPNotInPoolMessage},
					{Code: OK, Message: ""},
				}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tipV4Outside, netip.Addr{}}, {pip(v4, 2), tip(v4, 2), dip(v4, 2)}},
			},
		},
		// Single peer, a transit IP in its IPv4-in-IPv6 form is canonicalized
		// and stored unmapped.
		{
			name:         "one-peer-tip-4in6",
			ctipReqPeers: []tailcfg.NodeView{peerV4Only},
			ctipReqs: []ConnectorTransitIPRequest{
				{TransitIPs: []TransitIPRequest{{TransitIP: tipV4_1In6, DestinationIP: dip(v4, 1), App: appName}}},
			},
			wants: []ConnectorTransitIPResponse{
				{TransitIPs: []TransitIPResponse{{Code: OK, Message: ""}}},
			},
			wantLookups: [][][]netip.Addr{
				{{pip(v4, 2), tip(v4, 1), dip(v4, 1)}, {pip(v4, 2), tipV4_1In6, netip.Addr{}}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			switch {
			case len(tt.ctipReqPeers) != len(tt.ctipReqs):
				t.Fatalf("error in test setup: ctipReqPeers has length %d does not match ctipReqs length %d",
					len(tt.ctipReqPeers), len(tt.ctipReqs))
			case len(tt.ctipReqPeers) != len(tt.wants):
				t.Fatalf("error in test setup: ctipReqPeers has length %d does not match wants length %d",
					len(tt.ctipReqPeers), len(tt.wants))
			case len(tt.ctipReqPeers) != len(tt.wantLookups):
				t.Fatalf("error in test setup: ctipReqPeers has length %d does not match wantLookups length %d",
					len(tt.ctipReqPeers), len(tt.wantLookups))
			}

			// Use the same Conn25 for each request in the test and seed it with a test app name.
			c := newConn25(logger.Discard)
			c.reconfig(&config{
				isConfigured: true,
				appsByName: map[string]appctype.AppConnectorAttr{
					appName: {
						Name: appName,
						Mode: appctype.MagicIP,
					},
				},
				ipSets: ipSets{
					v4Transit: mustIPSetFromPrefix("169.254.0.0/24"),
					v6Transit: mustIPSetFromPrefix("fe80::/64"),
				},
			})

			for i, peer := range tt.ctipReqPeers {
				req := tt.ctipReqs[i]
				want := tt.wants[i]
				peerCap := tailcfg.PeerCapMap{
					peercap.Conn25Prefix.ToAttribute(appName):        []tailcfg.RawMessage{`"*"`},
					peercap.Conn25Prefix.ToAttribute(invalidAppName): []tailcfg.RawMessage{`"*"`},
				}
				if tt.missingPeerCap {
					peerCap = nil
				}

				// add a valid token to each TransitIPRequest
				for i := range req.TransitIPs {
					tipr := &req.TransitIPs[i]
					tipr.Token = mustValidDstToken(t, c.connector, tipr.App, tipr.DestinationIP)
				}

				resp := c.handleConnectorTransitIPRequest(peer, peerCap, req)

				// Ensure that we have the expected number of responses
				if len(resp.TransitIPs) != len(want.TransitIPs) {
					t.Fatalf("wrong number of TransitIPs in response %d: got %d, want %d",
						i, len(resp.TransitIPs), len(want.TransitIPs))
				}

				// Validate the contents of each response
				for j, tipResp := range resp.TransitIPs {
					wantResp := want.TransitIPs[j]
					if tipResp.Code != wantResp.Code {
						t.Errorf("transitIP.Code mismatch in response %d, tipresp %d: got %d, want %d",
							i, j, tipResp.Code, wantResp.Code)
					}
					if tipResp.Message != wantResp.Message {
						t.Errorf("transitIP.Message mismatch in response %d, tipresp %d: got %q, want %q",
							i, j, tipResp.Message, wantResp.Message)
					}
				}

				// Validate the state of the transitIP map after each request
				if tt.wantLookups[i] != nil {
					for j, wantLookup := range tt.wantLookups[i] {
						if len(wantLookup) != 3 {
							t.Fatalf("test setup error: wantLookup for request %d lookup %d contains %d IPs, expected 3",
								i, j, len(wantLookup))
						}
						pip, tip, wantDip := wantLookup[0], wantLookup[1], wantLookup[2]
						gotAA, _ := c.connector.lookupAppAddrBySrcIPAndTransitIPLocked(pip, tip)
						gotDip := gotAA.addr
						if gotDip != wantDip {
							t.Errorf("wrong result on lookup[%d][%d] ([%v], [%v]): got [%v] expected [%v]",
								i, j, pip, tip, gotDip, wantDip)
						}
					}
				}
			}
		})
	}
}

func TestReconfig(t *testing.T) {
	rawCfg := `{"name":"app1","connectors":["tag:woo"],"domains":["example.com"],"mode":"magicip"}`
	capMap := tailcfg.NodeCapMap{
		nodecap.Cap(AppConnectorAttrName): []tailcfg.RawMessage{
			tailcfg.RawMessage(rawCfg),
		},
		nodecap.Cap(AppConnectorsExperimentalIPPoolsAttrName): []tailcfg.RawMessage{
			tailcfg.RawMessage("{}"),
		},
	}

	c := newConn25(logger.Discard)
	if c.isConfigured() {
		t.Fatal("expected Conn25 isConfigured() to report unconfigured before reconfig")
	}

	sn := (&tailcfg.Node{
		CapMap: capMap,
	}).View()
	cfg := mustConfig(t, sn)
	c.reconfig(cfg)

	if !c.isConfigured() {
		t.Fatal("expected Conn25 isConfigured() to report configured after reconfig")
	}

	cfg, ok := c.getConfig()
	if !ok {
		t.Fatal("expected Conn25 getConfig() to report configured after reconfig")
	}

	if len(cfg.apps) != 1 || cfg.apps[0].Name != "app1" {
		t.Fatalf("want apps to have one entry 'app1', got %v", cfg.apps)
	}
}

func getRawMessages[T any](t *testing.T, attrs []T) []tailcfg.RawMessage {
	t.Helper()
	toRet := make([]tailcfg.RawMessage, 0, len(attrs))
	for _, attr := range attrs {
		bs, err := json.Marshal(attr)
		if err != nil {
			t.Fatalf("unexpected error in test setup: %v", err)
		}
		toRet = append(toRet, tailcfg.RawMessage(bs))
	}
	return toRet
}

func TestConfigFromNodeView(t *testing.T) {
	for _, tt := range []struct {
		name               string
		rawAppCfg          string
		appCfg             []appctype.AppConnectorAttr
		rawPoolsCfg        string
		poolsCfg           []appctype.Conn25PoolsAttr
		tags               []string
		wantErr            bool
		wantAppsByDomain   map[dnsname.FQDN][]string
		wantAppsByWCDomain map[dnsname.FQDN][]string
		wantSelfAppNames   set.Set[string]
	}{
		{
			name:        "bad-app-config",
			rawAppCfg:   `bad`,
			rawPoolsCfg: "{}",
			wantErr:     true,
		},
		{
			name: "bad-pool-config",
			appCfg: []appctype.AppConnectorAttr{
				{Name: "one", Domains: []string{"a.example.com"}, Connectors: []string{"tag:one"}, Mode: appctype.MagicIP},
			},
			rawPoolsCfg: "bad",
			wantErr:     true,
		},
		{
			name: "simple",
			appCfg: []appctype.AppConnectorAttr{
				{Name: "one", Domains: []string{"a.example.com"}, Connectors: []string{"tag:one"}, Mode: appctype.MagicIP},
				{Name: "two", Domains: []string{"b.example.com"}, Connectors: []string{"tag:two"}, Mode: appctype.MagicIP},
			},
			rawPoolsCfg: "{}",
			tags:        []string{"tag:one"},
			wantAppsByDomain: map[dnsname.FQDN][]string{
				"a.example.com.": {"one"},
				"b.example.com.": {"two"},
			},
			wantAppsByWCDomain: map[dnsname.FQDN][]string{},
			wantSelfAppNames:   set.SetOf([]string{"one"}),
		},
		{
			name: "old-and-new-implicit",
			appCfg: []appctype.AppConnectorAttr{
				{Name: "one", Domains: []string{"a.example.com"}, Connectors: []string{"tag:one"}, Mode: appctype.MagicIP},
				{Name: "two", Domains: []string{"b.example.com"}, Connectors: []string{"tag:one"}},
			},
			rawPoolsCfg: "{}",
			tags:        []string{"tag:one"},
			wantAppsByDomain: map[dnsname.FQDN][]string{
				"a.example.com.": {"one"},
			},
			wantAppsByWCDomain: map[dnsname.FQDN][]string{},
			wantSelfAppNames:   set.SetOf([]string{"one"}),
		},
		{
			name: "old-and-new-explicit",
			appCfg: []appctype.AppConnectorAttr{
				{Name: "one", Domains: []string{"a.example.com"}, Connectors: []string{"tag:one"}, Mode: appctype.MagicIP},
				{Name: "two", Domains: []string{"b.example.com"}, Connectors: []string{"tag:one"}, Mode: appctype.Subnet},
			},
			rawPoolsCfg: "{}",
			tags:        []string{"tag:one"},
			wantAppsByDomain: map[dnsname.FQDN][]string{
				"a.example.com.": {"one"},
			},
			wantAppsByWCDomain: map[dnsname.FQDN][]string{},
			wantSelfAppNames:   set.SetOf([]string{"one"}),
		},
		{
			name: "more-complex-with-connector-self-domains",
			appCfg: []appctype.AppConnectorAttr{
				{Name: "one", Domains: []string{"1.a.example.com", "1.b.example.com"}, Connectors: []string{"tag:one", "tag:onea"}, Mode: appctype.MagicIP},
				{Name: "two", Domains: []string{"2.b.example.com", "2.c.example.com"}, Connectors: []string{"tag:two", "tag:twoa"}, Mode: appctype.MagicIP},
				{Name: "three", Domains: []string{"1.b.example.com", "1.c.example.com"}, Connectors: []string{}, Mode: appctype.MagicIP},
				{Name: "four", Domains: []string{"4.b.example.com", "4.d.example.com"}, Connectors: []string{"tag:four"}, Mode: appctype.MagicIP},
			},
			rawPoolsCfg: "{}",
			tags:        []string{"tag:onea", "tag:four", "tag:unrelated"},
			wantAppsByDomain: map[dnsname.FQDN][]string{
				"1.a.example.com.": {"one"},
				"1.b.example.com.": {"one", "three"},
				"1.c.example.com.": {"three"},
				"2.b.example.com.": {"two"},
				"2.c.example.com.": {"two"},
				"4.b.example.com.": {"four"},
				"4.d.example.com.": {"four"},
			},
			wantAppsByWCDomain: map[dnsname.FQDN][]string{},
			wantSelfAppNames:   set.SetOf([]string{"one", "four"}),
		},
		{
			name: "eligible-connector-no-matching-tag-no-self-domains",
			appCfg: []appctype.AppConnectorAttr{
				{Name: "one", Domains: []string{"a.example.com"}, Connectors: []string{"tag:one"}, Mode: appctype.MagicIP},
				{Name: "two", Domains: []string{"b.example.com"}, Connectors: []string{"tag:two"}, Mode: appctype.MagicIP},
			},
			rawPoolsCfg: "{}",
			tags:        []string{"tag:unrelated"},
			wantAppsByDomain: map[dnsname.FQDN][]string{
				"a.example.com.": {"one"},
				"b.example.com.": {"two"},
			},
			wantAppsByWCDomain: map[dnsname.FQDN][]string{},
		},
		{
			name: "wildcard-collapse-and-deduplication",
			appCfg: []appctype.AppConnectorAttr{
				{Name: "one", Domains: []string{"*.example.com", "example.com"}, Connectors: []string{"tag:one"}, Mode: appctype.MagicIP},
				{Name: "two", Domains: []string{"example.com", "sub.example.com"}, Connectors: []string{"tag:two"}, Mode: appctype.MagicIP},
			},
			rawPoolsCfg: "{}",
			tags:        []string{"tag:one", "tag:two"},
			wantAppsByDomain: map[dnsname.FQDN][]string{
				"example.com.":     {"one", "two"},
				"sub.example.com.": {"two"},
			},
			wantAppsByWCDomain: map[dnsname.FQDN][]string{
				"example.com.": {"one"},
			},
			wantSelfAppNames: set.SetOf([]string{"one", "two"}),
		},
		{
			// Domain names that differ only in case must be treated as the same
			// domain and the app name must appear exactly once in appNamesByDomain,
			// not once per case variant.
			name: "case-variant-exact-domains-deduplicated-within-app",
			appCfg: []appctype.AppConnectorAttr{
				{Name: "one", Domains: []string{"EXAMPLE.com", "example.COM", "Example.COM"}, Connectors: []string{"tag:one"}, Mode: appctype.MagicIP},
			},
			rawPoolsCfg: "{}",
			tags:        []string{"tag:one"},
			wantAppsByDomain: map[dnsname.FQDN][]string{
				"example.com.": {"one"},
			},
			wantAppsByWCDomain: map[dnsname.FQDN][]string{},
			wantSelfAppNames:   set.SetOf([]string{"one"}),
		},
		{
			// Same as above but for wildcard domains: *.EXAMPLE.com and *.example.COM
			// must collapse to a single entry in appNamesByWCDomain.
			name: "case-variant-wildcard-domains-deduplicated-within-app",
			appCfg: []appctype.AppConnectorAttr{
				{Name: "one", Domains: []string{"*.EXAMPLE.com", "*.example.COM"}, Connectors: []string{"tag:one"}, Mode: appctype.MagicIP},
			},
			rawPoolsCfg:        "{}",
			tags:               []string{"tag:one"},
			wantAppsByDomain:   map[dnsname.FQDN][]string{},
			wantAppsByWCDomain: map[dnsname.FQDN][]string{"example.com.": {"one"}},
			wantSelfAppNames:   set.SetOf([]string{"one"}),
		},
		{
			name: "too-many-pools",
			appCfg: []appctype.AppConnectorAttr{
				{Name: "one", Domains: []string{"a.example.com"}, Connectors: []string{"tag:one"}, Mode: appctype.MagicIP},
			},
			poolsCfg: []appctype.Conn25PoolsAttr{
				{},
				{},
			},
			wantErr: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			appCfg := []tailcfg.RawMessage{tailcfg.RawMessage(tt.rawAppCfg)}
			if tt.appCfg != nil {
				appCfg = getRawMessages(t, tt.appCfg)
			}
			poolsCfg := []tailcfg.RawMessage{tailcfg.RawMessage(tt.rawPoolsCfg)}
			if tt.poolsCfg != nil {
				poolsCfg = getRawMessages(t, tt.poolsCfg)
			}
			capMap := tailcfg.NodeCapMap{
				nodecap.Cap(AppConnectorAttrName):                     appCfg,
				nodecap.Cap(AppConnectorsExperimentalIPPoolsAttrName): poolsCfg,
			}
			sn := (&tailcfg.Node{
				CapMap: capMap,
				Tags:   tt.tags,
			}).View()

			c, err := configFromNodeView(sn)
			if (err != nil) != tt.wantErr {
				t.Fatalf("wantErr: %t, err: %v", tt.wantErr, err)
			}
			if diff := cmp.Diff(tt.wantAppsByDomain, c.appNamesByDomain); diff != "" {
				t.Errorf("appsByDomain diff (-want, +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantAppsByWCDomain, c.appNamesByWCDomain); diff != "" {
				t.Errorf("appsByWCDomain diff (-want, +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantSelfAppNames, c.selfAppNames); diff != "" {
				t.Errorf("selfAppNames diff (-want, +got):\n%s", diff)
			}
		})
	}
}

func TestGetAppsForDomainName(t *testing.T) {
	defaultSN := makeSelfNode(
		t,
		[]appctype.AppConnectorAttr{
			{Name: "one", Domains: []string{"*.example.com", "example.com"}, Connectors: []string{"tag:one"}, Mode: appctype.MagicIP},
			{Name: "two", Domains: []string{"sub.example.com", "example.com"}, Connectors: []string{"tag:two"}, Mode: appctype.MagicIP},
			{Name: "three", Domains: []string{"*.sub.example.com"}, Connectors: []string{"tag:three"}, Mode: appctype.MagicIP},
			{Name: "four", Domains: []string{"a.sub.example.com"}, Connectors: []string{"tag:four"}, Mode: appctype.MagicIP},
			{Name: "self-routed", Domains: []string{"*.wildcard.com", "exact-match.com"}, Connectors: []string{"tag:self-routed"}, Mode: appctype.MagicIP},
		},
		appctype.Conn25PoolsAttr{},
		[]string{"tag:self-routed"},
	)

	for _, tt := range []struct {
		name        string
		isConnector bool
		domain      dnsname.FQDN
		wantApps    []string
	}{
		{
			name:     "no-match",
			domain:   "nomatch.com.",
			wantApps: nil,
		},
		{
			name:     "exact-match",
			domain:   "example.com.",
			wantApps: []string{"one", "two"},
		},
		{
			name:     "wildcard-subdomain-match",
			domain:   "a.example.com.",
			wantApps: []string{"one"},
		},
		{
			name:     "exact-subdomain-match",
			domain:   "sub.example.com.",
			wantApps: []string{"two"},
		},
		{
			name:     "wildcard-sub-of-subdomain-match",
			domain:   "b.sub.example.com.",
			wantApps: []string{"three"},
		},
		{
			name:     "exact-sub-of-subdomain-match",
			domain:   "a.sub.example.com.",
			wantApps: []string{"four"},
		},
		{
			name:     "exact-domain-matches-wildcard",
			domain:   "wildcard.com.",
			wantApps: []string{"self-routed"},
		},
		{
			name:        "self-routed-exact-domain-suppressed",
			isConnector: true,
			domain:      "exact-match.com.",
			wantApps:    nil,
		},
		{
			// Self node is an eligible connector for "wildcard-self-app" via
			// *.wildcard.com, so the wildcard match must also be suppressed.
			name:        "self-routed-wildcard-domain-suppressed",
			isConnector: true,
			domain:      "sub.wildcard.com.",
			wantApps:    nil,
		},
		{
			// "other-app" is not on a self-connector tag, so it must not be suppressed.
			name:        "non-self-routed-domain-not-suppressed",
			isConnector: true,
			domain:      "example.com.",
			wantApps:    []string{"one", "two"},
		},
		{
			// Even though the app's connector tag matches the self node's tags,
			// if the node is not an eligible connector (Advertise=false) then
			// isSelfRoutedApp returns false and the domain is forwarded normally.
			name:     "not-eligible-connector-not-suppressed",
			domain:   "exact-match.com.",
			wantApps: []string{"self-routed"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn25(logger.Discard)
			if tt.isConnector {
				c.prefsAdvertiseConnector.Store(true)
			}
			cfg := mustConfig(t, defaultSN)
			c.reconfig(cfg)
			cfg, ok := c.getConfig()
			if !ok {
				t.Fatal("could not get config")
			}
			gotApps := cfg.getAppsForConnectorDomain(tt.domain, tt.isConnector)
			if diff := cmp.Diff(tt.wantApps, gotApps); diff != "" {
				t.Errorf("unexpected appNames result: diff (-want, +got):\n%s", diff)
			}
		})
	}
}

func makeSelfNode(t *testing.T, attrs []appctype.AppConnectorAttr, pools appctype.Conn25PoolsAttr, tags []string) tailcfg.NodeView {
	t.Helper()
	cfg := make([]tailcfg.RawMessage, 0, len(attrs))
	for i, attr := range attrs {
		bs, err := json.Marshal(attr)
		if err != nil {
			t.Fatalf("unexpected error in test setup at index %d: %v", i, err)
		}
		cfg = append(cfg, tailcfg.RawMessage(bs))
	}
	poolsBytes, err := json.Marshal(pools)
	if err != nil {
		t.Fatalf("unexpected error marshaling pools in test setup: %v", err)
	}
	capMap := tailcfg.NodeCapMap{
		nodecap.Cap(AppConnectorAttrName):                     cfg,
		nodecap.Cap(AppConnectorsExperimentalIPPoolsAttrName): {tailcfg.RawMessage(poolsBytes)},
	}

	return (&tailcfg.Node{
		CapMap: capMap,
		Tags:   tags,
	}).View()
}

var testPrefsNotConnector = (&ipn.Prefs{AppConnector: ipn.AppConnectorPrefs{Advertise: false}}).View()

func mustConfig(t *testing.T, selfNode tailcfg.NodeView) *config {
	t.Helper()
	cfg, err := configFromNodeView(selfNode)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

var arbitraryPools = appctype.Conn25PoolsAttr{
	V4MagicIPPool:   []netipx.IPRange{v4RangeFrom("0", "10"), v4RangeFrom("20", "30")},
	V6MagicIPPool:   []netipx.IPRange{v6RangeFrom("0", "10"), v6RangeFrom("20", "30")},
	V4TransitIPPool: []netipx.IPRange{v4RangeFrom("40", "50")},
	V6TransitIPPool: []netipx.IPRange{v6RangeFrom("40", "50")},
}

func v4RangeFrom(from, to string) netipx.IPRange {
	return netipx.IPRangeFrom(
		netip.MustParseAddr("100.64.0."+from),
		netip.MustParseAddr("100.64.0."+to),
	)
}

func v6RangeFrom(from, to string) netipx.IPRange {
	return netipx.IPRangeFrom(
		netip.MustParseAddr("fd7a:115c:a1e0:a99c:"+from+"::"),
		netip.MustParseAddr("fd7a:115c:a1e0:a99c:"+to+"::"),
	)
}

// Names used by the shared authority and additional section fixtures below.
var (
	nsName   = dnsmessage.MustNewName("ns1.example.com.")
	soaMBox  = dnsmessage.MustNewName("hostmaster.example.com.")
	rootName = dnsmessage.MustNewName(".")
)

func authoritySectionFor(name dnsmessage.Name) []dnsmessage.Resource {
	return []dnsmessage.Resource{
		{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET, TTL: 3600},
			Body:   &dnsmessage.NSResource{NS: nsName},
		},
		{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 3600},
			Body:   &dnsmessage.SOAResource{NS: nsName, MBox: soaMBox, Serial: 1, MinTTL: 60},
		},
	}
}

func additionalSection() []dnsmessage.Resource {
	return []dnsmessage.Resource{
		{
			Header: dnsmessage.ResourceHeader{Name: nsName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 3600},
			Body:   &dnsmessage.AResource{A: netip.MustParseAddr("9.9.9.9").As4()},
		},
		{
			// EDNS0 OPT record: Class carries the requestor's UDP payload size.
			Header: dnsmessage.ResourceHeader{Name: rootName, Type: dnsmessage.TypeOPT, Class: 4096},
			Body:   &dnsmessage.OPTResource{},
		},
	}
}

func makeDNSResponse(t *testing.T, domain string, addrs []*dnsmessage.AResource) *resolver.Response {
	t.Helper()
	name := dnsmessage.MustNewName(domain)
	questions := []dnsmessage.Question{
		{
			Name:  name,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		},
	}
	var answers []dnsmessage.Resource
	for _, addr := range addrs {
		ans := dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
			},
			Body: addr,
		}
		answers = append(answers, ans)
	}
	return makeDNSResponseForAllSections(t, questions, answers, authoritySectionFor(name), additionalSection())
}

func makeV6DNSResponse(t *testing.T, domain string, addrs []*dnsmessage.AAAAResource) *resolver.Response {
	t.Helper()
	name := dnsmessage.MustNewName(domain)
	questions := []dnsmessage.Question{
		{
			Name:  name,
			Type:  dnsmessage.TypeAAAA,
			Class: dnsmessage.ClassINET,
		},
	}
	var answers []dnsmessage.Resource
	for _, addr := range addrs {
		ans := dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{
				Name:  name,
				Type:  dnsmessage.TypeAAAA,
				Class: dnsmessage.ClassINET,
			},
			Body: addr,
		}
		answers = append(answers, ans)
	}
	return makeDNSResponseForAllSections(t, questions, answers, authoritySectionFor(name), additionalSection())
}

func makeDNSResponseForSections(t *testing.T, questions []dnsmessage.Question, answers []dnsmessage.Resource, additional []dnsmessage.Resource) *resolver.Response {
	t.Helper()
	return makeDNSResponseForAllSections(t, questions, answers, nil, additional)
}

func makeDNSResponseForAllSections(
	t *testing.T,
	questions []dnsmessage.Question,
	answers, authorities, additional []dnsmessage.Resource,
) *resolver.Response {
	t.Helper()
	b := dnsmessage.NewBuilder(nil,
		dnsmessage.Header{
			ID:            1,
			Response:      true,
			Authoritative: true,
			RCode:         dnsmessage.RCodeSuccess,
		})
	b.EnableCompression()

	if err := b.StartQuestions(); err != nil {
		t.Fatal(err)
	}

	for _, q := range questions {
		if err := b.Question(q); err != nil {
			t.Fatal(err)
		}
	}

	if err := b.StartAnswers(); err != nil {
		t.Fatal(err)
	}
	for _, ans := range answers {
		buildResource(t, &b, ans)
	}

	if err := b.StartAuthorities(); err != nil {
		t.Fatal(err)
	}
	for _, ns := range authorities {
		buildResource(t, &b, ns)
	}

	if err := b.StartAdditionals(); err != nil {
		t.Fatal(err)
	}
	for _, add := range additional {
		buildResource(t, &b, add)
	}

	outbs, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return &resolver.Response{Bs: outbs, DoHMeta: testPeerAPIDoHMeta(t, testConnectorAddr, testAppName, nil)}
}

const testAppName = "app1"

var testConnectorAddr = netip.MustParseAddr("100.64.1.99")

var testConnectorPeer = (&tailcfg.Node{
	ID:        tailcfg.NodeID(99),
	StableID:  tailcfg.StableNodeID("testConnectorStableID"),
	Addresses: []netip.Prefix{netip.PrefixFrom(testConnectorAddr, testConnectorAddr.BitLen())},
	Hostinfo:  (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
	Online:    new(true),
	Key:       key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 31: 0x63})),
}).View()

var nodeViewComparer = cmp.Comparer(func(a, b tailcfg.NodeView) bool {
	if a.Valid() != b.Valid() {
		return false
	}
	return !a.Valid() || a.StableID() == b.StableID()
})

func testPeerAPIDoHMeta(t *testing.T, connectorAddr netip.Addr, appName string, tokens map[netip.Addr]string) *resolver.DoHMetadata {
	t.Helper()
	u, err := url.Parse(
		fmt.Sprintf(
			"http://%s/dns-query?app=%s",
			netip.AddrPortFrom(connectorAddr, 1234),
			url.QueryEscape(appName),
		),
	)
	if err != nil {
		t.Fatal(err)
	}
	hdr := http.Header{}
	for addr, token := range tokens {
		hdr.Add(TokenHeader, addr.String()+" "+token)
	}
	return &resolver.DoHMetadata{RequestURL: u, ResponseHeader: hdr}
}

// buildResource writes r into whichever section b is currently building.
func buildResource(t *testing.T, b *dnsmessage.Builder, r dnsmessage.Resource) {
	t.Helper()
	var err error
	switch r.Header.Type {
	case dnsmessage.TypeA:
		body, _ := r.Body.(*dnsmessage.AResource)
		err = b.AResource(r.Header, *body)
	case dnsmessage.TypeAAAA:
		body, _ := r.Body.(*dnsmessage.AAAAResource)
		err = b.AAAAResource(r.Header, *body)
	case dnsmessage.TypeCNAME:
		body, _ := r.Body.(*dnsmessage.CNAMEResource)
		err = b.CNAMEResource(r.Header, *body)
	case dnsmessage.TypeHTTPS:
		body, _ := r.Body.(*dnsmessage.HTTPSResource)
		err = b.HTTPSResource(r.Header, *body)
	case dnsmessage.TypeNS:
		body, _ := r.Body.(*dnsmessage.NSResource)
		err = b.NSResource(r.Header, *body)
	case dnsmessage.TypeSOA:
		body, _ := r.Body.(*dnsmessage.SOAResource)
		err = b.SOAResource(r.Header, *body)
	case dnsmessage.TypePTR:
		body, _ := r.Body.(*dnsmessage.PTRResource)
		err = b.PTRResource(r.Header, *body)
	case dnsmessage.TypeMX:
		body, _ := r.Body.(*dnsmessage.MXResource)
		err = b.MXResource(r.Header, *body)
	case dnsmessage.TypeTXT:
		body, _ := r.Body.(*dnsmessage.TXTResource)
		err = b.TXTResource(r.Header, *body)
	case dnsmessage.TypeSRV:
		body, _ := r.Body.(*dnsmessage.SRVResource)
		err = b.SRVResource(r.Header, *body)
	case dnsmessage.TypeOPT:
		body, _ := r.Body.(*dnsmessage.OPTResource)
		err = b.OPTResource(r.Header, *body)
	case dnsmessage.TypeSVCB:
		body, _ := r.Body.(*dnsmessage.SVCBResource)
		err = b.SVCBResource(r.Header, *body)
	default:
		body, ok := r.Body.(*dnsmessage.UnknownResource)
		if !ok {
			t.Fatalf("unhandled resource type, update test: %v", r.Header.Type)
		}
		err = b.UnknownResource(r.Header, *body)
	}
	if err != nil {
		t.Fatalf("building %v resource: %v", r.Header.Type, err)
	}
}

func TestMapDNSResponseAssignsAddrs(t *testing.T) {
	for _, tt := range []struct {
		name                string
		appDomains          []string
		domain              string
		v4Addrs             []*dnsmessage.AResource
		v6Addrs             []*dnsmessage.AAAAResource
		selfTags            []string
		isEligibleConnector bool
		wantByMagicIP       map[netip.Addr]*addrs
	}{
		{
			name:       "one-ip-matches",
			appDomains: []string{"example.com"},
			domain:     "example.com.",
			v4Addrs:    []*dnsmessage.AResource{{A: [4]byte{1, 0, 0, 0}}},
			// these are 'expected' because they are the beginning of the provided pools
			wantByMagicIP: map[netip.Addr]*addrs{
				netip.MustParseAddr("100.64.0.0"): {
					domain:        "example.com.",
					dst:           netip.MustParseAddr("1.0.0.0"),
					magic:         netip.MustParseAddr("100.64.0.0"),
					connectorAddr: connectorAddr{transit: netip.MustParseAddr("100.64.0.40"), node: testConnectorPeer},
					app:           "app1",
				},
			},
		},
		{
			name:       "v6-ip-matches",
			appDomains: []string{"example.com"},
			domain:     "example.com.",
			v6Addrs: []*dnsmessage.AAAAResource{
				{AAAA: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
				{AAAA: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}},
			},
			wantByMagicIP: map[netip.Addr]*addrs{
				netip.MustParseAddr("fd7a:115c:a1e0:a99c::"): {
					domain:        "example.com.",
					dst:           netip.MustParseAddr("::1"),
					magic:         netip.MustParseAddr("fd7a:115c:a1e0:a99c:0::"),
					connectorAddr: connectorAddr{transit: netip.MustParseAddr("fd7a:115c:a1e0:a99c:40::"), node: testConnectorPeer},
					app:           "app1",
				},
				netip.MustParseAddr("fd7a:115c:a1e0:a99c::1"): {
					domain:        "example.com.",
					dst:           netip.MustParseAddr("::2"),
					magic:         netip.MustParseAddr("fd7a:115c:a1e0:a99c:0::1"),
					connectorAddr: connectorAddr{transit: netip.MustParseAddr("fd7a:115c:a1e0:a99c:40::1"), node: testConnectorPeer},
					app:           "app1",
				},
			},
		},
		{
			name:       "v6-ip-4in6-skipped",
			appDomains: []string{"example.com"},
			domain:     "example.com.",
			v6Addrs: []*dnsmessage.AAAAResource{
				{AAAA: netip.MustParseAddr("::ffff:1.0.0.1").As16()},
				{AAAA: netip.MustParseAddr("::1").As16()},
			},
			wantByMagicIP: map[netip.Addr]*addrs{
				netip.MustParseAddr("fd7a:115c:a1e0:a99c::"): {
					domain:        "example.com.",
					dst:           netip.MustParseAddr("::1"),
					magic:         netip.MustParseAddr("fd7a:115c:a1e0:a99c:0::"),
					connectorAddr: connectorAddr{transit: netip.MustParseAddr("fd7a:115c:a1e0:a99c:40::"), node: testConnectorPeer},
					app:           "app1",
				},
			},
		},
		{
			name:       "multiple-ip-matches",
			appDomains: []string{"example.com"},
			domain:     "example.com.",
			v4Addrs: []*dnsmessage.AResource{
				{A: [4]byte{1, 0, 0, 0}},
				{A: [4]byte{2, 0, 0, 0}},
			},
			wantByMagicIP: map[netip.Addr]*addrs{
				netip.MustParseAddr("100.64.0.0"): {
					domain:        "example.com.",
					dst:           netip.MustParseAddr("1.0.0.0"),
					magic:         netip.MustParseAddr("100.64.0.0"),
					connectorAddr: connectorAddr{transit: netip.MustParseAddr("100.64.0.40"), node: testConnectorPeer},
					app:           "app1",
				},
				netip.MustParseAddr("100.64.0.1"): {
					domain:        "example.com.",
					dst:           netip.MustParseAddr("2.0.0.0"),
					magic:         netip.MustParseAddr("100.64.0.1"),
					connectorAddr: connectorAddr{transit: netip.MustParseAddr("100.64.0.41"), node: testConnectorPeer},
					app:           "app1",
				},
			},
		},
		{
			name:       "no-domain-match",
			appDomains: []string{"foo.example.com"},
			domain:     "bad.example.com.",
			v4Addrs: []*dnsmessage.AResource{
				{A: [4]byte{1, 0, 0, 0}},
				{A: [4]byte{2, 0, 0, 0}},
			},
		},
		{
			name:                "no-rewrite-self-routed-domain",
			appDomains:          []string{"example.com"},
			domain:              "example.com.",
			v4Addrs:             []*dnsmessage.AResource{{A: [4]byte{1, 0, 0, 0}}},
			selfTags:            []string{"tag:woo"},
			isEligibleConnector: true,
		},
		{
			name:       "rewrite-tagged-but-not-eligible-connector",
			appDomains: []string{"example.com"},
			domain:     "example.com.",
			v4Addrs:    []*dnsmessage.AResource{{A: [4]byte{1, 0, 0, 0}}},
			selfTags:   []string{"tag:woo"},
			// isEligibleConnector is false: tag matches but prefs not set,
			// so DNS response should be rewritten normally.
			wantByMagicIP: map[netip.Addr]*addrs{
				netip.MustParseAddr("100.64.0.0"): {
					domain:        "example.com.",
					dst:           netip.MustParseAddr("1.0.0.0"),
					magic:         netip.MustParseAddr("100.64.0.0"),
					connectorAddr: connectorAddr{transit: netip.MustParseAddr("100.64.0.40"), node: testConnectorPeer},
					app:           "app1",
				},
			},
		},
		{
			name:                "rewrite-eligible-connector-no-matching-tag",
			appDomains:          []string{"example.com"},
			domain:              "example.com.",
			v4Addrs:             []*dnsmessage.AResource{{A: [4]byte{1, 0, 0, 0}}},
			selfTags:            []string{"tag:unrelated"},
			isEligibleConnector: true,
			// isEligibleConnector is true but tag doesn't match the app,
			// so DNS response should be rewritten normally.
			wantByMagicIP: map[netip.Addr]*addrs{
				netip.MustParseAddr("100.64.0.0"): {
					domain:        "example.com.",
					dst:           netip.MustParseAddr("1.0.0.0"),
					magic:         netip.MustParseAddr("100.64.0.0"),
					connectorAddr: connectorAddr{transit: netip.MustParseAddr("100.64.0.40"), node: testConnectorPeer},
					app:           "app1",
				},
			},
		},
		{
			name:       "subdomain-matches-wildcard",
			appDomains: []string{"*.example.com"},
			domain:     "sub.example.com.",
			v4Addrs:    []*dnsmessage.AResource{{A: [4]byte{1, 0, 0, 0}}},
			// these are 'expected' because they are the beginning of the provided pools
			wantByMagicIP: map[netip.Addr]*addrs{
				netip.MustParseAddr("100.64.0.0"): {
					domain:        "sub.example.com.",
					dst:           netip.MustParseAddr("1.0.0.0"),
					magic:         netip.MustParseAddr("100.64.0.0"),
					connectorAddr: connectorAddr{transit: netip.MustParseAddr("100.64.0.40"), node: testConnectorPeer},
					app:           "app1",
				},
			},
		},
		{
			name:       "exact-subdomain-matches",
			appDomains: []string{"example.com", "sub.example.com"},
			domain:     "sub.example.com.",
			v4Addrs:    []*dnsmessage.AResource{{A: [4]byte{1, 0, 0, 0}}},
			// these are 'expected' because they are the beginning of the provided pools
			wantByMagicIP: map[netip.Addr]*addrs{
				netip.MustParseAddr("100.64.0.0"): {
					domain:        "sub.example.com.",
					dst:           netip.MustParseAddr("1.0.0.0"),
					magic:         netip.MustParseAddr("100.64.0.0"),
					connectorAddr: connectorAddr{transit: netip.MustParseAddr("100.64.0.40"), node: testConnectorPeer},
					app:           "app1",
				},
			},
		},
		{
			name:       "wildcard-subdomain-matches-subdomain",
			appDomains: []string{"example.com", "*.sub.example.com"},
			domain:     "a.sub.example.com.",
			v4Addrs:    []*dnsmessage.AResource{{A: [4]byte{1, 0, 0, 0}}},
			// these are 'expected' because they are the beginning of the provided pools
			wantByMagicIP: map[netip.Addr]*addrs{
				netip.MustParseAddr("100.64.0.0"): {
					domain:        "a.sub.example.com.",
					dst:           netip.MustParseAddr("1.0.0.0"),
					magic:         netip.MustParseAddr("100.64.0.0"),
					connectorAddr: connectorAddr{transit: netip.MustParseAddr("100.64.0.40"), node: testConnectorPeer},
					app:           "app1",
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var dnsResp *resolver.Response
			if len(tt.v4Addrs) > 0 {
				dnsResp = makeDNSResponse(t, tt.domain, tt.v4Addrs)
			} else {
				dnsResp = makeV6DNSResponse(t, tt.domain, tt.v6Addrs)
			}
			sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
				Name:       "app1",
				Connectors: []string{"tag:woo"},
				Domains:    tt.appDomains,
				Mode:       appctype.MagicIP,
			}}, arbitraryPools, tt.selfTags)

			c := newConn25(logger.Discard)
			cfg := mustConfig(t, sn)
			c.reconfig(cfg)
			c.prefsAdvertiseConnector.Store(tt.isEligibleConnector)

			ext := &extension{
				conn25: c,
				host: &testHost{
					nb: &testNodeBackend{peers: []tailcfg.NodeView{testConnectorPeer}},
				},
			}

			ext.mapDNSResponse(dnsResp)
			if diff := cmp.Diff(
				tt.wantByMagicIP,
				c.client.assignments.byMagicIP,
				cmp.AllowUnexported(addrs{}, connectorAddr{}),
				cmpopts.IgnoreFields(addrs{}, "expiresAt", "generation", "ready"),
				cmpopts.EquateComparable(netip.Addr{}),
				nodeViewComparer,
			); diff != "" {
				t.Errorf("byMagicIP diff (-want, +got):\n%s", diff)
			}
		})
	}
}

func TestMapDNSResponseSetsExpiryBasedOnTTL(t *testing.T) {
	configuredDomain := "example.com"
	domainName := configuredDomain + "."
	dnsMessageName := dnsmessage.MustNewName(domainName)
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       "app1",
		Connectors: []string{"tag:woo"},
		Domains:    []string{configuredDomain},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)

	c := newConn25(logger.Discard)
	clock := tstest.NewClock(tstest.ClockOpts{Start: time.Now()})
	c.client.assignments.clock = clock
	cfg := mustConfig(t, sn)
	c.reconfig(cfg)

	ext := &extension{
		conn25: c,
		host: &testHost{
			nb: &testNodeBackend{peers: []tailcfg.NodeView{testConnectorPeer}},
		},
	}

	ipOne := netip.MustParseAddr("1.0.0.1")
	ipTwo := netip.MustParseAddr("1.0.0.2")
	ipTooBig := netip.MustParseAddr("1.0.0.3")
	ipTooSmall := netip.MustParseAddr("1.0.0.4")
	dnsResp := makeDNSResponseForSections(
		t,
		[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		[]dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300},
				Body:   &dnsmessage.AResource{A: ipOne.As4()},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: ipTwo.As4()},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1000000},
				Body:   &dnsmessage.AResource{A: ipTooBig.As4()},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1},
				Body:   &dnsmessage.AResource{A: ipTooSmall.As4()},
			},
		},
		nil,
	)
	ext.mapDNSResponse(dnsResp)

	assertExpiresAt := func(addr netip.Addr, want time.Time) {
		t.Helper()
		as, ok := c.client.assignments.lookupByDomainDst("example.com.", addr)
		if !ok {
			t.Fatal("setup wrong expected to find addrs")
		}
		got := as.expiresAt
		if !got.Equal(want) {
			t.Fatalf("want %v; got %v", want, got)
		}
	}

	assertExpiresAt(ipOne, clock.Now().Add(300*time.Second))
	assertExpiresAt(ipTwo, clock.Now().Add(60*time.Second))
	assertExpiresAt(ipTooBig, clock.Now().Add(72*time.Hour))     // max we will do is 72 hours
	assertExpiresAt(ipTooSmall, clock.Now().Add(60*time.Second)) // min we will do is 1 min

	ipThree := netip.MustParseAddr("::1")
	ipFour := netip.MustParseAddr("::2")
	dnsRespV6 := makeDNSResponseForSections(
		t,
		[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}},
		[]dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 301},
				Body:   &dnsmessage.AAAAResource{AAAA: ipThree.As16()},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 61},
				Body:   &dnsmessage.AAAAResource{AAAA: ipFour.As16()},
			},
		},
		nil,
	)
	ext.mapDNSResponse(dnsRespV6)

	assertExpiresAt(ipThree, clock.Now().Add(301*time.Second))
	assertExpiresAt(ipFour, clock.Now().Add(61*time.Second))

	elapsed := time.Second * 30
	clock.Advance(elapsed)
	assertExpiresAt(ipThree, clock.Now().Add(301*time.Second).Add(-1*elapsed))
	assertExpiresAt(ipFour, clock.Now().Add(61*time.Second).Add(-1*elapsed))
	ext.mapDNSResponse(dnsRespV6)
	// after seeing the addresses again, the expiry time is pushed out.
	assertExpiresAt(ipThree, clock.Now().Add(301*time.Second))
	assertExpiresAt(ipFour, clock.Now().Add(61*time.Second))
}

func TestMapDNSResponsePreservesTTL(t *testing.T) {
	configuredDomain := "example.com"
	domainName := configuredDomain + "."
	dnsMessageName := dnsmessage.MustNewName(domainName)
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       "app1",
		Connectors: []string{"tag:connector"},
		Domains:    []string{configuredDomain},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)
	cfg := mustConfig(t, sn)

	const wantTTL uint32 = 300

	for _, tt := range []struct {
		name  string
		toMap *resolver.Response
	}{
		{
			name: "typeA",
			toMap: makeDNSResponseForSections(
				t,
				[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
				[]dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: wantTTL},
					Body:   &dnsmessage.AResource{A: netip.MustParseAddr("1.2.3.4").As4()},
				}},
				nil,
			),
		},
		{
			name: "typeAAAA",
			toMap: makeDNSResponseForSections(
				t,
				[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}},
				[]dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: wantTTL},
					Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2606:4700::6812:1a78").As16()},
				}},
				nil,
			),
		},
		{
			// Use the TTL in the A record, not the CNAME.
			name: "typeA-cname-chain",
			toMap: makeDNSResponseForSections(
				t,
				[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
				[]dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: wantTTL + 999},
						Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("cdn.example.net.")},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("cdn.example.net."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: wantTTL},
						Body:   &dnsmessage.AResource{A: netip.MustParseAddr("1.2.3.4").As4()},
					},
				},
				nil,
			),
		},
		{
			// Use the TTL in the AAAA record, not the CNAME.
			name: "typeAAAA-cname-chain",
			toMap: makeDNSResponseForSections(
				t,
				[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}},
				[]dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: wantTTL + 999},
						Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("cdn.example.net.")},
					},
					{
						Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("cdn.example.net."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: wantTTL},
						Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2606:4700::6812:1a78").As16()},
					},
				},
				nil,
			),
		},
		{
			name: "typeHTTPS",
			toMap: makeDNSResponseForSections(
				t,
				[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}},
				[]dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsMessageName,
							Type:  dnsmessage.TypeHTTPS,
							Class: dnsmessage.ClassINET,
							TTL:   wantTTL,
						},
						Body: &dnsmessage.HTTPSResource{
							SVCBResource: dnsmessage.SVCBResource{
								Priority: 1,
								Target:   dnsMessageName,
								Params: []dnsmessage.SVCParam{
									{Key: dnsmessage.SVCParamALPN, Value: []byte{0x02, 'h', '2'}},
									{Key: dnsmessage.SVCParamIPv4Hint, Value: netip.MustParseAddr("1.2.3.4").AsSlice()},
									{Key: dnsmessage.SVCParamIPv6Hint, Value: netip.MustParseAddr("2606:4700::6812:1a78").AsSlice()},
								},
							},
						},
					},
				},
				nil,
			),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn25(logger.Discard)
			c.reconfig(cfg)
			ext := &extension{
				conn25: c,
				host: &testHost{
					nb: &testNodeBackend{peers: []tailcfg.NodeView{testConnectorPeer}},
				},
			}
			answers, _, _ := parseResponse(t, ext.mapDNSResponse(tt.toMap))
			if len(answers) != 1 {
				t.Fatalf("got %d answers, want 1", len(answers))
			}
			if got := answers[0].Header.TTL; got != wantTTL {
				t.Fatalf("rewritten answer TTL = %d, want %d", got, wantTTL)
			}
		})
	}
}

func TestNormalizedDNSNames(t *testing.T) {
	tests := []struct {
		name   string
		domain string
		want   dnsname.FQDN
	}{
		{name: "no-change", domain: "example.com.", want: "example.com."},
		{name: "mixed-case", domain: "eXAmPle.COM", want: "example.com."},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalizeDNSName(tt.domain)
			if err != nil {
				t.Errorf("unexpected error %v", err)
			}
			if got != tt.want {
				t.Errorf("Unexpected result, want %q, got %q", tt.want, got)
			}
		})
	}
}

type testNodeBackend struct {
	ipnext.NodeBackend
	peers       []tailcfg.NodeView
	peerAPIURLs map[tailcfg.NodeID]string // a peer missing from the map has no peerAPI
	self        tailcfg.NodeView
}

func (nb *testNodeBackend) AppendMatchingPeers(base []tailcfg.NodeView, pred func(tailcfg.NodeView) bool) []tailcfg.NodeView {
	for _, p := range nb.peers {
		if pred(p) {
			base = append(base, p)
		}
	}
	return base
}

func (nb *testNodeBackend) PeerHasPeerAPI(p tailcfg.NodeView) bool {
	return true
}

func (nb *testNodeBackend) PeerAPIBase(p tailcfg.NodeView) string {
	return nb.peerAPIURLs[p.ID()]
}

func (nb *testNodeBackend) Self() tailcfg.NodeView {
	return nb.self
}

func (nb *testNodeBackend) NodeByAddr(ip netip.Addr) (tailcfg.NodeID, bool) {
	if len(nb.peers) == 0 {
		panic("testNodeBackend.NodeByAddr called with no peers configured")
	}
	pfx, err := ip.Prefix(ip.BitLen())
	if err != nil {
		panic(err)
	}
	if nb.peers[0].Addresses().ContainsFunc(func(ip2 netip.Prefix) bool {
		if pfx.Compare(ip2) == 0 {
			return true
		}
		return false
	}) {
		return nb.peers[0].ID(), true
	}
	return 0, false
}

func (nb *testNodeBackend) NodeByID(nid tailcfg.NodeID) (tailcfg.NodeView, bool) {
	if len(nb.peers) == 0 {
		panic("testNodeBackend.NodeByID called with no peers configured")
	}
	if nb.peers[0].ID() == nid {
		return nb.peers[0], true
	}
	return tailcfg.NodeView{}, false
}

type testProfileServices struct {
	ipnext.ProfileServices
	prefs ipn.PrefsView
}

func (p *testProfileServices) CurrentPrefs() ipn.PrefsView { return p.prefs }
func (p *testProfileServices) CurrentProfileState() (ipn.LoginProfileView, ipn.PrefsView) {
	return ipn.LoginProfileView{}, p.prefs
}

type testHost struct {
	ipnext.Host
	nb                ipnext.NodeBackend
	hooks             ipnext.Hooks
	prefs             ipn.PrefsView
	authReconfigAsync func()
}

func (h *testHost) NodeBackend() ipnext.NodeBackend  { return h.nb }
func (h *testHost) Hooks() *ipnext.Hooks             { return &h.hooks }
func (h *testHost) Profiles() ipnext.ProfileServices { return &testProfileServices{prefs: h.prefs} }
func (h *testHost) AuthReconfigAsync()               { h.authReconfigAsync() }

type testSafeBackend struct {
	ipnext.SafeBackend
	sys *tsd.System
}

func newTestSafeBackend(t *testing.T) *testSafeBackend {
	sys := tsd.NewSystemWithBus(eventbustest.NewBus(t))
	dialer := tsdial.NewDialer(netmon.NewStatic())
	sys.Dialer.Set(dialer)
	ht := sys.HealthTracker.Get()
	sys.DNSManager.Set(dns.NewManager(logger.Discard, nil, ht, dialer, nil, nil, "", sys.Bus.Get()))
	sys.Tun.Set(&tstun.Wrapper{})
	return &testSafeBackend{sys: sys}
}

func (b *testSafeBackend) Sys() *tsd.System { return b.sys }

// TestShutdownDropsLateDNSResponse covers the shutdown ordering in
// [ipnlocal.LocalBackend]: the extension host is shut down before the engine is
// closed, and nothing unregisters the hooks that installHooks set on the DNS
// manager and the tun device. So a DNS response can still reach mapDNSResponse
// after Shutdown has returned, and that path sends on client.addrsCh. The
// assignment has to be refused rather than queued for a sendLoop that is gone,
// and refusing it must not panic the way closing the channel would.
func TestShutdownDropsLateDNSResponse(t *testing.T) {
	ext := &extension{
		conn25:  newConn25(logger.Discard),
		backend: newTestSafeBackend(t),
	}
	if err := ext.Init(&testHost{
		nb:                &testNodeBackend{peers: []tailcfg.NodeView{testConnectorPeer}},
		prefs:             testPrefsNotConnector,
		authReconfigAsync: func() {},
	}); err != nil {
		t.Fatal(err)
	}
	ext.conn25.reconfig(mustConfig(t, makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       testAppName,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)))

	if err := ext.Shutdown(); err != nil {
		t.Fatal(err)
	}

	// A DNS response that the resolver was already handling when the extension
	// shut down. This panics with "send on closed channel" if Shutdown closes
	// the send queue instead of shutting it down from the sending side.
	out := ext.mapDNSResponse(makeDNSResponse(t, "example.com.", []*dnsmessage.AResource{{A: [4]byte{1, 0, 0, 0}}}))

	// The query can't be answered with a magic IP that no connector will ever
	// hear about, so it servfails.
	var p dnsmessage.Parser
	hdr, err := p.Start(out)
	if err != nil {
		t.Fatalf("parsing mapped response: %v", err)
	}
	if hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("RCode after shutdown: got %v, want %v", hdr.RCode, dnsmessage.RCodeServerFailure)
	}

	c := ext.conn25.client
	if got := len(c.assignments.byMagicIP); got != 0 {
		t.Errorf("want no assignments after shutdown, got %d", got)
	}
	if got := len(c.addrsCh); got != 0 {
		t.Errorf("want nothing queued after shutdown, got %d queued assignments", got)
	}
	// The refused reservation has to roll back, not leak its addresses.
	if got := c.v4MagicIPPool.inUseCount(); got != 0 {
		t.Errorf("magic pool has %d addresses in use after shutdown, want 0", got)
	}
	if got := c.v4TransitIPPool.inUseCount(); got != 0 {
		t.Errorf("transit pool has %d addresses in use after shutdown, want 0", got)
	}

	// The profile state change hook is still registered too, and must not
	// bring the client back to life.
	c.reset()
	if _, err := c.reserveAddresses(testAppName, "example.com.", netip.MustParseAddr("1.0.0.0"), 10, testConnectorPeer, ""); !errors.Is(err, errClientShutdown) {
		t.Errorf("reserveAddresses after reset: got %v, want errClientShutdown", err)
	}
}

// TestAddressAssignmentIsHandled tests that after enqueueAddress has been called
// we handle the assignment asynchronously by:
//   - making a peerapi request to a peer.
//   - calling AuthReconfigAsync on the host.
func TestAddressAssignmentIsHandled(t *testing.T) {
	// make a fake peer to test against
	received := make(chan ConnectorTransitIPRequest, 1)
	connectorPeerAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v0/connector/transit-ip" {
			http.Error(w, "unexpected path", http.StatusNotFound)
			return
		}
		var req ConnectorTransitIPRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		received <- req
		resp := ConnectorTransitIPResponse{
			TransitIPs: []TransitIPResponse{{Code: OK}},
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer connectorPeerAPI.Close()

	connectorPeer := (&tailcfg.Node{
		ID:       tailcfg.NodeID(1),
		Tags:     []string{"tag:woo"},
		Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
		Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 1: 0xff, 31: 0x01})),
		Online:   new(true),
	}).View()

	otherPeerAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("address assignment sent to the wrong peer")
		http.Error(w, "wrong connector", http.StatusInternalServerError)
	}))
	defer otherPeerAPI.Close()

	otherPeer := (&tailcfg.Node{
		ID:       tailcfg.NodeID(2),
		Tags:     []string{"tag:woo"},
		Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
		Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 1: 0xff, 31: 0x02})),
		Online:   new(true),
	}).View()

	ext := &extension{
		conn25:  newConn25(logger.Discard),
		backend: newTestSafeBackend(t),
	}
	authReconfigAsyncCalled := make(chan struct{}, 1)
	if err := ext.Init(&testHost{
		nb: &testNodeBackend{
			peers: []tailcfg.NodeView{otherPeer, connectorPeer},
			peerAPIURLs: map[tailcfg.NodeID]string{
				connectorPeer.ID(): connectorPeerAPI.URL,
				otherPeer.ID():     otherPeerAPI.URL,
			},
		},
		prefs: testPrefsNotConnector,
		authReconfigAsync: func() {
			authReconfigAsyncCalled <- struct{}{}
		},
	}); err != nil {
		t.Fatal(err)
	}
	defer ext.Shutdown()

	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       "app1",
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, appctype.Conn25PoolsAttr{}, []string{})

	cfg := mustConfig(t, sn)
	ext.conn25.reconfig(cfg)

	as := &addrs{
		dst:   netip.MustParseAddr("1.2.3.4"),
		magic: netip.MustParseAddr("100.64.0.0"),
		connectorAddr: connectorAddr{
			transit: netip.MustParseAddr("169.254.0.1"),
			node:    connectorPeer,
			token:   "test-token",
		},
		domain: "example.com.",
		app:    "app1",
	}
	if err := ext.conn25.client.assignments.insert(as); err != nil {
		t.Fatalf("error inserting address assignments: %v", err)
	}
	ext.conn25.client.enqueueAddressAssignmentForTest(as)

	select {
	case got := <-received:
		if len(got.TransitIPs) != 1 {
			t.Fatalf("want 1 TransitIP in request, got %d", len(got.TransitIPs))
		}
		tip := got.TransitIPs[0]
		if tip.TransitIP != as.connectorAddr.transit {
			t.Errorf("TransitIP: got %v, want %v", tip.TransitIP, as.connectorAddr.transit)
		}
		if tip.DestinationIP != as.dst {
			t.Errorf("DestinationIP: got %v, want %v", tip.DestinationIP, as.dst)
		}
		if tip.App != as.app {
			t.Errorf("App: got %q, want %q", tip.App, as.app)
		}
		if tip.Token != as.connectorAddr.token {
			t.Errorf("Token: got %q, want %q", tip.Token, as.connectorAddr.token)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for connector to receive request")
	}
	select {
	case <-authReconfigAsyncCalled:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for AuthReconfigAsync to be called")
	}
}

// TestHandleAddressAssignmentDropsStaleGeneration covers the check at the top
// of handleAddressAssignment: an assignment that a [client.reset] invalidated
// while it was still queued never reaches a connector at all. The same
// assignment is handled twice, once before the reset as a control and once after it.
func TestHandleAddressAssignmentDropsStaleGeneration(t *testing.T) {
	var expectStale atomic.Bool
	received := make(chan ConnectorTransitIPRequest, 1)
	connectorPeerAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expectStale.Load() {
			t.Error("an address assignment from before the reset was sent to the connector")
			http.Error(w, "stale assignment", http.StatusInternalServerError)
			return
		}
		var req ConnectorTransitIPRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		received <- req
		json.NewEncoder(w).Encode(ConnectorTransitIPResponse{
			TransitIPs: []TransitIPResponse{{Code: OK}},
		})
	}))
	defer connectorPeerAPI.Close()

	connectorPeer := (&tailcfg.Node{
		ID:       tailcfg.NodeID(1),
		Tags:     []string{"tag:woo"},
		Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
		Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 1: 0xff, 31: 0x01})),
		Online:   new(true),
	}).View()

	ext := &extension{
		conn25:  newConn25(logger.Discard),
		backend: newTestSafeBackend(t),
	}
	authReconfigAsyncCalled := make(chan struct{}, 1)
	if err := ext.Init(&testHost{
		nb: &testNodeBackend{
			peers:       []tailcfg.NodeView{connectorPeer},
			peerAPIURLs: map[tailcfg.NodeID]string{connectorPeer.ID(): connectorPeerAPI.URL},
		},
		prefs: testPrefsNotConnector,
		authReconfigAsync: func() {
			authReconfigAsyncCalled <- struct{}{}
		},
	}); err != nil {
		t.Fatal(err)
	}
	defer ext.Shutdown()

	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       "app1",
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, appctype.Conn25PoolsAttr{}, []string{})
	ext.conn25.reconfig(mustConfig(t, sn))

	// Build the assignment by hand rather than reserving one, so that it never
	// goes through addrsCh and sendLoop can't race us for it. That means
	// stamping the generation ourselves, the way reserveAddresses would have.
	c := ext.conn25.client
	as := &addrs{
		dst:        netip.MustParseAddr("1.2.3.4"),
		magic:      netip.MustParseAddr("100.64.0.0"),
		generation: c.currentGeneration(),
		connectorAddr: connectorAddr{
			transit: netip.MustParseAddr("169.254.0.1"),
			node:    connectorPeer,
			token:   "test-token",
		},
		domain: "example.com.",
		app:    "app1",
	}
	if err := c.assignments.insert(as); err != nil {
		t.Fatalf("error inserting address assignment: %v", err)
	}

	// Control: at the current generation the assignment is sent and applied.
	if err := ext.handleAddressAssignments(context.Background(), []addrs{*as}); err != nil {
		t.Fatalf("handling a current address assignment: %v", err)
	}
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for connector to receive request")
	}
	select {
	case <-authReconfigAsyncCalled:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for AuthReconfigAsync to be called")
	}
	if _, ok := c.lookupTransitIPsByConnID(connectorPeer.ID()); !ok {
		t.Fatal("control assignment did not register a transit IP for the connector")
	}

	// After a reset the same assignment is stale: no request, no mapping, and
	// no error for sendLoop to surface.
	expectStale.Store(true)
	c.reset()
	if err := ext.handleAddressAssignments(context.Background(), []addrs{*as}); err != nil {
		t.Errorf("handling an assignment from before the reset: got error %v, want nil", err)
	}
	if _, ok := c.lookupTransitIPsByConnID(connectorPeer.ID()); ok {
		t.Error("connector from before the reset got transit IPs registered")
	}
	select {
	case <-authReconfigAsyncCalled:
		t.Error("AuthReconfigAsync called for an assignment from before the reset")
	default:
	}
}

func parseResponse(t *testing.T, buf []byte) (answers, authorities, additionals []dnsmessage.Resource) {
	t.Helper()
	var p dnsmessage.Parser
	header, err := p.Start(buf)
	if err != nil {
		t.Fatalf("parsing DNS response: %v", err)
	}
	if header.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("RCode want: %v, got: %v", dnsmessage.RCodeSuccess, header.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("skipping questions: %v", err)
	}
	answers, err = p.AllAnswers()
	if err != nil {
		t.Fatalf("reading answers: %v", err)
	}
	authorities, err = p.AllAuthorities()
	if err != nil {
		t.Fatalf("reading authorities: %v", err)
	}
	additionals, err = p.AllAdditionals()
	if err != nil {
		t.Fatalf("reading additionals: %v", err)
	}
	return answers, authorities, additionals
}

func compareToRecords(t *testing.T, resources []dnsmessage.Resource, want []netip.Addr) {
	t.Helper()
	var got []netip.Addr
	for _, r := range resources {
		if b, ok := r.Body.(*dnsmessage.AResource); ok {
			got = append(got, netip.AddrFrom4(b.A))
		} else if b, ok := r.Body.(*dnsmessage.AAAAResource); ok {
			got = append(got, netip.AddrFrom16(b.AAAA))
		}
	}
	if diff := cmp.Diff(want, got, cmpopts.EquateComparable(netip.Addr{})); diff != "" {
		t.Fatalf("A/AAAA records mismatch (-want +got):\n%s", diff)
	}
}

func assertParsesToAnswers(want []netip.Addr) func(t *testing.T, bs []byte) {
	return func(t *testing.T, bs []byte) {
		t.Helper()
		answers, _, _ := parseResponse(t, bs)
		compareToRecords(t, answers, want)
	}
}

func assertNoAuthoritiesOrAdditionals(t *testing.T, bs []byte) {
	t.Helper()
	_, authorities, additionals := parseResponse(t, bs)
	if len(authorities) != 0 {
		t.Errorf("got %d authority records, want 0: %v", len(authorities), authorities)
	}
	if len(additionals) != 0 {
		t.Errorf("got %d additional records, want 0: %v", len(additionals), additionals)
	}
}

func assertSectionMatches(t *testing.T, what string, got, want []dnsmessage.Resource) {
	t.Helper()
	opts := []cmp.Option{
		cmpopts.IgnoreFields(dnsmessage.ResourceHeader{}, "Length"),
		cmp.Comparer(func(a, b dnsmessage.Name) bool { return a.String() == b.String() }),
	}
	if diff := cmp.Diff(want, got, opts...); diff != "" {
		t.Errorf("%s section mismatch (-want +got):\n%s", what, diff)
	}
}

func TestMapDNSResponseRewritesResponses(t *testing.T) {
	configuredDomain := "example.com"
	domainName := configuredDomain + "."
	dnsMessageName := dnsmessage.MustNewName(domainName)
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       "app1",
		Connectors: []string{"tag:connector"},
		Domains:    []string{configuredDomain},
		Mode:       appctype.MagicIP,
	}}, appctype.Conn25PoolsAttr{
		V4MagicIPPool:   []netipx.IPRange{v4RangeFrom("0", "10")},
		V4TransitIPPool: []netipx.IPRange{v4RangeFrom("40", "50")},
		V6MagicIPPool:   []netipx.IPRange{netipx.IPRangeFrom(netip.MustParseAddr("2606:4700::6812:100"), netip.MustParseAddr("2606:4700::6812:1ff"))},
		V6TransitIPPool: []netipx.IPRange{netipx.IPRangeFrom(netip.MustParseAddr("2606:4700::6813:100"), netip.MustParseAddr("2606:4700::6813:1ff"))},
	}, []string{})

	cfg := mustConfig(t, sn)

	assertBytes := func(want []byte) func(t *testing.T, bs []byte) {
		return func(t *testing.T, bs []byte) {
			t.Helper()
			if diff := cmp.Diff(want, bs); diff != "" {
				t.Fatalf("bytes mismatch (-want +got):\n%s", diff)
			}
		}
	}
	assertServFail := func(t *testing.T, bs []byte) {
		var p dnsmessage.Parser
		header, err := p.Start(bs)
		if err != nil {
			t.Fatalf("parsing DNS response: %v", err)
		}
		if header.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("RCode want: %v, got: %v", dnsmessage.RCodeServerFailure, header.RCode)
		}
		// A SERVFAIL we synthesize echoes the question and nothing else.
		if err := p.SkipAllQuestions(); err != nil {
			t.Fatalf("skipping questions: %v", err)
		}
		answers, err := p.AllAnswers()
		if err != nil {
			t.Fatalf("reading answers: %v", err)
		}
		if len(answers) != 0 {
			t.Errorf("got %d answers, want 0: %v", len(answers), answers)
		}
		authorities, err := p.AllAuthorities()
		if err != nil {
			t.Fatalf("reading authorities: %v", err)
		}
		if len(authorities) != 0 {
			t.Errorf("got %d authority records, want 0: %v", len(authorities), authorities)
		}
		additionals, err := p.AllAdditionals()
		if err != nil {
			t.Fatalf("reading additionals: %v", err)
		}
		if len(additionals) != 0 {
			t.Errorf("got %d additional records, want 0: %v", len(additionals), additionals)
		}
	}

	ipv6ResponseUnhandledDomain := makeV6DNSResponse(t, "tailscale.com.", []*dnsmessage.AAAAResource{
		{AAAA: netip.MustParseAddr("2606:4700::6812:1a78").As16()},
		{AAAA: netip.MustParseAddr("2606:4700::6812:1b78").As16()},
	})

	ipv4ResponseUnhandledDomain := makeDNSResponse(t, "tailscale.com.", []*dnsmessage.AResource{
		{A: netip.MustParseAddr("1.2.3.4").As4()},
		{A: netip.MustParseAddr("5.6.7.8").As4()},
	})

	for _, tt := range []struct {
		name     string
		toMap    *resolver.Response
		assertFx func(*testing.T, []byte)
	}{
		{
			name:     "unparseable",
			toMap:    &resolver.Response{Bs: []byte{1, 2, 3, 4}},
			assertFx: assertBytes([]byte{1, 2, 3, 4}),
		},
		{
			name: "maps-multi-typea-answers",
			toMap: makeDNSResponse(t, domainName, []*dnsmessage.AResource{
				{A: netip.MustParseAddr("1.2.3.4").As4()},
				{A: netip.MustParseAddr("5.6.7.8").As4()},
			}),
			assertFx: assertParsesToAnswers(
				[]netip.Addr{
					netip.MustParseAddr("100.64.0.0"),
					netip.MustParseAddr("100.64.0.1"),
				},
			),
		},
		{
			name: "ipv6-multiple",
			toMap: makeV6DNSResponse(t, domainName, []*dnsmessage.AAAAResource{
				{AAAA: netip.MustParseAddr("2606:4700::6812:1a78").As16()},
				{AAAA: netip.MustParseAddr("2606:4700::6812:1b78").As16()},
			}),
			assertFx: assertParsesToAnswers(
				[]netip.Addr{
					netip.MustParseAddr("2606:4700::6812:100"),
					netip.MustParseAddr("2606:4700::6812:101"),
				},
			),
		},
		{
			name:     "not-our-domain",
			toMap:    ipv4ResponseUnhandledDomain,
			assertFx: assertBytes(ipv4ResponseUnhandledDomain.Bs),
		},
		{
			name:     "ipv6-not-our-domain",
			toMap:    ipv6ResponseUnhandledDomain,
			assertFx: assertBytes(ipv6ResponseUnhandledDomain.Bs),
		},
		{
			name: "case-insensitive",
			toMap: makeDNSResponse(t, "eXample.com.", []*dnsmessage.AResource{
				{A: netip.MustParseAddr("1.2.3.4").As4()},
				{A: netip.MustParseAddr("5.6.7.8").As4()},
			}),
			assertFx: assertParsesToAnswers(
				[]netip.Addr{
					netip.MustParseAddr("100.64.0.0"),
					netip.MustParseAddr("100.64.0.1"),
				},
			),
		},
		{
			name: "unhandled-keeps-authority-and-additional-sections",
			toMap: makeDNSResponse(t, "tailscale.com.", []*dnsmessage.AResource{
				{A: netip.MustParseAddr("1.2.3.4").As4()},
				{A: netip.MustParseAddr("5.6.7.8").As4()},
			}),
			assertFx: func(t *testing.T, bs []byte) {
				// Both sections come from makeDNSResponse and survive
				// untouched, the EDNS0 OPT record included.
				_, authorities, additionals := parseResponse(t, bs)
				assertSectionMatches(t, "authority", authorities, authoritySectionFor(dnsmessage.MustNewName("tailscale.com.")))
				assertSectionMatches(t, "additional", additionals, additionalSection())
			},
		},
		{
			name: "handled-strips-authority-and-additional-sections",
			toMap: makeDNSResponse(t, domainName, []*dnsmessage.AResource{
				{A: netip.MustParseAddr("1.2.3.4").As4()},
				{A: netip.MustParseAddr("5.6.7.8").As4()},
			}),
			assertFx: assertNoAuthoritiesOrAdditionals,
		},
		{
			name: "servfail-when-we-should-handle-but-cant",
			// An A response for domainName holding one answer and one
			// additional record, cut short mid-answer so that the parsing of
			// it breaks after we have decided we should handle it.
			// Frozen like this so that it doesn't depend on the implementation of dnsmessage.
			toMap: &resolver.Response{
				Bs:      []byte{0, 1, 132, 0, 0, 1, 0, 1, 0, 0, 0, 1, 7, 101, 120, 97, 109, 112, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1, 192, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3},
				DoHMeta: testPeerAPIDoHMeta(t, testConnectorAddr, testAppName, nil),
			},
			assertFx: assertServFail,
		},
		{
			name: "answer-domain-mismatch",
			toMap: makeDNSResponseForSections(
				t,
				[]dnsmessage.Question{
					{
						Name:  dnsMessageName,
						Type:  dnsmessage.TypeA,
						Class: dnsmessage.ClassINET,
					},
				},
				[]dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsmessage.MustNewName("tailscale.com."),
							Type:  dnsmessage.TypeA,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.AResource{A: netip.MustParseAddr("1.2.3.4").As4()},
					},
				},
				nil,
			),
			assertFx: assertParsesToAnswers(nil),
		},
		{
			name: "cname-resolves-to-magic-ip",
			toMap: makeDNSResponseForSections(
				t,
				[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
				[]dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsMessageName,
							Type:  dnsmessage.TypeCNAME,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("a.example.com.")},
					},
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsmessage.MustNewName("a.example.com."),
							Type:  dnsmessage.TypeCNAME,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("b.example.com.")},
					},
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsmessage.MustNewName("b.example.com."),
							Type:  dnsmessage.TypeCNAME,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("c.example.com.")},
					},
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsmessage.MustNewName("c.example.com."),
							Type:  dnsmessage.TypeA,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.AResource{A: netip.MustParseAddr("1.2.3.4").As4()},
					},
				},
				nil,
			),
			assertFx: assertParsesToAnswers([]netip.Addr{netip.MustParseAddr("100.64.0.0")}),
		},
		{
			name: "cname-aaaa-resolves-to-magic-ip",
			toMap: makeDNSResponseForSections(
				t,
				[]dnsmessage.Question{
					{
						Name:  dnsMessageName,
						Type:  dnsmessage.TypeAAAA,
						Class: dnsmessage.ClassINET,
					},
				},
				[]dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsMessageName,
							Type:  dnsmessage.TypeCNAME,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("cdn.example.net.")},
					},
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsmessage.MustNewName("cdn.example.net."),
							Type:  dnsmessage.TypeAAAA,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2606:4700::6812:1a78").As16()},
					},
				},
				nil,
			),
			assertFx: assertParsesToAnswers([]netip.Addr{netip.MustParseAddr("2606:4700::6812:100")}),
		},
		{
			name: "cname-broken-chain-skips-answer",
			toMap: makeDNSResponseForSections(
				t,
				[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
				[]dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsMessageName,
							Type:  dnsmessage.TypeCNAME,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("cdn.example.net.")},
					},
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsmessage.MustNewName("unrelated.com."),
							Type:  dnsmessage.TypeA,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.AResource{A: netip.MustParseAddr("1.2.3.4").As4()},
					},
				},
				nil,
			),
			assertFx: assertParsesToAnswers(nil),
		},
		{
			name: "cname-multi-source-same-target",
			toMap: makeDNSResponseForSections(
				t,
				[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
				[]dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsMessageName,
							Type:  dnsmessage.TypeCNAME,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("z.example.com.")},
					},
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsmessage.MustNewName("a.example.com."),
							Type:  dnsmessage.TypeCNAME,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("z.example.com.")},
					},
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsmessage.MustNewName("z.example.com."),
							Type:  dnsmessage.TypeA,
							Class: dnsmessage.ClassINET,
						},
						Body: &dnsmessage.AResource{A: netip.MustParseAddr("1.2.3.4").As4()},
					},
				},
				nil,
			),
			assertFx: assertParsesToAnswers([]netip.Addr{netip.MustParseAddr("100.64.0.0")}),
		},
		{
			name: "https-record-strips-address-hints",
			toMap: makeDNSResponseForAllSections(
				t,
				[]dnsmessage.Question{{Name: dnsMessageName, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}},
				[]dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{
							Name:  dnsMessageName,
							Type:  dnsmessage.TypeHTTPS,
							Class: dnsmessage.ClassINET,
							TTL:   300,
						},
						Body: &dnsmessage.HTTPSResource{
							SVCBResource: dnsmessage.SVCBResource{
								Priority: 1,
								Target:   dnsMessageName,
								Params: []dnsmessage.SVCParam{
									{Key: dnsmessage.SVCParamALPN, Value: []byte{0x02, 'h', '2'}},
									{Key: dnsmessage.SVCParamIPv4Hint, Value: netip.MustParseAddr("1.2.3.4").AsSlice()},
									{Key: dnsmessage.SVCParamIPv6Hint, Value: netip.MustParseAddr("2606:4700::6812:1a78").AsSlice()},
								},
							},
						},
					},
				},
				authoritySectionFor(dnsMessageName),
				additionalSection(),
			),
			assertFx: func(t *testing.T, bs []byte) {
				want := []dnsmessage.HTTPSResource{
					{
						SVCBResource: dnsmessage.SVCBResource{
							Priority: 1,
							Target:   dnsMessageName,
							Params: []dnsmessage.SVCParam{
								{Key: dnsmessage.SVCParamALPN, Value: []byte{0x02, 'h', '2'}},
							},
						},
					},
				}
				answers, _, _ := parseResponse(t, bs)
				var got []dnsmessage.HTTPSResource
				for _, r := range answers {
					if b, ok := r.Body.(*dnsmessage.HTTPSResource); ok {
						got = append(got, *b)
					}
				}
				if diff := cmp.Diff(want, got); diff != "" {
					t.Fatalf("HTTPS records mismatch (-want +got):\n%s", diff)
				}
				// The HTTPS rewrite rebuilds the message too, so neither
				// upstream section survives.
				assertNoAuthoritiesOrAdditionals(t, bs)
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn25(logger.Discard)
			c.reconfig(cfg)
			ext := &extension{
				conn25: c,
				host: &testHost{
					nb: &testNodeBackend{peers: []tailcfg.NodeView{testConnectorPeer}},
				},
			}
			bs := ext.mapDNSResponse(tt.toMap)
			tt.assertFx(t, bs)
		})
	}
}

// TestMapDNSResponseDropsUnhandledTypes asserts that for a configured domain,
// every DNS record type dnsmessage supports other than the ones we handle is
// dropped: the response is returned with the question echoed and nothing else,
// so the upstream authority and additional sections go away with the answers.
func TestMapDNSResponseDropsUnhandledTypes(t *testing.T) {
	configuredDomain := "example.com"
	dnsMessageName := dnsmessage.MustNewName(configuredDomain + ".")
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       "app1",
		Connectors: []string{"tag:connector"},
		Domains:    []string{configuredDomain},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, []string{})
	cfg := mustConfig(t, sn)

	unhandled := []struct {
		typ  dnsmessage.Type
		body dnsmessage.ResourceBody
	}{
		{dnsmessage.TypeNS, &dnsmessage.NSResource{NS: dnsMessageName}},
		{dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: dnsMessageName}},
		{dnsmessage.TypeSOA, &dnsmessage.SOAResource{NS: dnsMessageName, MBox: dnsMessageName, Serial: 1}},
		{dnsmessage.TypePTR, &dnsmessage.PTRResource{PTR: dnsMessageName}},
		{dnsmessage.TypeOPT, &dnsmessage.OPTResource{}},
		{dnsmessage.TypeSVCB, &dnsmessage.SVCBResource{Priority: 1, Target: dnsMessageName}},
		// An ANY question can be answered with address records, so it is not written through either
		{dnsmessage.TypeALL, &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}}},
		// An RR type we've never looked at fails closed rather than being written through.
		{dnsmessage.Type(1234), &dnsmessage.UnknownResource{Type: dnsmessage.Type(1234), Data: []byte{1, 2, 3}}},
	}
	for _, tt := range unhandled {
		t.Run(tt.typ.String(), func(t *testing.T) {
			answerType := tt.typ
			if tt.typ == dnsmessage.TypeALL {
				answerType = dnsmessage.TypeA
			}
			toMap := makeDNSResponseForAllSections(
				t,
				[]dnsmessage.Question{{Name: dnsMessageName, Type: tt.typ, Class: dnsmessage.ClassINET}},
				[]dnsmessage.Resource{
					{
						Header: dnsmessage.ResourceHeader{Name: dnsMessageName, Type: answerType, Class: dnsmessage.ClassINET, TTL: 300},
						Body:   tt.body,
					},
				},
				authoritySectionFor(dnsMessageName),
				additionalSection(),
			)
			c := newConn25(logger.Discard)
			c.reconfig(cfg)
			ext := &extension{
				conn25: c,
				host: &testHost{
					nb: &testNodeBackend{peers: []tailcfg.NodeView{testConnectorPeer}},
				},
			}
			bs := ext.mapDNSResponse(toMap)
			answers, _, _ := parseResponse(t, bs)
			if len(answers) != 0 {
				t.Fatalf("expected response to be dropped (0 answers), got %d: %v", len(answers), answers)
			}
			assertNoAuthoritiesOrAdditionals(t, bs)
		})
	}
}

// TestMapDNSResponseWritesThroughNonAddressTypes checks that a question type
// the we write through is answered with the upstream records
// rather than an empty answer section. Such a response is passed through
// untouched, so it keeps its authority and additional sections.
func TestMapDNSResponseWritesThroughNonAddressTypes(t *testing.T) {
	configuredDomain := "example.com"
	dnsMessageName := dnsmessage.MustNewName(configuredDomain + ".")
	targetName := dnsmessage.MustNewName("target.example.net.")
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       "app1",
		Connectors: []string{"tag:connector"},
		Domains:    []string{configuredDomain},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, []string{})
	cfg := mustConfig(t, sn)

	writtenThrough := []struct {
		name string
		typ  dnsmessage.Type
		body dnsmessage.ResourceBody
	}{
		{"MX", dnsmessage.TypeMX, &dnsmessage.MXResource{Pref: 10, MX: targetName}},
		{"TXT", dnsmessage.TypeTXT, &dnsmessage.TXTResource{TXT: []string{"hello"}}},
		{"SRV", dnsmessage.TypeSRV, &dnsmessage.SRVResource{Priority: 1, Weight: 1, Port: 443, Target: targetName}},
		{"NAPTR", dnsmessage.Type(35), &dnsmessage.UnknownResource{Type: dnsmessage.Type(35), Data: []byte{1, 2, 3}}},
	}
	for _, tt := range writtenThrough {
		t.Run(tt.name, func(t *testing.T) {
			hdr := dnsmessage.ResourceHeader{Name: dnsMessageName, Type: tt.typ, Class: dnsmessage.ClassINET, TTL: 300}
			toMap := makeDNSResponseForAllSections(
				t,
				[]dnsmessage.Question{{Name: dnsMessageName, Type: tt.typ, Class: dnsmessage.ClassINET}},
				[]dnsmessage.Resource{{Header: hdr, Body: tt.body}},
				authoritySectionFor(dnsMessageName),
				additionalSection(),
			)
			c := newConn25(logger.Discard)
			c.reconfig(cfg)
			ext := &extension{
				conn25: c,
				host: &testHost{
					nb: &testNodeBackend{peers: []tailcfg.NodeView{testConnectorPeer}},
				},
			}

			mapped := ext.mapDNSResponse(toMap)
			if diff := cmp.Diff(toMap.Bs, mapped); diff != "" {
				t.Errorf("response was not written through unchanged (-want +got):\n%s", diff)
			}
			answers, authorities, additionals := parseResponse(t, mapped)
			if len(answers) != 1 {
				t.Fatalf("got %d answers, want 1: %v", len(answers), answers)
			}
			if got := answers[0].Header.Type; got != tt.typ {
				t.Errorf("answer type got %v, want %v", got, tt.typ)
			}
			if got := answers[0].Header.Name.String(); got != dnsMessageName.String() {
				t.Errorf("answer name got %q, want %q", got, dnsMessageName.String())
			}
			if got := answers[0].Header.TTL; got != 300 {
				t.Errorf("answer TTL got %d, want 300", got)
			}
			if diff := cmp.Diff(tt.body, answers[0].Body); diff != "" {
				t.Errorf("answer body mismatch (-want +got):\n%s", diff)
			}
			// The upstream authority and additional sections survive intact,
			// including the EDNS0 OPT record a rewrite would have dropped.
			assertSectionMatches(t, "authority", authorities, authoritySectionFor(dnsMessageName))
			assertSectionMatches(t, "additional", additionals, additionalSection())
		})
	}
}

func TestTokensFromHeader(t *testing.T) {
	for _, tt := range []struct {
		name  string
		lines []string
		want  map[netip.Addr]string
	}{
		{
			name: "none",
		},
		{
			name:  "one-per-address",
			lines: []string{"1.2.3.4 tokenA", "2606:4700::1 tokenB"},
			want: map[netip.Addr]string{
				netip.MustParseAddr("1.2.3.4"):      "tokenA",
				netip.MustParseAddr("2606:4700::1"): "tokenB",
			},
		},
		{
			name:  "surrounding-whitespace-tolerated",
			lines: []string{"  1.2.3.4 tokenA\t"},
			want:  map[netip.Addr]string{netip.MustParseAddr("1.2.3.4"): "tokenA"},
		},
		{
			name: "malformed-lines-dropped",
			lines: []string{
				"1.2.3.4",              // no token
				"1.2.3.5 ",             // empty token
				"notanaddr tokenA",     // unparseable address
				"1.2.3.6 tokenA extra", // more than one token
				"",
				"1.2.3.7 tokenB", // the one good line
			},
			want: map[netip.Addr]string{netip.MustParseAddr("1.2.3.7"): "tokenB"},
		},
		{
			name:  "last-line-for-an-address-wins",
			lines: []string{"1.2.3.4 tokenA", "1.2.3.4 tokenB"},
			want:  map[netip.Addr]string{netip.MustParseAddr("1.2.3.4"): "tokenB"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			hdr := http.Header{}
			for _, line := range tt.lines {
				hdr.Add(TokenHeader, line)
			}
			got := tokensFromHeader(hdr)
			if diff := cmp.Diff(tt.want, got, cmpopts.EquateComparable(netip.Addr{})); diff != "" {
				t.Errorf("tokens diff (-want, +got):\n%s", diff)
			}
		})
	}
}

func TestMapDNSResponseStoresConnectorAndToken(t *testing.T) {
	const domain = "example.com."
	ipOne := netip.MustParseAddr("1.0.0.1")
	ipTwo := netip.MustParseAddr("1.0.0.2")
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       testAppName,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)

	c := newConn25(logger.Discard)
	c.reconfig(mustConfig(t, sn))

	ext := &extension{
		conn25: c,
		host: &testHost{
			nb: &testNodeBackend{peers: []tailcfg.NodeView{testConnectorPeer}},
		},
	}

	res := makeDNSResponse(t, domain, []*dnsmessage.AResource{
		{A: ipOne.As4()},
		{A: ipTwo.As4()},
	})
	// Only ipOne gets a token: a connector may issue fewer tokens than it has
	// answers, and that must not stop the rest of the response being rewritten.
	// A missing token means that the empty string is sent later when registering
	// the TransitIP with the connector, which is fine. It's up to the connector
	// to accept or reject that token.
	res.DoHMeta = testPeerAPIDoHMeta(t, testConnectorAddr, testAppName, map[netip.Addr]string{
		ipOne: "tokenForIPOne",
	})

	ext.mapDNSResponse(res)

	for _, tt := range []struct {
		dst       netip.Addr
		wantToken string
	}{
		{dst: ipOne, wantToken: "tokenForIPOne"},
		{dst: ipTwo, wantToken: ""},
	} {
		as, ok := c.client.assignments.lookupByDomainDst(domain, tt.dst)
		if !ok {
			t.Fatalf("no assignment for %v", tt.dst)
		}
		if got := as.connectorAddr.token; got != tt.wantToken {
			t.Errorf("token for %v: got %q, want %q", tt.dst, got, tt.wantToken)
		}
		if got := as.connectorAddr.node.StableID(); got != testConnectorPeer.StableID() {
			t.Errorf("connector for %v: got %q, want %q", tt.dst, got, testConnectorPeer.StableID())
		}
	}
}

func TestMapDNSResponseUpdatesToken(t *testing.T) {
	const domain = "example.com."
	dst := netip.MustParseAddr("1.0.0.1")
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       testAppName,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)

	c := newConn25(logger.Discard)
	c.reconfig(mustConfig(t, sn))
	nb := &testNodeBackend{peers: []tailcfg.NodeView{testConnectorPeer}}
	ext := &extension{
		conn25: c,
		host: &testHost{
			nb: nb,
		},
	}

	makeRes := func(connectorAddr netip.Addr, token string) *resolver.Response {
		res := makeDNSResponse(t, domain, []*dnsmessage.AResource{{A: dst.As4()}})
		res.DoHMeta = testPeerAPIDoHMeta(t, connectorAddr, testAppName, map[netip.Addr]string{dst: token})
		return res
	}

	ext.mapDNSResponse(makeRes(testConnectorAddr, "firstToken"))
	first, ok := c.client.assignments.lookupByDomainDst(domain, dst)
	if !ok {
		t.Fatal("no assignment after first response")
	}
	if got := first.connectorAddr.node.StableID(); got != testConnectorPeer.StableID() {
		t.Errorf("stored connector after first request: got %q, want %q", got, testConnectorPeer.StableID())
	}

	ext.mapDNSResponse(makeRes(testConnectorAddr, "secondToken"))
	second, ok := c.client.assignments.lookupByDomainDst(domain, dst)
	if !ok {
		t.Fatal("no assignment after second response")
	}
	if first != second {
		t.Fatalf("want the same assignment to be extended, got a new one")
	}
	if got := second.connectorAddr.token; got != "secondToken" {
		t.Errorf("token: got %q, want %q", got, "secondToken")
	}
	if got := second.connectorAddr.node.StableID(); got != testConnectorPeer.StableID() {
		t.Errorf("stored connector after second request: got %q, want %q", got, testConnectorPeer.StableID())
	}

	// TODO(tailscale/corp#50318): Getting the response from a different connector peer for the same
	// domain and dst that is already stored, is ignored for now
	// until multi-connector support.
	otherConnectorAddr := netip.MustParseAddr("100.64.25.25")
	nb.peers = []tailcfg.NodeView{(&tailcfg.Node{
		ID:        tailcfg.NodeID(25),
		StableID:  tailcfg.StableNodeID("otherTestConnectorStableID"),
		Addresses: []netip.Prefix{netip.PrefixFrom(otherConnectorAddr, otherConnectorAddr.BitLen())},
		Hostinfo:  (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
		Online:    new(true),
	}).View()}
	ext.mapDNSResponse(makeRes(otherConnectorAddr, "tokenFromOtherConnector"))
	third, ok := c.client.assignments.lookupByDomainDst(domain, dst)
	if !ok {
		t.Fatal("no assignment after third response")
	}
	if second != third {
		t.Fatalf("want the same assignment to be extended, got a new one")
	}
	if got := third.connectorAddr.token; got != "secondToken" {
		t.Errorf("stored token after response from other connector: got %q, want %q", got, "secondToken")
	}
	if got := third.connectorAddr.node.StableID(); got != testConnectorPeer.StableID() {
		t.Errorf("stored connector after third request: got %q, want %q", got, testConnectorPeer.StableID())
	}
}

// TestMapDNSResponsePassesThroughUnattributableResponses asserts that
// mapDNSResponse only rewrites a response it can attribute to a connector.
// TODO(tailscale/corp#50408): update to also validate app in request to configured apps.
func TestMapDNSResponsePassesThroughUnattributableResponses(t *testing.T) {
	const domain = "example.com."
	dst := netip.MustParseAddr("1.0.0.1")
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       testAppName,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)

	for _, tt := range []struct {
		name string
		meta func(t *testing.T) *resolver.DoHMetadata
	}{
		{
			name: "no-peerapi-metadata",
			meta: func(_ *testing.T) *resolver.DoHMetadata { return nil },
		},
		{
			name: "no-request-url",
			meta: func(_ *testing.T) *resolver.DoHMetadata {
				return &resolver.DoHMetadata{ResponseHeader: http.Header{}}
			},
		},
		{
			name: "doh-but-not-peer-api",
			meta: func(t *testing.T) *resolver.DoHMetadata {
				u, err := url.Parse("https://dns.doh.example/dns-query")
				if err != nil {
					t.Fatal(err)
				}
				return &resolver.DoHMetadata{RequestURL: u, ResponseHeader: http.Header{}}
			},
		},
		{
			name: "unknown-peer",
			meta: func(t *testing.T) *resolver.DoHMetadata {
				return testPeerAPIDoHMeta(t, netip.MustParseAddr("100.64.200.200"), testAppName, nil)
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn25(logger.Discard)
			c.reconfig(mustConfig(t, sn))
			ext := &extension{
				conn25: c,
				host: &testHost{
					nb: &testNodeBackend{peers: []tailcfg.NodeView{testConnectorPeer}},
				},
			}

			res := makeDNSResponse(t, domain, []*dnsmessage.AResource{{A: dst.As4()}})
			res.DoHMeta = tt.meta(t)

			got := ext.mapDNSResponse(res)
			if diff := cmp.Diff(res.Bs, got); diff != "" {
				t.Errorf("response was rewritten (-want, +got):\n%s", diff)
			}
			if n := len(c.client.assignments.byMagicIP); n != 0 {
				t.Errorf("want no assignments, got %d", n)
			}
		})
	}
}

func TestHandleAddressAssignmentStoresTransitIPs(t *testing.T) {
	// make a fake peer API to test against, for all peers
	peersAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v0/connector/transit-ip" {
			http.Error(w, "unexpected path", http.StatusNotFound)
			return
		}
		var req ConnectorTransitIPRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		resp := ConnectorTransitIPResponse{
			TransitIPs: []TransitIPResponse{{Code: OK}},
		}
		json.NewEncoder(w).Encode(resp)
	}))
	defer peersAPI.Close()

	connectorPeers := []tailcfg.NodeView{
		(&tailcfg.Node{
			ID:       tailcfg.NodeID(1),
			Tags:     []string{"tag:woo"},
			Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
			Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 31: 0x01})),
			Online:   new(true),
		}).View(),
		(&tailcfg.Node{
			ID:       tailcfg.NodeID(2),
			Tags:     []string{"tag:hoo"},
			Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
			Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 31: 0x02})),
			Online:   new(true),
		}).View(),
	}

	ext := &extension{
		conn25:  newConn25(logger.Discard),
		backend: newTestSafeBackend(t),
	}
	authReconfigAsyncCalled := make(chan struct{}, 1)
	if err := ext.Init(&testHost{
		nb: &testNodeBackend{
			peers: connectorPeers,
			peerAPIURLs: map[tailcfg.NodeID]string{
				connectorPeers[0].ID(): peersAPI.URL,
				connectorPeers[1].ID(): peersAPI.URL,
			},
		},
		prefs: testPrefsNotConnector,
		authReconfigAsync: func() {
			authReconfigAsyncCalled <- struct{}{}
		},
	}); err != nil {
		t.Fatal(err)
	}
	defer ext.Shutdown()

	sn := makeSelfNode(t, []appctype.AppConnectorAttr{
		{
			Name:       "app1",
			Connectors: []string{"tag:woo"},
			Domains:    []string{"woo.example.com"},
			Mode:       appctype.MagicIP,
		},
		{
			Name:       "app2",
			Connectors: []string{"tag:hoo"},
			Domains:    []string{"hoo.example.com"},
			Mode:       appctype.MagicIP,
		},
	}, appctype.Conn25PoolsAttr{}, []string{})

	cfg := mustConfig(t, sn)
	ext.conn25.reconfig(cfg)

	type lookup struct {
		connID      tailcfg.NodeID
		expectedIPs []netip.Prefix
		expectedOk  bool
	}

	transitIPs := []netip.Prefix{
		netip.MustParsePrefix("169.254.0.1/32"),
		netip.MustParsePrefix("169.254.0.2/32"),
		netip.MustParsePrefix("169.254.0.3/32"),
	}
	// Each step performs an insert on the provided addrs
	// and then does the lookups.
	steps := []struct {
		name    string
		as      *addrs
		lookups []lookup
	}{
		{
			name: "step-1-conn1-tip1",
			as: &addrs{
				dst:   netip.MustParseAddr("1.2.3.1"),
				magic: netip.MustParseAddr("100.64.0.1"),
				connectorAddr: connectorAddr{
					node:    connectorPeers[0],
					transit: transitIPs[0].Addr(),
				},
				domain: "woo.example.com.",
				app:    "app1",
			},
			lookups: []lookup{
				{
					connID: connectorPeers[0].ID(),
					expectedIPs: []netip.Prefix{
						transitIPs[0],
					},
					expectedOk: true,
				},
				{
					connID:      connectorPeers[1].ID(),
					expectedIPs: nil,
					expectedOk:  false,
				},
			},
		},
		{
			name: "step-2-conn1-tip2",
			as: &addrs{
				dst:   netip.MustParseAddr("1.2.3.2"),
				magic: netip.MustParseAddr("100.64.0.2"),
				connectorAddr: connectorAddr{
					node:    connectorPeers[0],
					transit: transitIPs[1].Addr(),
				},
				domain: "woo.example.com.",
				app:    "app1",
			},
			lookups: []lookup{
				{
					connID: connectorPeers[0].ID(),
					expectedIPs: []netip.Prefix{
						transitIPs[0],
						transitIPs[1],
					},
					expectedOk: true,
				},
			},
		},
		{
			name: "step-3-conn2-tip1",
			as: &addrs{
				dst:   netip.MustParseAddr("1.2.3.3"),
				magic: netip.MustParseAddr("100.64.0.3"),
				connectorAddr: connectorAddr{
					node:    connectorPeers[1],
					transit: transitIPs[2].Addr(),
				},
				domain: "hoo.example.com.",
				app:    "app2",
			},
			lookups: []lookup{
				{
					connID: connectorPeers[0].ID(),
					expectedIPs: []netip.Prefix{
						transitIPs[0],
						transitIPs[1],
					},
					expectedOk: true,
				},
				{
					connID: connectorPeers[1].ID(),
					expectedIPs: []netip.Prefix{
						transitIPs[2],
					},
					expectedOk: true,
				},
			},
		},
	}

	for _, tt := range steps {
		t.Run(tt.name, func(t *testing.T) {
			// Add and enqueue the addrs, and then wait for the send to complete
			// (as indicated by authReconfig being called).
			if err := ext.conn25.client.assignments.insert(tt.as); err != nil {
				t.Fatalf("error inserting address assignment: %v", err)
			}
			if err := ext.conn25.client.enqueueAddressAssignmentForTest(tt.as); err != nil {
				t.Fatalf("error enqueuing address assignment: %v", err)
			}
			select {
			case <-authReconfigAsyncCalled:
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for AuthReconfigAsync to be called")
			}

			// Check that each of the lookups behaves as expected
			for i, lu := range tt.lookups {
				got, ok := ext.conn25.client.lookupTransitIPsByConnID(lu.connID)
				if ok != lu.expectedOk {
					t.Fatalf("unexpected ok result at index %d wanted %v, got %v", i, lu.expectedOk, ok)
				}
				if diff := cmp.Diff(lu.expectedIPs, got, cmpopts.EquateComparable(netip.Prefix{})); diff != "" {
					t.Fatalf("transit IPs mismatch at index %d, (-want +got):\n%s", i, diff)
				}
			}
		})
	}
}

func TestClientPrepareNewFlowForMagicIPResolution(t *testing.T) {
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{Name: "app1", Mode: appctype.MagicIP}}, appctype.Conn25PoolsAttr{
		V4MagicIPPool: []netipx.IPRange{v4RangeFrom("0", "10")}, // 100.64.0.0 - 100.64.0.10
		V6MagicIPPool: []netipx.IPRange{v6RangeFrom("0", "10")},
	}, []string{})
	cfg := mustConfig(t, sn)

	mappedMip := netip.MustParseAddr("100.64.0.0")
	mappedTip := netip.MustParseAddr("169.0.0.0")
	unmappedMip := netip.MustParseAddr("100.64.0.1")
	nonMip := netip.MustParseAddr("100.64.0.11")
	dst := netip.MustParseAddr("0.0.0.1")

	v6MappedMip := netip.MustParseAddr("fd7a:115c:a1e0:a99c:0::")
	v6MappedTip := netip.MustParseAddr("fd7a:115c:a1e0:a99c:100::")
	v6UnmappedMip := netip.MustParseAddr("fd7a:115c:a1e0:a99c:1::")
	v6NonMip := netip.MustParseAddr("fd7a:115c:a1e0:a99c:11::")
	v6Dst := netip.MustParseAddr("::1")

	// connector is the connector both assignments below are made against.
	// otherConnector stands in for a different connector, to check that a
	// Transit IP registered against the wrong peer doesn't count as routable.
	connector := (&tailcfg.Node{
		ID:       tailcfg.NodeID(99),
		Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
		Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 31: 0x01})),
	}).View()
	otherConnector := (&tailcfg.Node{
		ID:       tailcfg.NodeID(98),
		Hostinfo: (&tailcfg.Hostinfo{AppConnector: opt.NewBool(true)}).View(),
		Key:      key.NodePublicFromRaw32(mem.B([]byte{0: 0xff, 31: 0x02})),
	}).View()

	for _, tt := range []struct {
		name string
		mip  netip.Addr
		// registerWith is the connector the assignments are registered against, as [client.addTransitIPForConnector]
		// would once the connector had acknowledged them.
		registerWith tailcfg.NodeView
		wantTip      netip.Addr
		wantOk       bool
		wantErr      error
	}{
		{
			name:         "not-a-magic-ip",
			mip:          nonMip,
			registerWith: connector,
			wantTip:      netip.Addr{},
			wantErr:      nil,
		},
		{
			name:         "unmapped-magic-ip",
			mip:          unmappedMip,
			registerWith: connector,
			wantTip:      netip.Addr{},
			wantErr:      ErrUnmappedMagicIP,
		},
		{
			name:         "mapped-magic-ip",
			mip:          mappedMip,
			registerWith: connector,
			wantTip:      mappedTip,
			wantOk:       true,
			wantErr:      nil,
		},
		{
			name:    "mapped-magic-ip-not-registered",
			mip:     mappedMip,
			wantTip: netip.Addr{},
			wantErr: ErrTransitIPNotRoutable,
		},
		{
			name:         "mapped-magic-ip-registered-with-other-connector",
			mip:          mappedMip,
			registerWith: otherConnector,
			wantTip:      netip.Addr{},
			wantErr:      ErrTransitIPNotRoutable,
		},
		{
			name:         "v6-not-magic",
			mip:          v6NonMip,
			registerWith: connector,
			wantTip:      netip.Addr{},
			wantErr:      nil,
		},
		{
			name:         "v6-unmapped-magic-ip",
			mip:          v6UnmappedMip,
			registerWith: connector,
			wantTip:      netip.Addr{},
			wantErr:      ErrUnmappedMagicIP,
		},
		{
			name:         "v6-mapped-magic-ip",
			mip:          v6MappedMip,
			registerWith: connector,
			wantTip:      v6MappedTip,
			wantOk:       true,
			wantErr:      nil,
		},
		{
			name:    "v6-mapped-magic-ip-not-registered",
			mip:     v6MappedMip,
			wantTip: netip.Addr{},
			wantErr: ErrTransitIPNotRoutable,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn25(t.Logf)
			c.reconfig(cfg)

			assignments := []*addrs{
				{
					magic: mappedMip,
					connectorAddr: connectorAddr{
						transit: mappedTip,
						node:    connector,
					},
					dst:        dst,
					generation: c.client.currentGeneration(),
				},
				{
					magic: v6MappedMip,
					connectorAddr: connectorAddr{
						transit: v6MappedTip,
						node:    connector,
					},
					dst:        v6Dst,
					generation: c.client.currentGeneration(),
				},
			}
			for _, as := range assignments {
				if err := c.client.assignments.insert(as); err != nil {
					t.Fatal(err)
				}
				if !tt.registerWith.Valid() {
					continue
				}
				forConnector := *as
				forConnector.connectorAddr.node = tt.registerWith
				if err := c.client.addTransitIPForConnector(forConnector); err != nil {
					t.Fatal(err)
				}
			}

			ref, ok, err := c.ClientPrepareNewFlowForMagicIP(tt.mip)
			if ok {
				defer ref.Release()
			}
			if tip := ref.TransitIP(); tip != tt.wantTip {
				t.Fatalf("checking transit ip: want %v, got %v", tt.wantTip, tip)
			}
			if ok != tt.wantOk {
				t.Fatalf("checking ok: want %v, got %v", tt.wantOk, ok)
			}
			if err != tt.wantErr {
				t.Fatalf("checking error: want %v, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestConnectorRealIPForTransitIPConnection(t *testing.T) {
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{Name: "app1", Mode: appctype.MagicIP}}, appctype.Conn25PoolsAttr{
		V4TransitIPPool: []netipx.IPRange{v4RangeFrom("40", "50")}, // 100.64.0.40 - 100.64.0.50
	}, []string{})
	cfg := mustConfig(t, sn)

	mappedSrc := netip.MustParseAddr("100.0.0.1")
	unmappedSrc := netip.MustParseAddr("100.0.0.2")
	mappedTip := netip.MustParseAddr("100.64.0.41")
	unmappedTip := netip.MustParseAddr("100.64.0.42")
	nonTip := netip.MustParseAddr("100.0.0.3")
	mappedMip := netip.MustParseAddr("100.64.0.1")
	for _, tt := range []struct {
		name    string
		src     netip.Addr
		tip     netip.Addr
		wantMip netip.Addr
		wantErr error
	}{
		{
			name:    "not-a-transit-ip-unmapped-src",
			src:     unmappedSrc,
			tip:     nonTip,
			wantMip: netip.Addr{},
			wantErr: nil,
		},
		{
			name:    "not-a-transit-ip-mapped-src",
			src:     mappedSrc,
			tip:     nonTip,
			wantMip: netip.Addr{},
			wantErr: nil,
		},
		{
			name:    "unmapped-src-transit-ip",
			src:     unmappedSrc,
			tip:     unmappedTip,
			wantMip: netip.Addr{},
			wantErr: ErrUnmappedSrcAndTransitIP,
		},
		{
			name:    "unmapped-tip-transit-ip",
			src:     mappedSrc,
			tip:     unmappedTip,
			wantMip: netip.Addr{},
			wantErr: ErrUnmappedSrcAndTransitIP,
		},
		{
			name:    "mapped-src-and-transit-ip",
			src:     mappedSrc,
			tip:     mappedTip,
			wantMip: mappedMip,
			wantErr: nil,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn25(t.Logf)
			c.reconfig(cfg)
			c.connector.transitIPs = map[netip.Addr]map[netip.Addr]appAddr{}
			c.connector.transitIPs[mappedSrc] = map[netip.Addr]appAddr{}
			c.connector.transitIPs[mappedSrc][mappedTip] = appAddr{addr: mappedMip}
			mip, err := c.ConnectorRealIPForTransitIPConnection(tt.src, tt.tip)
			if mip != tt.wantMip {
				t.Fatalf("checking magic ip: want %v, got %v", tt.wantMip, mip)
			}
			if err != tt.wantErr {
				t.Fatalf("checking error: want %v, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestGetMagicRange(t *testing.T) {
	sn := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       "app1",
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, appctype.Conn25PoolsAttr{
		V4MagicIPPool: []netipx.IPRange{netipx.IPRangeFrom(netip.MustParseAddr("0.0.0.1"), netip.MustParseAddr("0.0.0.3"))},
		V6MagicIPPool: []netipx.IPRange{netipx.IPRangeFrom(netip.MustParseAddr("::1"), netip.MustParseAddr("::3"))},
	}, []string{})
	cfg := mustConfig(t, sn)
	c := newConn25(t.Logf)
	c.reconfig(cfg)
	ext := &extension{
		conn25: c,
	}
	mRange := ext.getMagicRange()
	somePrefixCovers := func(a netip.Addr) bool {
		for _, r := range mRange.All() {
			if r.Contains(a) {
				return true
			}
		}
		return false
	}
	ins := []string{
		"0.0.0.1",
		"0.0.0.2",
		"0.0.0.3",
		"::1",
		"::2",
		"::3",
	}
	outs := []string{
		"0.0.0.0",
		"0.0.0.4",
		"::",
		"::4",
	}
	for _, s := range ins {
		if !somePrefixCovers(netip.MustParseAddr(s)) {
			t.Fatalf("expected addr to be covered but was not: %s", s)
		}
	}
	for _, s := range outs {
		if somePrefixCovers(netip.MustParseAddr(s)) {
			t.Fatalf("expected addr to NOT be covered but WAS: %s", s)
		}
	}
}

func TestPickConnector(t *testing.T) {
	exampleApp := appctype.AppConnectorAttr{
		Name:       "example",
		Connectors: []string{"tag:example"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}

	nvWithConnectorSet := func(id tailcfg.NodeID, isConnector bool, tags ...string) tailcfg.NodeView {
		return (&tailcfg.Node{
			ID:   id,
			Tags: tags,
			Hostinfo: (&tailcfg.Hostinfo{
				AppConnector: opt.NewBool(isConnector),
				Location:     &tailcfg.Location{Priority: 100000 - int(id)},
			}).View(),
			Online: new(true),
		}).View()
	}

	nvWithOnlineSet := func(id tailcfg.NodeID, online bool, tags ...string) tailcfg.NodeView {
		return (&tailcfg.Node{
			ID:   id,
			Tags: tags,
			Hostinfo: (&tailcfg.Hostinfo{
				AppConnector: opt.NewBool(true),
				Location:     &tailcfg.Location{Priority: 100000 - int(id)},
			}).View(),
			Online: new(online),
		}).View()
	}

	nv := func(id tailcfg.NodeID, tags ...string) tailcfg.NodeView {
		return nvWithConnectorSet(id, true, tags...)
	}

	makeReport := func(ids ...tailcfg.NodeID) *routecheck.Report {
		rp := &routecheck.Report{Reachable: routecheck.NodeSet{}}
		for _, id := range ids {
			rp.Reachable[id] = routecheck.Node{ID: id}
		}
		return rp
	}

	self := (&tailcfg.Node{ID: 100}).View()

	for _, tt := range []struct {
		name       string
		candidates []tailcfg.NodeView
		app        appctype.AppConnectorAttr
		report     ipnlocal.RouteCheckReport
		want       []tailcfg.NodeView
	}{
		{
			name:       "empty-everything",
			candidates: []tailcfg.NodeView{},
			app:        appctype.AppConnectorAttr{},
			want:       nil,
		},
		{
			name:       "empty-candidates",
			candidates: []tailcfg.NodeView{},
			app:        exampleApp,
			want:       nil,
		},
		{
			name:       "empty-app",
			candidates: []tailcfg.NodeView{nv(1, "tag:example")},
			app:        appctype.AppConnectorAttr{},
			want:       nil,
		},
		{
			name:       "one-matches",
			candidates: []tailcfg.NodeView{nv(1, "tag:example")},
			app:        exampleApp,
			want:       []tailcfg.NodeView{nv(1, "tag:example")},
		},
		{
			name: "invalid-candidate",
			candidates: []tailcfg.NodeView{
				{},
				nv(1, "tag:example"),
			},
			app: exampleApp,
			want: []tailcfg.NodeView{
				nv(1, "tag:example"),
			},
		},
		{
			name: "no-host-info",
			candidates: []tailcfg.NodeView{
				(&tailcfg.Node{
					ID:   1,
					Tags: []string{"tag:example"},
				}).View(),
				nv(2, "tag:example"),
			},
			app:  exampleApp,
			want: []tailcfg.NodeView{nv(2, "tag:example")},
		},
		{
			name:       "not-a-connector",
			candidates: []tailcfg.NodeView{nvWithConnectorSet(1, false, "tag:example"), nv(2, "tag:example")},
			app:        exampleApp,
			want:       []tailcfg.NodeView{nv(2, "tag:example")},
		},
		{
			name:       "without-matches",
			candidates: []tailcfg.NodeView{nv(1, "tag:woo"), nv(2, "tag:example")},
			app:        exampleApp,
			want:       []tailcfg.NodeView{nv(2, "tag:example")},
		},
		{
			name:       "multi-tags",
			candidates: []tailcfg.NodeView{nv(1, "tag:woo", "tag:hoo"), nv(2, "tag:woo", "tag:example")},
			app:        exampleApp,
			want:       []tailcfg.NodeView{nv(2, "tag:woo", "tag:example")},
		},
		{
			name:       "multi-matches",
			candidates: []tailcfg.NodeView{nv(1, "tag:woo", "tag:hoo"), nv(2, "tag:woo", "tag:example"), nv(3, "tag:example1", "tag:example")},
			app: appctype.AppConnectorAttr{
				Name:       "example2",
				Connectors: []string{"tag:example1", "tag:example"},
				Domains:    []string{"example.com"},
				Mode:       appctype.MagicIP,
			},
			want: []tailcfg.NodeView{nv(2, "tag:woo", "tag:example"), nv(3, "tag:example1", "tag:example")},
		},
		{
			name: "bit-of-everything",
			candidates: []tailcfg.NodeView{
				nv(3, "tag:woo", "tag:hoo"),
				{},
				nv(2, "tag:woo", "tag:example"),
				nvWithConnectorSet(4, false, "tag:example"),
				nv(1, "tag:example1", "tag:example"),
				nv(7, "tag:example1", "tag:example"),
				nvWithConnectorSet(5, false),
				nv(6),
				nvWithConnectorSet(8, false, "tag:example"),
				nvWithConnectorSet(9, false),
				nvWithConnectorSet(10, false),
			},
			app: appctype.AppConnectorAttr{
				Name:       "example2",
				Connectors: []string{"tag:example1", "tag:example", "tag:example2"},
				Domains:    []string{"example.com"},
				Mode:       appctype.MagicIP,
			},
			want: []tailcfg.NodeView{
				nv(1, "tag:example1", "tag:example"),
				nv(2, "tag:woo", "tag:example"),
				nv(7, "tag:example1", "tag:example"),
			},
		},
		{
			name:       "not-online",
			candidates: []tailcfg.NodeView{nvWithOnlineSet(1, false, "tag:example"), nv(2, "tag:example")},
			app:        exampleApp,
			want:       []tailcfg.NodeView{nv(2, "tag:example")},
		},
		{
			name:       "report-replaces-online",
			candidates: []tailcfg.NodeView{nv(1, "tag:example"), nvWithOnlineSet(2, false, "tag:example")},
			app:        exampleApp,
			report:     makeReport(2),
			want:       []tailcfg.NodeView{nvWithOnlineSet(2, false, "tag:example")},
		},
		{
			name:       "report-drops-online-not-in-report",
			candidates: []tailcfg.NodeView{nv(1, "tag:example"), nv(2, "tag:example")},
			app:        exampleApp,
			report:     makeReport(1),
			want:       []tailcfg.NodeView{nv(1, "tag:example")},
		},
		{
			name:       "report-empty-drops-all",
			candidates: []tailcfg.NodeView{nv(1, "tag:example"), nv(2, "tag:example")},
			app:        exampleApp,
			report:     makeReport(),
			want:       nil,
		},
		{
			name:       "report-multiple-reachable",
			candidates: []tailcfg.NodeView{nv(2, "tag:example"), nvWithOnlineSet(1, false, "tag:example")},
			app:        exampleApp,
			report:     makeReport(1, 2),
			want:       []tailcfg.NodeView{nvWithOnlineSet(1, false, "tag:example"), nv(2, "tag:example")},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := pickConnector(&testNodeBackend{self: self, peers: tt.candidates}, tt.app, tt.report)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Fatalf("PickConnectors (-want, +got):\n%s", diff)
			}
		})
	}
}

func TestMakeNameChecker(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		domains []string
		queries map[string]bool
	}{
		{
			name:    "single-wildcard",
			domains: []string{"*.example.com"},
			queries: map[string]bool{
				"example.com":           true,
				"something.example.com": true,
				"notexample.com":        false,
				"com":                   false,
				"tailscale.com":         false,
			},
		},
		{
			name:    "single-exact",
			domains: []string{"example.com"},
			queries: map[string]bool{
				"example.com":           true,
				"something.example.com": true,
				"notexample.com":        false,
				"com":                   false,
				"tailscale.com":         false,
			},
		},
		{
			name:    "exact-and-wildcard",
			domains: []string{"example.com", "*.example.com"},
			queries: map[string]bool{
				"example.com":           true,
				"something.example.com": true,
				"notexample.com":        false,
				"com":                   false,
				"tailscale.com":         false,
			},
		},
		{
			name:    "subdomains",
			domains: []string{"a.example.com", "*.b.example.com"},
			queries: map[string]bool{
				"a.example.com":         true,
				"x.a.example.com":       true,
				"b.example.com":         true,
				"x.b.example.com":       true,
				"example.com":           false,
				"something.example.com": false,
				"notexample.com":        false,
				"com":                   false,
				"tailscale.com":         false,
				"a.com":                 false,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := appctype.AppConnectorAttr{
				Name:       "testApp",
				Domains:    tt.domains,
				Connectors: []string{"tag:connector"},
				Mode:       appctype.MagicIP,
			}

			checker := makeNameChecker(app)

			for q, want := range tt.queries {
				got := checker(q)
				if got != want {
					t.Errorf("%s: got %v, want %v", q, got, want)
				}
			}
		})
	}
}

type fakePeerAPIHandler struct {
	peerCaps tailcfg.PeerCapMap
}

func (fakePeerAPIHandler) Peer() tailcfg.NodeView {
	panic("unimplemented")
}

func (m fakePeerAPIHandler) PeerCaps() tailcfg.PeerCapMap {
	return m.peerCaps
}

func (fakePeerAPIHandler) CanDebug() bool {
	panic("unimplemented")
}

func (fakePeerAPIHandler) Self() tailcfg.NodeView {
	panic("unimplemented")
}

func (fakePeerAPIHandler) LocalBackend() *ipnlocal.LocalBackend {
	panic("unimplemented")
}

func (fakePeerAPIHandler) IsSelfUntagged() bool {
	panic("unimplemented")
}

func (fakePeerAPIHandler) RemoteAddr() netip.AddrPort {
	panic("unimplemented")
}

func (fakePeerAPIHandler) Logf(format string, a ...any) {
	panic("unimplemented")
}

func TestHandleHookReplyToDNSQueries(t *testing.T) {
	t.Parallel()

	exampleApp := appctype.AppConnectorAttr{
		Name:       "example",
		Connectors: []string{"tag:example"},
		Domains:    []string{"example.com", "*.example.com"},
		Mode:       appctype.MagicIP,
	}
	exactApp := appctype.AppConnectorAttr{
		Name:       "exact",
		Connectors: []string{"tag:exact"},
		Domains:    []string{"exact.example.net"},
		Mode:       appctype.MagicIP,
	}
	wildcardApp := appctype.AppConnectorAttr{
		Name:       "wildcard",
		Connectors: []string{"tag:wildcard"},
		Domains:    []string{"*.wildcard.example.net"},
		Mode:       appctype.MagicIP,
	}

	exampleAppPeerCap := tailcfg.PeerCapMap{
		peercap.Conn25Prefix.ToAttribute("example"): []tailcfg.RawMessage{`"*"`},
	}
	// The presence of the capability is what grants DNS resolution for the
	// app; its values restrict traffic, not queries. So even a grant that
	// permits no traffic at all still resolves. See [connector.ingressAllow]
	// for where the values are enforced.
	exampleAppPeerCapRestrictive := tailcfg.PeerCapMap{
		peercap.Conn25Prefix.ToAttribute("example"): []tailcfg.RawMessage{},
	}
	exactAppPeerCap := tailcfg.PeerCapMap{
		peercap.Conn25Prefix.ToAttribute("exact"): []tailcfg.RawMessage{`"*"`},
	}
	wildcardAppPeerCap := tailcfg.PeerCapMap{
		peercap.Conn25Prefix.ToAttribute("wildcard"): []tailcfg.RawMessage{`"*"`},
	}
	allAppPeerCap := tailcfg.PeerCapMap{
		peercap.Conn25Prefix.ToAttribute("example"):  []tailcfg.RawMessage{`"*"`},
		peercap.Conn25Prefix.ToAttribute("exact"):    []tailcfg.RawMessage{`"*"`},
		peercap.Conn25Prefix.ToAttribute("wildcard"): []tailcfg.RawMessage{`"*"`},
	}

	tests := []struct {
		name                 string
		noAdvertiseConnector bool
		apps                 []appctype.AppConnectorAttr
		tags                 []string
		peerCap              tailcfg.PeerCapMap
		noQueryString        bool
		requestedApp         string
		wantSourceAllowed    bool
		wantNameChecks       map[string]bool // does not need to be exhaustive, TestMakeNameChecker covers this more
	}{
		{
			name:              "normal",
			apps:              []appctype.AppConnectorAttr{exampleApp},
			tags:              []string{"tag:example"},
			peerCap:           exampleAppPeerCap,
			requestedApp:      "example",
			wantSourceAllowed: true,
			wantNameChecks: map[string]bool{
				"example.com":              true,
				"eXaMpLe.CoM":              true,
				"example.COM":              true,
				"EXAMPLE.com":              true,
				"test.example.com":         true,
				"TEST.Example.Com":         true,
				"TEST.example.com":         true,
				"a.b.c.d.example.com":      true,
				"notexample.com":           false,
				"example2.com":             false,
				"example.net":              false,
				"com":                      false,
				"exact.example.net":        false,
				"wildcard.example.net":     false,
				"foo.wildcard.example.net": false,
			},
		},
		{
			name:              "exact",
			apps:              []appctype.AppConnectorAttr{exactApp},
			tags:              []string{"tag:exact"},
			peerCap:           exactAppPeerCap,
			requestedApp:      "exact",
			wantSourceAllowed: true,
			wantNameChecks: map[string]bool{
				"example.com":                 false,
				"net":                         false,
				"exact.example.net":           true,
				"subdomain.exact.example.net": true,
				"wildcard.example.net":        false,
				"foo.wildcard.example.net":    false,
			},
		},
		{
			name:              "wildcard",
			apps:              []appctype.AppConnectorAttr{wildcardApp},
			tags:              []string{"tag:wildcard"},
			peerCap:           wildcardAppPeerCap,
			requestedApp:      "wildcard",
			wantSourceAllowed: true,
			wantNameChecks: map[string]bool{
				"example.com":                 false,
				"net":                         false,
				"exact.example.net":           false,
				"subdomain.exact.example.net": false,
				"wildcard.example.net":        true,
				"foo.wildcard.example.net":    true,
			},
		},
		{
			name:              "multi-example",
			apps:              []appctype.AppConnectorAttr{exampleApp, exactApp, wildcardApp},
			tags:              []string{"tag:example", "tag:exact", "tag:wildcard"},
			peerCap:           allAppPeerCap,
			requestedApp:      "example",
			wantSourceAllowed: true,
			wantNameChecks: map[string]bool{
				"example.com":                 true,
				"subdomain.example.com":       true,
				"com":                         false,
				"exact.example.net":           false,
				"subdomain.exact.example.net": false,
				"wildcard.example.net":        false,
				"foo.wildcard.example.net":    false,
			},
		},
		{
			name:              "multi-exact",
			apps:              []appctype.AppConnectorAttr{exampleApp, exactApp, wildcardApp},
			tags:              []string{"tag:example", "tag:exact", "tag:wildcard"},
			peerCap:           allAppPeerCap,
			requestedApp:      "exact",
			wantSourceAllowed: true,
			wantNameChecks: map[string]bool{
				"example.com":                 false,
				"net":                         false,
				"exact.example.net":           true,
				"subdomain.exact.example.net": true,
				"wildcard.example.net":        false,
				"foo.wildcard.example.net":    false,
			},
		},
		{
			name:              "wildcard",
			apps:              []appctype.AppConnectorAttr{exampleApp, exactApp, wildcardApp},
			tags:              []string{"tag:example", "tag:exact", "tag:wildcard"},
			peerCap:           allAppPeerCap,
			requestedApp:      "wildcard",
			wantSourceAllowed: true,
			wantNameChecks: map[string]bool{
				"example.com":                 false,
				"net":                         false,
				"exact.example.net":           false,
				"subdomain.exact.example.net": false,
				"wildcard.example.net":        true,
				"foo.wildcard.example.net":    true,
			},
		},
		{
			name:              "restricted-grant",
			apps:              []appctype.AppConnectorAttr{exampleApp},
			tags:              []string{"tag:example"},
			peerCap:           exampleAppPeerCapRestrictive,
			requestedApp:      "example",
			wantSourceAllowed: true,
			wantNameChecks: map[string]bool{
				"example.com":                 true,
				"subdomain.example.com":       true,
				"com":                         false,
				"exact.example.net":           false,
				"subdomain.exact.example.net": false,
				"wildcard.example.net":        false,
				"foo.wildcard.example.net":    false,
			},
		},
		{
			name:                 "not-advertised",
			noAdvertiseConnector: true,
			apps:                 []appctype.AppConnectorAttr{exampleApp},
			tags:                 []string{"tag:example"},
			peerCap:              allAppPeerCap,
			requestedApp:         "example",
			wantSourceAllowed:    false,
		},
		{
			name:              "no-apps",
			apps:              []appctype.AppConnectorAttr{},
			tags:              []string{"tag:example"},
			peerCap:           allAppPeerCap,
			requestedApp:      "example",
			wantSourceAllowed: false,
		},
		{
			name:              "not-connector-for-app",
			apps:              []appctype.AppConnectorAttr{exampleApp, exactApp},
			tags:              []string{"tag:exact"},
			peerCap:           allAppPeerCap,
			requestedApp:      "example",
			wantSourceAllowed: false,
		},
		{
			name:              "no-permission-for-app",
			apps:              []appctype.AppConnectorAttr{exampleApp, exactApp},
			tags:              []string{"tag:example", "tag:exact"},
			peerCap:           exampleAppPeerCap,
			requestedApp:      "exact",
			wantSourceAllowed: false,
		},
		{
			name:              "no-query-string",
			apps:              []appctype.AppConnectorAttr{exampleApp},
			tags:              []string{"tag:example"},
			peerCap:           exampleAppPeerCap,
			noQueryString:     true,
			wantSourceAllowed: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newConn25(t.Logf)
			sn := makeSelfNode(t, tt.apps, arbitraryPools, tt.tags)
			c.reconfig(mustConfig(t, sn))
			if !tt.noAdvertiseConnector {
				c.prefsAdvertiseConnector.Store(true)
			}

			fph := fakePeerAPIHandler{
				peerCaps: tt.peerCap,
			}
			requestURL := "http://peerapi:1234/dns-query"
			if !tt.noQueryString {
				requestURL = fmt.Sprintf("%s?app=%s", requestURL, url.QueryEscape(tt.requestedApp))
			} else if tt.requestedApp != "" {
				t.Error("broken test case: noQueryString is true but requestedApp is not empty")
			}
			// No body is necessary because the handler is not permitted to look
			// at the body.
			r := must.Get(http.NewRequest("POST", requestURL, nil))

			gotSourceAllowed, gotNameAllowed := c.handleHookReplyToDNSQueries(fph, r)
			if gotSourceAllowed != tt.wantSourceAllowed {
				t.Errorf("sourceAllowed = %v, want %v", gotSourceAllowed, tt.wantSourceAllowed)
			}
			if gotSourceAllowed && gotNameAllowed == nil {
				t.Error("nameAllowed is nil, want not-nil whenever sourceAllowed is true")
				return
			}
			if !gotSourceAllowed && gotNameAllowed != nil {
				t.Error("nameAllowed is not nil, want nil whenever sourceAllowed is false")
				return
			}
			if !tt.wantSourceAllowed && len(tt.wantNameChecks) > 0 {
				// This is redundant: !sourceAllowed implies all names will be rejected
				t.Error("broken test case: wantSourceAllowed is false but there are name checks")
			}
			for name, want := range tt.wantNameChecks {
				if got := gotNameAllowed(name); got != want {
					t.Errorf("nameAllowed(%q) = %v, want %v", name, got, want)
				}
			}
		})
	}
}

// TestExtraDNSRoutesHook tests that the extension supplies split DNS routes
// for the app domains in the self node's capabilities, and supplies none
// before the self node is known, when this node is itself a connector, or
// after a switch to a different node.
func TestAppDNSRoutes(t *testing.T) {
	app := func(name string, mode appctype.Mode, domains ...string) appctype.AppConnectorAttr {
		return appctype.AppConnectorAttr{
			Name:       name,
			Domains:    domains,
			Connectors: []string{"tag:" + name},
			Mode:       mode,
		}
	}
	resolver := func(appName string) []*dnstype.Resolver {
		return []*dnstype.Resolver{{Addr: fmt.Sprintf("%s:%s", DNSAddrScheme, appName), UseWithExitNode: true}}
	}

	for _, tt := range []struct {
		name string
		apps []appctype.AppConnectorAttr
		want map[string][]*dnstype.Resolver
	}{
		{
			name: "no-apps", // an unconfigured config has no routes.
		},
		{
			name: "only-subnet-apps", // no conn25 apps means unconfigured.
			apps: []appctype.AppConnectorAttr{app("subnet-app", appctype.Subnet, "subnet.example.com")},
		},
		{
			name: "single-app",
			apps: []appctype.AppConnectorAttr{app("app1", appctype.MagicIP, "example.com")},
			want: map[string][]*dnstype.Resolver{
				"example.com": resolver("app1"),
			},
		},
		{
			name: "single-app-multi-domain",
			apps: []appctype.AppConnectorAttr{app("app3", appctype.MagicIP, "woo.b.example.com", "hoo.b.example.com")},
			want: map[string][]*dnstype.Resolver{
				"woo.b.example.com": resolver("app3"),
				"hoo.b.example.com": resolver("app3"),
			},
		},
		{
			name: "multi-app-no-overlap",
			apps: []appctype.AppConnectorAttr{
				app("app1", appctype.MagicIP, "example.com"),
				app("app2", appctype.MagicIP, "a.example.com"),
			},
			want: map[string][]*dnstype.Resolver{
				"example.com":   resolver("app1"),
				"a.example.com": resolver("app2"),
			},
		},
		{
			name: "domain-collision-last-wins",
			apps: []appctype.AppConnectorAttr{
				app("app3", appctype.MagicIP, "woo.b.example.com", "hoo.b.example.com"),
				app("app4", appctype.MagicIP, "woo.b.example.com", "c.example.com"),
			},
			want: map[string][]*dnstype.Resolver{
				// app4 is listed last, so takes the shared domain.
				"woo.b.example.com": resolver("app4"),
				"hoo.b.example.com": resolver("app3"),
				"c.example.com":     resolver("app4"),
			},
		},
		{
			name: "wildcard-collision-last-wins",
			apps: []appctype.AppConnectorAttr{
				app("app1", appctype.MagicIP, "*.example.com"),
				app("app2", appctype.MagicIP, "*.example.com"),
			},
			want: map[string][]*dnstype.Resolver{
				"example.com": resolver("app2"),
			},
		},
		{
			name: "exact-beats-wildcard",
			apps: []appctype.AppConnectorAttr{
				app("app1", appctype.MagicIP, "example.com"),
				app("app2", appctype.MagicIP, "*.example.com"),
			},
			want: map[string][]*dnstype.Resolver{
				// The exact app wins even though the wildcard app is listed last.
				"example.com": resolver("app1"),
			},
		},
		{
			name: "wildcards-are-stripped-and-deduped",
			apps: []appctype.AppConnectorAttr{app("app5", appctype.MagicIP, "*.example.com", "example.com")},
			want: map[string][]*dnstype.Resolver{
				// *.example.com and example.com should both normalize to example.com.
				"example.com": resolver("app5"),
			},
		},
		{
			name: "domains-are-normalized-and-deduped",
			apps: []appctype.AppConnectorAttr{app("app6", appctype.MagicIP, "*.Example.com", "EXAMPLE.com", "EXAMPLE.COM", "example.com.")},
			want: map[string][]*dnstype.Resolver{
				// All variants should normalize to example.com.
				"example.com": resolver("app6"),
			},
		},
		{
			name: "sub-domains-and-top-domains-do-not-collide",
			apps: []appctype.AppConnectorAttr{
				app("app2", appctype.MagicIP, "a.example.com"),
				app("app5", appctype.MagicIP, "*.example.com", "example.com"),
			},
			want: map[string][]*dnstype.Resolver{
				// *.example.com normalizes to example.com; a.example.com remains distinct.
				"a.example.com": resolver("app2"),
				"example.com":   resolver("app5"),
			},
		},
		{
			name: "only-conn25-processed",
			apps: []appctype.AppConnectorAttr{
				app("app1", appctype.MagicIP, "example.com"),
				app("subnet-app", appctype.Subnet, "subnet.example.com"),
			},
			want: map[string][]*dnstype.Resolver{
				// The app that's a subnet router should not show up here,
				// since we only deal with conn25 apps.
				"example.com": resolver("app1"),
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := mustConfig(t, makeSelfNode(t, tt.apps, appctype.Conn25PoolsAttr{}, nil))
			got := cfg.appDNSRoutes()
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Fatalf("appDNSRoutes (-want, +got):\n%s", diff)
			}
		})
	}
}

func TestExtraDNSRoutesHook(t *testing.T) {
	ext := &extension{
		conn25:  newConn25(logger.Discard),
		backend: newTestSafeBackend(t),
	}
	h := &testHost{nb: &testNodeBackend{}, prefs: testPrefsNotConnector}
	if err := ext.Init(h); err != nil {
		t.Fatal(err)
	}
	defer ext.Shutdown()

	hook, ok := h.hooks.ExtraDNSRoutes.GetOk()
	if !ok {
		t.Fatal("ExtraDNSRoutes hook not set")
	}
	if got := hook(); got != nil {
		t.Errorf("routes before self node known = %v, want nil", got)
	}

	selfNode := makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       "app1",
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com", "*.wild.example.com"},
		Mode:       appctype.MagicIP,
	}}, appctype.Conn25PoolsAttr{}, nil)
	ext.onSelfChange(selfNode)
	ext.profileStateChange(ipn.LoginProfileView{}, testPrefsNotConnector, true)

	want := map[string][]*dnstype.Resolver{
		"example.com":      {{Addr: "tailscale-app:app1", UseWithExitNode: true}},
		"wild.example.com": {{Addr: "tailscale-app:app1", UseWithExitNode: true}},
	}
	if diff := cmp.Diff(want, hook()); diff != "" {
		t.Errorf("client routes mismatch (-want +got):\n%s", diff)
	}

	connectorPrefs := (&ipn.Prefs{AppConnector: ipn.AppConnectorPrefs{Advertise: true}}).View()
	ext.profileStateChange(ipn.LoginProfileView{}, connectorPrefs, true)
	if got := hook(); got != nil {
		t.Errorf("connector routes = %v, want nil", got)
	}
	ext.profileStateChange(ipn.LoginProfileView{}, testPrefsNotConnector, true)
	if diff := cmp.Diff(want, hook()); diff != "" {
		t.Errorf("client routes after prefs change mismatch (-want +got):\n%s", diff)
	}

	ext.profileStateChange(ipn.LoginProfileView{}, testPrefsNotConnector, false)
	if got := hook(); got != nil {
		t.Errorf("routes after switching node = %v, want nil", got)
	}
}

func TestValidateAndGetQuestion(t *testing.T) {
	aQuestion := dnsmessage.Question{
		Name:  dnsmessage.MustNewName("example.com."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}
	httpsQuestion := dnsmessage.Question{
		Name:  dnsmessage.MustNewName("example.com."),
		Type:  dnsmessage.TypeHTTPS,
		Class: dnsmessage.ClassINET,
	}
	for _, tt := range []struct {
		name      string
		questions []dnsmessage.Question
		want      dnsmessage.Question
		wantOK    bool
	}{
		{
			name:      "zero-questions",
			questions: nil,
			wantOK:    false,
		},
		{
			name:      "two-questions",
			questions: []dnsmessage.Question{aQuestion, aQuestion},
			wantOK:    false,
		},
		{
			name: "non-inet-class",
			questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("example.com."),
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassCHAOS,
			}},
			wantOK: false,
		},
		{
			name: "pass-through-type-mx",
			questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("example.com."),
				Type:  dnsmessage.TypeMX,
				Class: dnsmessage.ClassINET,
			}},
			wantOK: false,
		},
		{
			name: "pass-through-type-naptr",
			questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("example.com."),
				Type:  dnsmessage.Type(35), // NAPTR
				Class: dnsmessage.ClassINET,
			}},
			wantOK: false,
		},
		{
			name:      "single-a-question",
			questions: []dnsmessage.Question{aQuestion},
			want:      aQuestion,
			wantOK:    true,
		},
		{
			name:      "single-https-question",
			questions: []dnsmessage.Question{httpsQuestion},
			want:      httpsQuestion,
			wantOK:    true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := validateAndGetQuestion(tt.questions)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if got != tt.want {
				t.Errorf("question = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParseQuestion(t *testing.T) {
	name := dnsmessage.MustNewName("example.com.")
	validA := makeDNSResponse(t, "example.com.", []*dnsmessage.AResource{
		{A: netip.MustParseAddr("1.2.3.4").As4()},
	}).Bs

	// A response carrying two questions, which validateAndGetQuestion rejects:
	// parseQuestion should report "not interested" (ok=false) without an error.
	twoQuestions := makeDNSResponseForSections(t, []dnsmessage.Question{
		{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
		{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
	}, nil, nil).Bs

	// A single question of a pass-through type is also "not interested".
	passThrough := makeDNSResponseForSections(t, []dnsmessage.Question{
		{Name: name, Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET},
	}, nil, nil).Bs

	t.Run("unparseable", func(t *testing.T) {
		parser, ok := parseQuestion([]byte{1, 2, 3, 4})
		if ok {
			t.Errorf("ok = true, want false")
		}
		if parser != nil {
			t.Errorf("parser = %v, want nil", parser)
		}
	})

	t.Run("valid-a-response", func(t *testing.T) {
		parser, ok := parseQuestion(validA)
		if !ok {
			t.Fatalf("ok=%v, want ok=true", ok)
		}
		if parser.p == nil {
			t.Error("parser.p is nil, want a parser positioned at the answers")
		}
		if parser.question.Type != dnsmessage.TypeA {
			t.Errorf("question.Type = %v, want A", parser.question.Type)
		}
		if got, want := parser.queriedDomain, dnsname.FQDN("example.com."); got != want {
			t.Errorf("queriedDomain = %q, want %q", got, want)
		}
		if !parser.hdr.Response {
			t.Error("hdr.Response = false, want true")
		}
		if _, err := parser.p.AnswerHeader(); err != nil {
			t.Errorf("AnswerHeader after parseQuestion: %v, want the first answer", err)
		}
	})

	t.Run("two-questions-not-interested", func(t *testing.T) {
		parser, ok := parseQuestion(twoQuestions)
		if ok {
			t.Errorf("ok = true, want false")
		}
		if parser != nil {
			t.Errorf("parser = %v, want nil", parser)
		}
	})

	t.Run("pass-through-type-not-interested", func(t *testing.T) {
		parser, ok := parseQuestion(passThrough)
		if ok {
			t.Errorf("ok = true, want false")
		}
		if parser != nil {
			t.Errorf("parser = %v, want nil", parser)
		}
	})
}

func TestMatchToApp(t *testing.T) {
	sn := makeSelfNode(
		t,
		[]appctype.AppConnectorAttr{
			{Name: "one", Domains: []string{"*.example.com", "example.com"}, Connectors: []string{"tag:one"}, Mode: appctype.MagicIP},
			{Name: "two", Domains: []string{"sub.example.com", "example.com"}, Connectors: []string{"tag:two"}, Mode: appctype.MagicIP},
			{Name: "self-routed", Domains: []string{"*.wildcard.com"}, Connectors: []string{"tag:self-routed"}, Mode: appctype.MagicIP},
		},
		appctype.Conn25PoolsAttr{},
		[]string{"tag:self-routed"},
	)
	cfg := mustConfig(t, sn)

	for _, tt := range []struct {
		name                    string
		queriedDomain           dnsname.FQDN
		prefsAdvertiseConnector bool
		wantOK                  bool
		wantAppName             string
	}{
		{
			name:          "matches-first-app",
			queriedDomain: "example.com.",
			wantOK:        true,
			wantAppName:   "one",
		},
		{
			name:          "no-matching-app",
			queriedDomain: "nomatch.com.",
			wantOK:        false,
		},
		{
			name:          "empty-domain",
			queriedDomain: "",
			wantOK:        false,
		},
		{
			name:                    "self-routed-suppressed-when-advertising",
			queriedDomain:           "sub.wildcard.com.",
			prefsAdvertiseConnector: true,
			wantOK:                  false,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			appName, ok := matchToApp(tt.queriedDomain, cfg, tt.prefsAdvertiseConnector)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if ok && appName != tt.wantAppName {
				t.Errorf("appName = %q, want %q", appName, tt.wantAppName)
			}
			if !ok && appName != "" {
				t.Errorf("appName = %q, want empty on no match", appName)
			}
		})
	}
}

func resolveAnswersFor(t *testing.T, resp *resolver.Response) ([]addrTTL, error) {
	t.Helper()
	parser, ok := parseQuestion(resp.Bs)
	if !ok {
		t.Fatalf("parseQuestion: ok=%v, want a usable parser", ok)
	}
	return parser.resolveAnswers()
}

func cnameResource(t *testing.T, name, target string) dnsmessage.Resource {
	t.Helper()
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  dnsmessage.MustNewName(name),
			Type:  dnsmessage.TypeCNAME,
			Class: dnsmessage.ClassINET,
		},
		Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(target)},
	}
}

func aResource(t *testing.T, name, addr string, ttl uint32) dnsmessage.Resource {
	t.Helper()
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name:  dnsmessage.MustNewName(name),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
			TTL:   ttl,
		},
		Body: &dnsmessage.AResource{A: netip.MustParseAddr(addr).As4()},
	}
}

var addrTTLOpts = []cmp.Option{
	cmp.AllowUnexported(addrTTL{}),
	cmpopts.EquateComparable(netip.Addr{}),
	cmpopts.EquateEmpty(),
}

func TestResolveAnswers(t *testing.T) {
	name := dnsmessage.MustNewName("example.com.")
	aQuestion := []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}
	aaaaQuestion := []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}}
	httpsQuestion := []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeHTTPS, Class: dnsmessage.ClassINET}}

	for _, tt := range []struct {
		name     string
		question []dnsmessage.Question
		answers  []dnsmessage.Resource
		want     []addrTTL // nil means "expect no resolved answers"
	}{
		{
			name:     "https-question-returns-empty",
			question: httpsQuestion,
		},
		{
			name:     "single-direct-a",
			question: aQuestion,
			answers:  []dnsmessage.Resource{aResource(t, "example.com.", "1.2.3.4", 42)},
			want:     []addrTTL{{a: netip.MustParseAddr("1.2.3.4"), ttl: 42}},
		},
		{
			name:     "multiple-a-in-order",
			question: aQuestion,
			answers: []dnsmessage.Resource{
				aResource(t, "example.com.", "1.2.3.4", 10),
				aResource(t, "example.com.", "5.6.7.8", 20),
			},
			want: []addrTTL{
				{a: netip.MustParseAddr("1.2.3.4"), ttl: 10},
				{a: netip.MustParseAddr("5.6.7.8"), ttl: 20},
			},
		},
		{
			name:     "cname-chain-resolves",
			question: aQuestion,
			answers: []dnsmessage.Resource{
				cnameResource(t, "example.com.", "a.example.com."),
				cnameResource(t, "a.example.com.", "b.example.com."),
				aResource(t, "b.example.com.", "1.2.3.4", 99),
			},
			want: []addrTTL{{a: netip.MustParseAddr("1.2.3.4"), ttl: 99}},
		},
		{
			// a -> b -> a is a loop; the final A on an unreachable name is not
			// in the chain from the queried domain and must be skipped (no hang).
			name:     "cname-loop-skips-answer",
			question: aQuestion,
			answers: []dnsmessage.Resource{
				cnameResource(t, "example.com.", "a.example.com."),
				cnameResource(t, "a.example.com.", "b.example.com."),
				cnameResource(t, "b.example.com.", "a.example.com."),
				aResource(t, "unreachable.example.com.", "1.2.3.4", 1),
			},
		},
		{
			// An A answer to an AAAA question must be skipped.
			name:     "type-mismatch-skipped",
			question: aaaaQuestion,
			answers:  []dnsmessage.Resource{aResource(t, "example.com.", "1.2.3.4", 1)},
		},
		{
			// A mismatched answer is skipped, but a matching answer later in the
			// section is still resolved.
			name:     "type-mismatch-skipped-keeps-matching",
			question: aQuestion,
			answers: []dnsmessage.Resource{
				{
					Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET},
					Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2606:4700::6812:1a78").As16()},
				},
				aResource(t, "example.com.", "5.6.7.8", 7),
			},
			want: []addrTTL{{a: netip.MustParseAddr("5.6.7.8"), ttl: 7}},
		},
		{
			name:     "non-inet-class-answer-skipped",
			question: aQuestion,
			answers: []dnsmessage.Resource{
				{
					Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassCHAOS},
					Body:   &dnsmessage.AResource{A: netip.MustParseAddr("1.2.3.4").As4()},
				},
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp := makeDNSResponseForSections(t, tt.question, tt.answers, nil)
			got, err := resolveAnswersFor(t, resp)
			if err != nil {
				t.Fatalf("resolveAnswers: %v", err)
			}
			if diff := cmp.Diff(tt.want, got, addrTTLOpts...); diff != "" {
				t.Errorf("answers mismatch (-want +got):\n%s", diff)
			}
		})
	}

	t.Run("aaaa-4in6-skipped", func(t *testing.T) {
		before := metricDNSResponseSkippedAAAA4In6.Value()
		resp := makeV6DNSResponse(t, "example.com.", []*dnsmessage.AAAAResource{
			{AAAA: netip.MustParseAddr("::ffff:1.2.3.4").As16()},
			{AAAA: netip.MustParseAddr("2606:4700::6812:1a78").As16()},
		})
		got, err := resolveAnswersFor(t, resp)
		if err != nil {
			t.Fatalf("resolveAnswers: %v", err)
		}
		want := []addrTTL{{a: netip.MustParseAddr("2606:4700::6812:1a78"), ttl: 0}}
		if diff := cmp.Diff(want, got, addrTTLOpts...); diff != "" {
			t.Errorf("answers mismatch (-want +got):\n%s", diff)
		}
		if got, want := metricDNSResponseSkippedAAAA4In6.Value()-before, int64(1); got != want {
			t.Errorf("metricDNSResponseSkippedAAAA4In6 delta = %d, want %d", got, want)
		}
	})

	t.Run("truncated-answer-errors", func(t *testing.T) {
		resp := makeDNSResponseForSections(t, aQuestion, []dnsmessage.Resource{
			aResource(t, "example.com.", "1.2.3.4", 1),
		}, nil)
		parser, ok := parseQuestion(resp.Bs[:len(resp.Bs)-1])
		if !ok {
			t.Fatalf("parseQuestion: ok=%v", ok)
		}
		if _, err := parser.resolveAnswers(); err == nil {
			t.Error("resolveAnswers err = nil, want a parse error so the caller servfails")
		}
	})
}

func TestMakeServFail(t *testing.T) {
	t.Run("echoes-question-and-sets-servfail", func(t *testing.T) {
		question := dnsmessage.Question{
			Name:  dnsmessage.MustNewName("example.com."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}
		p := &dnsResponseParser{
			hdr:      dnsmessage.Header{ID: 1234},
			question: question,
		}
		bs := p.makeServFail(logger.Discard)
		if len(bs) == 0 {
			t.Fatal("makeServFail returned no bytes")
		}

		var parser dnsmessage.Parser
		hdr, err := parser.Start(bs)
		if err != nil {
			t.Fatalf("parsing servfail: %v", err)
		}
		if !hdr.Response {
			t.Error("hdr.Response = false, want true")
		}
		if !hdr.Authoritative {
			t.Error("hdr.Authoritative = false, want true")
		}
		if hdr.RCode != dnsmessage.RCodeServerFailure {
			t.Errorf("RCode = %v, want %v", hdr.RCode, dnsmessage.RCodeServerFailure)
		}
		questions, err := parser.AllQuestions()
		if err != nil {
			t.Fatalf("reading questions: %v", err)
		}
		if len(questions) != 1 {
			t.Fatalf("got %d questions, want 1", len(questions))
		}
		if got := questions[0]; got.Name.String() != question.Name.String() ||
			got.Type != question.Type || got.Class != question.Class {
			t.Errorf("question = %+v, want %+v", got, question)
		}
		answers, err := parser.AllAnswers()
		if err != nil {
			t.Fatalf("reading answers: %v", err)
		}
		if len(answers) != 0 {
			t.Errorf("got %d answers, want 0", len(answers))
		}
	})

	t.Run("unencodable-question-returns-empty", func(t *testing.T) {
		var logged bool
		logf := func(string, ...any) { logged = true }
		p := &dnsResponseParser{}
		bs := p.makeServFail(logf)
		if len(bs) != 0 {
			t.Errorf("got %d bytes, want 0", len(bs))
		}
		if !logged {
			t.Error("expected an error to be logged")
		}
	})
}

func mintTokenLines(t *testing.T, c *Conn25, peerCap tailcfg.PeerCapMap, appParam string, raw []byte) []string {
	t.Helper()
	fph := fakePeerAPIHandler{peerCaps: peerCap}
	requestURL := "http://peerapi:1234/dns-query"
	if appParam != "" {
		requestURL = fmt.Sprintf("%s?app=%s", requestURL, url.QueryEscape(appParam))
	}
	r := must.Get(http.NewRequest("POST", requestURL, nil))
	pr := &ipnlocal.PeerAPIDNSResponse{Raw: raw, Header: http.Header{}}
	c.mintTokensForDNSResponse(fph, r, pr)
	return pr.Header.Values(TokenHeader)
}

func decodeTokenLine(t *testing.T, line string) (netip.Addr, []byte) {
	t.Helper()
	addrStr, tokenStr, ok := strings.Cut(line, " ")
	if !ok {
		t.Fatalf("malformed token line %q", line)
	}
	addr, err := netip.ParseAddr(addrStr)
	if err != nil {
		t.Fatalf("parsing address in token line %q: %v", line, err)
	}
	token, err := base64.StdEncoding.DecodeString(tokenStr)
	if err != nil {
		t.Fatalf("decoding token in line %q: %v", line, err)
	}
	return addr, token
}

// assertMintedFor checks that lines contains exactly one verifiable TokenHeader
// per address in wantAddrs (order-independent), each binding to app.
func assertMintedFor(t *testing.T, c *Conn25, app string, lines []string, wantAddrs ...netip.Addr) {
	t.Helper()
	if len(lines) != len(wantAddrs) {
		t.Fatalf("got %d token lines, want %d: %v", len(lines), len(wantAddrs), lines)
	}
	got := map[netip.Addr]bool{}
	for _, line := range lines {
		addr, token := decodeTokenLine(t, line)
		if !c.connector.verifyToken(token, app, addr) {
			t.Errorf("verifyToken(token, %q, %v) = false, want true", app, addr)
		}
		got[addr] = true
	}
	for _, want := range wantAddrs {
		if !got[want] {
			t.Errorf("no token minted for %v", want)
		}
	}
}

func TestMintTokensForDNSResponse(t *testing.T) {
	const app = "app1"
	app1 := appctype.AppConnectorAttr{
		Name:       app,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com", "*.example.com"},
		Mode:       appctype.MagicIP,
	}
	appCap := tailcfg.PeerCapMap{
		peercap.Conn25Prefix.ToAttribute(app): []tailcfg.RawMessage{`"*"`},
	}
	aQuestion := []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}

	newConfiguredConnector := func(t *testing.T) *Conn25 {
		t.Helper()
		c := newConn25(logger.Discard)
		sn := makeSelfNode(t, []appctype.AppConnectorAttr{app1}, arbitraryPools, []string{"tag:woo"})
		c.reconfig(mustConfig(t, sn))
		c.prefsAdvertiseConnector.Store(true)
		return c
	}

	v4 := netip.MustParseAddr("1.2.3.4")
	v4b := netip.MustParseAddr("5.6.7.8")
	v6 := netip.MustParseAddr("2606:4700::6812:1a78")

	for _, tt := range []struct {
		name      string
		raw       []byte
		wantAddrs []netip.Addr
	}{
		{
			name:      "single-a",
			raw:       makeDNSResponse(t, "example.com.", []*dnsmessage.AResource{{A: v4.As4()}}).Bs,
			wantAddrs: []netip.Addr{v4},
		},
		{
			name:      "multiple-a-one-token-each",
			raw:       makeDNSResponse(t, "example.com.", []*dnsmessage.AResource{{A: v4.As4()}, {A: v4b.As4()}}).Bs,
			wantAddrs: []netip.Addr{v4, v4b},
		},
		{
			name:      "aaaa",
			raw:       makeV6DNSResponse(t, "example.com.", []*dnsmessage.AAAAResource{{AAAA: v6.As16()}}).Bs,
			wantAddrs: []netip.Addr{v6},
		},
		{
			name: "cname-chain-mints-for-resolved-ip",
			raw: makeDNSResponseForSections(t, aQuestion, []dnsmessage.Resource{
				cnameResource(t, "example.com.", "a.example.com."),
				aResource(t, "a.example.com.", v4.String(), 300),
			}, nil).Bs,
			wantAddrs: []netip.Addr{v4},
		},
		{
			// The 4-in-6 answer is dropped; only the real v6 address gets a token.
			name: "aaaa-4in6-skipped",
			raw: makeV6DNSResponse(t, "example.com.", []*dnsmessage.AAAAResource{
				{AAAA: netip.MustParseAddr("::ffff:1.2.3.4").As16()},
				{AAAA: v6.As16()},
			}).Bs,
			wantAddrs: []netip.Addr{v6},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newConfiguredConnector(t)
			lines := mintTokenLines(t, c, appCap, app, tt.raw)
			assertMintedFor(t, c, app, lines, tt.wantAddrs...)
		})
	}

	t.Run("token-binds-to-requested-app", func(t *testing.T) {
		c := newConfiguredConnector(t)
		raw := makeDNSResponse(t, "example.com.", []*dnsmessage.AResource{{A: v4.As4()}}).Bs
		lines := mintTokenLines(t, c, appCap, app, raw)
		if len(lines) != 1 {
			t.Fatalf("got %d token lines, want 1: %v", len(lines), lines)
		}
		_, token := decodeTokenLine(t, lines[0])
		if c.connector.verifyToken(token, "other-app", v4) {
			t.Error("verifyToken with a different app = true, want false")
		}
	})

	// Cases that must mint nothing. mutate, if set, is applied to the otherwise
	// configured connector; peerCap and appParam default to the valid values.
	validRaw := makeDNSResponse(t, "example.com.", []*dnsmessage.AResource{{A: v4.As4()}}).Bs
	for _, tt := range []struct {
		name     string
		mutate   func(*Conn25)
		peerCap  tailcfg.PeerCapMap
		appParam string
		raw      []byte
	}{
		{
			name:     "source-not-allowed-when-not-connector",
			mutate:   func(c *Conn25) { c.prefsAdvertiseConnector.Store(false) },
			peerCap:  appCap,
			appParam: app,
			raw:      validRaw,
		},
		{
			name:     "peer-lacks-app-capability",
			peerCap:  tailcfg.PeerCapMap{},
			appParam: app,
			raw:      validRaw,
		},
		{
			// Source is allowed (valid app + cap), but the queried domain is not
			// one of the app's domains, so no token should be minted for it.
			name:     "name-not-allowed",
			peerCap:  appCap,
			appParam: app,
			raw:      makeDNSResponse(t, "notours.example.net.", []*dnsmessage.AResource{{A: v4.As4()}}).Bs,
		},
		{
			// No app query param: handleHookReplyToDNSQueries rejects the source.
			name:     "missing-app-param",
			peerCap:  appCap,
			appParam: "",
			raw:      validRaw,
		},
		{
			name:     "unparseable-response",
			peerCap:  appCap,
			appParam: app,
			raw:      []byte{1, 2, 3, 4},
		},
		{
			name:     "pass-through-question-type",
			peerCap:  appCap,
			appParam: app,
			raw: makeDNSResponseForSections(t, []dnsmessage.Question{
				{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET},
			}, nil, nil).Bs,
		},
		{
			// An A question with no answers resolves to nothing, so no tokens.
			name:     "no-address-answers",
			peerCap:  appCap,
			appParam: app,
			raw:      makeDNSResponseForSections(t, aQuestion, nil, nil).Bs,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newConfiguredConnector(t)
			if tt.mutate != nil {
				tt.mutate(c)
			}
			if lines := mintTokenLines(t, c, tt.peerCap, tt.appParam, tt.raw); len(lines) != 0 {
				t.Errorf("got %d token lines, want 0: %v", len(lines), lines)
			}
		})
	}
}

func TestHandleConnectorTransitIPRequestVerifiesToken(t *testing.T) {
	const appName = "app"

	peerV4 := netip.MustParseAddr("100.101.101.101")
	peerNode := (&tailcfg.Node{ID: 1, Addresses: []netip.Prefix{netip.PrefixFrom(peerV4, 32)}}).View()
	peerCap := tailcfg.PeerCapMap{
		peercap.Conn25Prefix.ToAttribute(appName): []tailcfg.RawMessage{`"*"`},
	}

	transitIP := netip.MustParseAddr("169.254.0.1")

	newConfigured := func() *Conn25 {
		c := newConn25(logger.Discard)
		c.reconfig(&config{
			isConfigured: true,
			appsByName: map[string]appctype.AppConnectorAttr{
				appName: {Name: appName, Mode: appctype.MagicIP},
			},
			ipSets: ipSets{v4Transit: mustIPSetFromPrefix("169.254.0.0/24")},
		})
		return c
	}

	tests := []struct {
		name  string
		token string
	}{
		{
			name:  "missing_token",
			token: "",
		},
		{
			name:  "bad_token",
			token: "not a token",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newConfigured()
			resp := c.handleConnectorTransitIPRequest(peerNode, peerCap, ConnectorTransitIPRequest{
				TransitIPs: []TransitIPRequest{{
					TransitIP:     transitIP,
					DestinationIP: netip.MustParseAddr("1.2.3.4"),
					App:           appName,
					Token:         tt.token,
				}},
			})
			if len(resp.TransitIPs) != 1 {
				t.Fatalf("got %d responses, want 1", len(resp.TransitIPs))
			}
			if got := resp.TransitIPs[0].Code; got != InvalidDestinationIPToken {
				t.Fatalf("code = %d, want %d", got, InvalidDestinationIPToken)
			}

			gotDst, ok := c.connector.realIPForTransitIPConnection(peerV4, transitIP)
			if ok {
				t.Errorf("rejected request left a mapping: %v", gotDst)
			}
		})
	}
}

// holdTest configures [newHoldTestExtension].
type holdTest struct {
	holdTimeout   time.Duration // the extension's dnsHoldTimeout
	registerDelay time.Duration // how long the connector takes to answer
	applyDelay    time.Duration // how long the host takes to apply allowed IPs
	// respond returns the connector's answer to its nth request, counting
	// from 1. If nil, the connector accepts every Transit IP.
	respond func(n int, req ConnectorTransitIPRequest) (status int, resp ConnectorTransitIPResponse)
}

// holdTestExtension is an initialized extension with one connector peer, and
// a host that applies each AuthReconfigAsync call on another goroutine, the
// way LocalBackend applies extra WireGuard allowed IPs.
type holdTestExtension struct {
	*extension
	mu       sync.Mutex
	requests []ConnectorTransitIPRequest // received by the connector
}

func (h *holdTestExtension) requestSizes() []int {
	h.mu.Lock()
	defer h.mu.Unlock()
	var sizes []int
	for _, r := range h.requests {
		sizes = append(sizes, len(r.TransitIPs))
	}
	return sizes
}

func acceptAll(req ConnectorTransitIPRequest) ConnectorTransitIPResponse {
	return ConnectorTransitIPResponse{TransitIPs: make([]TransitIPResponse, len(req.TransitIPs))}
}

func newHoldTestExtension(t *testing.T, cfg holdTest) *holdTestExtension {
	t.Helper()
	h := &holdTestExtension{}
	connectorPeerAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req ConnectorTransitIPRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		h.mu.Lock()
		h.requests = append(h.requests, req)
		n := len(h.requests)
		h.mu.Unlock()
		select {
		case <-time.After(cfg.registerDelay):
		case <-r.Context().Done():
			return
		}
		status, resp := http.StatusOK, acceptAll(req)
		if cfg.respond != nil {
			status, resp = cfg.respond(n, req)
		}
		if status != http.StatusOK {
			http.Error(w, "refused", status)
			return
		}
		json.NewEncoder(w).Encode(resp)
	}))

	h.extension = &extension{
		conn25:         newConn25(logger.Discard),
		backend:        newTestSafeBackend(t),
		dnsHoldTimeout: cfg.holdTimeout,
	}
	host := &testHost{
		nb: &testNodeBackend{
			peers:       []tailcfg.NodeView{testConnectorPeer},
			peerAPIURLs: map[tailcfg.NodeID]string{testConnectorPeer.ID(): connectorPeerAPI.URL},
		},
		prefs: testPrefsNotConnector,
	}
	// The send loop can call AuthReconfigAsync after Shutdown returns.
	// applyMu keeps an apply from starting once the cleanup has set stopped.
	var (
		applyMu  sync.Mutex
		stopped  bool
		applying sync.WaitGroup
		hooksMu  sync.Mutex // stands in for LocalBackend's mutex
	)
	host.authReconfigAsync = func() {
		applyMu.Lock()
		defer applyMu.Unlock()
		if stopped {
			return
		}
		applying.Go(func() {
			time.Sleep(cfg.applyDelay)
			hooksMu.Lock()
			defer hooksMu.Unlock()
			extras, _ := host.hooks.ExtraWireGuardAllowedIPs.GetOk()
			extras(func(yield func(tailcfg.NodeID) bool) { yield(testConnectorPeer.ID()) })
			applied, _ := host.hooks.ExtraWireGuardAllowedIPsApplied.GetOk()
			applied()
		})
	}
	if err := h.Init(host); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		h.Shutdown()
		connectorPeerAPI.CloseClientConnections()
		connectorPeerAPI.Close()
		applyMu.Lock()
		stopped = true
		applyMu.Unlock()
		applying.Wait()
	})
	h.conn25.reconfig(mustConfig(t, makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       testAppName,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)))
	return h
}

// mappedMagicIPs returns the A record addresses in a mapped DNS response.
func mappedMagicIPs(t *testing.T, bs []byte) []netip.Addr {
	t.Helper()
	var p dnsmessage.Parser
	if _, err := p.Start(bs); err != nil {
		t.Fatalf("parsing mapped response: %v", err)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	rs, err := p.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	var mips []netip.Addr
	for _, r := range rs {
		if a, ok := r.Body.(*dnsmessage.AResource); ok {
			mips = append(mips, netip.AddrFrom4(a.A))
		}
	}
	return mips
}

var holdTestAnswers = []*dnsmessage.AResource{
	{A: [4]byte{1, 0, 0, 0}}, {A: [4]byte{1, 0, 0, 1}}, {A: [4]byte{1, 0, 0, 2}}, {A: [4]byte{1, 0, 0, 3}},
}

// mapHoldTestAnswers maps a DNS response for example.com with
// [holdTestAnswers] and returns its Magic IPs.
func (h *holdTestExtension) mapHoldTestAnswers(t *testing.T) []netip.Addr {
	t.Helper()
	mips := mappedMagicIPs(t, h.mapDNSResponse(makeDNSResponse(t, "example.com.", holdTestAnswers)))
	if len(mips) != len(holdTestAnswers) {
		t.Fatalf("got %d magic IPs, want %d", len(mips), len(holdTestAnswers))
	}
	return mips
}

// newFlowErr returns the error from starting a flow to mip.
func (h *holdTestExtension) newFlowErr(mip netip.Addr) error {
	ref, ok, err := h.conn25.ClientPrepareNewFlowForMagicIP(mip)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("not a magic IP")
	}
	ref.Release()
	return nil
}

// holdTestLongTimeout is the hold timeout for tests that expect the hold to
// end early. Such a test fails if its DNS response takes holdTestTooLong.
const (
	holdTestLongTimeout = time.Minute
	holdTestTooLong     = 30 * time.Second
)

// TestMapDNSResponseHoldsUntilTransitIPsUsable tests that an application can
// connect to every Magic IP in a DNS response as soon as it has the response,
// and that the Transit IPs for one response are registered in one request.
func TestMapDNSResponseHoldsUntilTransitIPsUsable(t *testing.T) {
	h := newHoldTestExtension(t, holdTest{
		holdTimeout:   holdTestLongTimeout,
		registerDelay: 10 * time.Millisecond,
		applyDelay:    10 * time.Millisecond,
	})

	for _, mip := range h.mapHoldTestAnswers(t) {
		if err := h.newFlowErr(mip); err != nil {
			t.Errorf("new flow for %v right after the DNS response: %v", mip, err)
		}
	}
	if diff := cmp.Diff([]int{len(holdTestAnswers)}, h.requestSizes()); diff != "" {
		t.Errorf("transit IPs per registration request (-want +got):\n%s", diff)
	}

	// A repeated query finds the assignments usable. It does not wait or
	// register them again.
	start := time.Now()
	h.mapHoldTestAnswers(t)
	if d := time.Since(start); d > holdTestTooLong {
		t.Errorf("repeated query took %v", d)
	}
	if got := len(h.requestSizes()); got != 1 {
		t.Errorf("got %d registration requests after a repeated query, want 1", got)
	}
}

// TestMapDNSResponseHoldTimeout tests that the response is returned at the
// hold timeout if the Transit IPs are still not usable.
func TestMapDNSResponseHoldTimeout(t *testing.T) {
	release := make(chan struct{})
	h := newHoldTestExtension(t, holdTest{
		holdTimeout: 20 * time.Millisecond,
		respond: func(_ int, req ConnectorTransitIPRequest) (int, ConnectorTransitIPResponse) {
			<-release
			return http.StatusOK, acceptAll(req)
		},
	})
	defer close(release)

	start := time.Now()
	mips := h.mapHoldTestAnswers(t)
	if d := time.Since(start); d < 20*time.Millisecond {
		t.Errorf("response took %v, want at least the hold timeout", d)
	}
	if err := h.newFlowErr(mips[0]); !errors.Is(err, ErrTransitIPNotRoutable) {
		t.Errorf("new flow for %v: got error %v, want %v", mips[0], err, ErrTransitIPNotRoutable)
	}
}

// TestMapDNSResponseRegistrationFails tests that a failed registration ends
// the hold.
func TestMapDNSResponseRegistrationFails(t *testing.T) {
	h := newHoldTestExtension(t, holdTest{
		holdTimeout: holdTestLongTimeout,
		respond: func(int, ConnectorTransitIPRequest) (int, ConnectorTransitIPResponse) {
			return http.StatusServiceUnavailable, ConnectorTransitIPResponse{}
		},
	})

	start := time.Now()
	mips := h.mapHoldTestAnswers(t)
	if d := time.Since(start); d > holdTestTooLong {
		t.Errorf("response took %v, want it not to wait for the hold timeout", d)
	}
	for _, mip := range mips {
		if err := h.newFlowErr(mip); !errors.Is(err, ErrTransitIPNotRoutable) {
			t.Errorf("new flow for %v after a failed registration: got error %v, want %v", mip, err, ErrTransitIPNotRoutable)
		}
	}
}

// TestMapDNSResponseHoldEndsOnReset tests that a reset ends the hold on a DNS
// response whose Transit IPs are still being registered.
func TestMapDNSResponseHoldEndsOnReset(t *testing.T) {
	registering := make(chan struct{}, len(holdTestAnswers))
	release := make(chan struct{})
	h := newHoldTestExtension(t, holdTest{
		holdTimeout: holdTestLongTimeout,
		respond: func(_ int, req ConnectorTransitIPRequest) (int, ConnectorTransitIPResponse) {
			registering <- struct{}{}
			<-release
			return http.StatusOK, acceptAll(req)
		},
	})
	defer close(release)

	start := time.Now()
	mapped := make(chan struct{})
	go func() {
		defer close(mapped)
		h.mapDNSResponse(makeDNSResponse(t, "example.com.", holdTestAnswers))
	}()
	<-registering
	h.conn25.client.reset()
	<-mapped
	if d := time.Since(start); d > holdTestTooLong {
		t.Errorf("response took %v, want the reset to end the hold", d)
	}
}

// TestMapDNSResponseConnectorRejectsOneTransitIP tests that when the connector
// rejects one Transit IP in a request, the others are usable.
func TestMapDNSResponseConnectorRejectsOneTransitIP(t *testing.T) {
	const rejected = 1
	h := newHoldTestExtension(t, holdTest{
		holdTimeout: holdTestLongTimeout,
		respond: func(_ int, req ConnectorTransitIPRequest) (int, ConnectorTransitIPResponse) {
			resp := acceptAll(req)
			resp.TransitIPs[rejected] = TransitIPResponse{Code: OtherFailure, Message: "rejected"}
			return http.StatusOK, resp
		},
	})

	start := time.Now()
	mips := h.mapHoldTestAnswers(t)
	if d := time.Since(start); d > holdTestTooLong {
		t.Errorf("response took %v, want it not to wait for the hold timeout", d)
	}
	for i, mip := range mips {
		err := h.newFlowErr(mip)
		if i == rejected {
			if !errors.Is(err, ErrTransitIPNotRoutable) {
				t.Errorf("new flow for rejected %v: got error %v, want %v", mip, err, ErrTransitIPNotRoutable)
			}
		} else if err != nil {
			t.Errorf("new flow for accepted %v: %v", mip, err)
		}
	}
}

// TestMapDNSResponseConnectorShortResponse tests that when the connector
// answers for fewer Transit IPs than the request had, the hold ends and none
// of them is usable.
func TestMapDNSResponseConnectorShortResponse(t *testing.T) {
	h := newHoldTestExtension(t, holdTest{
		holdTimeout: holdTestLongTimeout,
		respond: func(_ int, req ConnectorTransitIPRequest) (int, ConnectorTransitIPResponse) {
			resp := acceptAll(req)
			resp.TransitIPs = resp.TransitIPs[:1]
			return http.StatusOK, resp
		},
	})

	start := time.Now()
	mips := h.mapHoldTestAnswers(t)
	if d := time.Since(start); d > holdTestTooLong {
		t.Errorf("response took %v, want it not to wait for the hold timeout", d)
	}
	for _, mip := range mips {
		if err := h.newFlowErr(mip); !errors.Is(err, ErrTransitIPNotRoutable) {
			t.Errorf("new flow for %v: got error %v, want %v", mip, err, ErrTransitIPNotRoutable)
		}
	}
}

// TestMapDNSResponseQueueFullReservesNothing tests that when the assignments
// for a DNS response cannot be queued, none of them stays reserved.
func TestMapDNSResponseQueueFullReservesNothing(t *testing.T) {
	c := newConn25(logger.Discard)
	c.reconfig(mustConfig(t, makeSelfNode(t, []appctype.AppConnectorAttr{{
		Name:       testAppName,
		Connectors: []string{"tag:woo"},
		Domains:    []string{"example.com"},
		Mode:       appctype.MagicIP,
	}}, arbitraryPools, nil)))
	// Nothing reads this unbuffered channel, so every enqueue fails.
	c.client.addrsCh = make(chan []addrs)
	ext := &extension{
		conn25: c,
		host:   &testHost{nb: &testNodeBackend{peers: []tailcfg.NodeView{testConnectorPeer}}},
	}

	out := ext.mapDNSResponse(makeDNSResponse(t, "example.com.", holdTestAnswers))
	var p dnsmessage.Parser
	hdr, err := p.Start(out)
	if err != nil {
		t.Fatalf("parsing mapped response: %v", err)
	}
	if hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("got rcode %v, want %v", hdr.RCode, dnsmessage.RCodeServerFailure)
	}
	if got := len(c.client.assignments.byMagicIP); got != 0 {
		t.Errorf("got %d assignments, want 0", got)
	}
	if got := c.client.v4MagicIPPool.inUseCount(); got != 0 {
		t.Errorf("magic pool has %d addresses in use, want 0", got)
	}
	if got := c.client.v4TransitIPPool.inUseCount(); got != 0 {
		t.Errorf("transit pool has %d addresses in use, want 0", got)
	}
}
