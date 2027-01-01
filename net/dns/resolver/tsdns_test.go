// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package resolver

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	miekdns "github.com/miekg/dns"
	dns "golang.org/x/net/dns/dnsmessage"
	"tailscale.com/health"
	"tailscale.com/net/netaddr"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/net/tsdial"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/set"
)

var (
	testipv4 = netip.MustParseAddr("1.2.3.4")
	testipv6 = netip.MustParseAddr("0001:0203:0405:0607:0809:0a0b:0c0d:0e0f")

	testipv4Arpa = dnsname.FQDN("4.3.2.1.in-addr.arpa.")
	testipv6Arpa = dnsname.FQDN("f.0.e.0.d.0.c.0.b.0.a.0.9.0.8.0.7.0.6.0.5.0.4.0.3.0.2.0.1.0.0.0.ip6.arpa.")
)

var dnsCfg = Config{
	Hosts: map[dnsname.FQDN][]netip.Addr{
		"test1.ipn.dev.": {testipv4},
		"test2.ipn.dev.": {testipv6},
	},
	LocalDomains: []dnsname.FQDN{"ipn.dev.", "3.2.1.in-addr.arpa.", "1.0.0.0.ip6.arpa."},
}

const noEdns = 0

const dnsHeaderLen = 12

func dnspacket(domain dnsname.FQDN, tp dns.Type, ednsSize uint16) []byte {
	var dnsHeader dns.Header
	question := dns.Question{
		Name:  dns.MustNewName(domain.WithTrailingDot()),
		Type:  tp,
		Class: dns.ClassINET,
	}

	builder := dns.NewBuilder(nil, dnsHeader)
	if err := builder.StartQuestions(); err != nil {
		panic(err)
	}
	if err := builder.Question(question); err != nil {
		panic(err)
	}

	if ednsSize != noEdns {
		if err := builder.StartAdditionals(); err != nil {
			panic(err)
		}

		ednsHeader := dns.ResourceHeader{
			Name:  dns.MustNewName("."),
			Type:  dns.TypeOPT,
			Class: dns.Class(ednsSize),
		}

		if err := builder.OPTResource(ednsHeader, dns.OPTResource{}); err != nil {
			panic(err)
		}
	}

	payload, _ := builder.Finish()

	return payload
}

type dnsResponse struct {
	ip               netip.Addr
	txt              []string
	name             dnsname.FQDN
	rcode            dns.RCode
	truncated        bool
	requestEdns      bool
	requestEdnsSize  uint16
	responseEdns     bool
	responseEdnsSize uint16
}

func unpackResponse(payload []byte) (dnsResponse, error) {
	var response dnsResponse
	var parser dns.Parser

	h, err := parser.Start(payload)
	if err != nil {
		return response, err
	}

	if !h.Response {
		return response, errors.New("not a response")
	}

	response.rcode = h.RCode
	if response.rcode != dns.RCodeSuccess {
		return response, nil
	}

	response.truncated = h.Truncated
	if response.truncated {
		// TODO(#2067): Ideally, answer processing should still succeed when
		// dealing with a truncated message, but currently when we truncate
		// a packet, it's caused by the buffer being too small and usually that
		// means the data runs out mid-record. dns.Parser does not like it when
		// that happens. We can improve this by trimming off incomplete records.
		return response, nil
	}

	err = parser.SkipAllQuestions()
	if err != nil {
		return response, err
	}

	for {
		ah, err := parser.AnswerHeader()
		if err == dns.ErrSectionDone {
			break
		}
		if err != nil {
			return response, err
		}

		switch ah.Type {
		case dns.TypeA:
			res, err := parser.AResource()
			if err != nil {
				return response, err
			}
			response.ip = netaddr.IPv4(res.A[0], res.A[1], res.A[2], res.A[3])
		case dns.TypeAAAA:
			res, err := parser.AAAAResource()
			if err != nil {
				return response, err
			}
			response.ip = netip.AddrFrom16(res.AAAA)
		case dns.TypeTXT:
			res, err := parser.TXTResource()
			if err != nil {
				return response, err
			}
			response.txt = res.TXT
		case dns.TypeNS:
			res, err := parser.NSResource()
			if err != nil {
				return response, err
			}
			response.name, err = dnsname.ToFQDN(res.NS.String())
			if err != nil {
				return response, err
			}
		default:
			return response, errors.New("type not in {A, AAAA, NS}")
		}
	}

	err = parser.SkipAllAuthorities()
	if err != nil {
		return response, err
	}

	for {
		ah, err := parser.AdditionalHeader()
		if err == dns.ErrSectionDone {
			break
		}
		if err != nil {
			return response, err
		}

		switch ah.Type {
		case dns.TypeOPT:
			_, err := parser.OPTResource()
			if err != nil {
				return response, err
			}
			response.responseEdns = true
			response.responseEdnsSize = uint16(ah.Class)
		case dns.TypeTXT:
			res, err := parser.TXTResource()
			if err != nil {
				return response, err
			}
			switch ah.Name.String() {
			case "query-info.test.":
				for _, msg := range res.TXT {
					s := strings.SplitN(msg, "=", 2)
					if len(s) != 2 {
						continue
					}
					switch s[0] {
					case "EDNS":
						response.requestEdns, err = strconv.ParseBool(s[1])
						if err != nil {
							return response, err
						}
					case "maxSize":
						sz, err := strconv.ParseUint(s[1], 10, 16)
						if err != nil {
							return response, err
						}
						response.requestEdnsSize = uint16(sz)
					}
				}
			}
		}
	}

	return response, nil
}

func syncRespond(r *Resolver, query []byte) ([]byte, error) {
	res, err := r.Query(context.Background(), query, "udp", netip.AddrPort{})
	if err != nil {
		return nil, err
	}
	return res.Bs, nil
}

func mustIP(str string) netip.Addr {
	ip, err := netip.ParseAddr(str)
	if err != nil {
		panic(err)
	}
	return ip
}

func TestRoutesRequireNoCustomResolvers(t *testing.T) {
	tests := []struct {
		name     string
		config   Config
		expected bool
	}{
		{"noRoutes", Config{Routes: map[dnsname.FQDN][]*dnstype.Resolver{}}, true},
		{"onlyDefault", Config{Routes: map[dnsname.FQDN][]*dnstype.Resolver{
			"ts.net.": {
				{},
			},
		}}, true},
		{"oneOther", Config{Routes: map[dnsname.FQDN][]*dnstype.Resolver{
			"example.com.": {
				{},
			},
		}}, false},
		{"defaultAndOneOther", Config{Routes: map[dnsname.FQDN][]*dnstype.Resolver{
			"ts.net.": {
				{},
			},
			"example.com.": {
				{},
			},
		}}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.config.RoutesRequireNoCustomResolvers()
			if result != tt.expected {
				t.Errorf("result = %v; want %v", result, tt.expected)
			}
		})
	}
}

func TestRDNSNameToIPv4(t *testing.T) {
	tests := []struct {
		name   string
		input  dnsname.FQDN
		wantIP netip.Addr
		wantOK bool
	}{
		{"valid", "4.123.24.1.in-addr.arpa.", netaddr.IPv4(1, 24, 123, 4), true},
		{"double_dot", "1..2.3.in-addr.arpa.", netip.Addr{}, false},
		{"overflow", "1.256.3.4.in-addr.arpa.", netip.Addr{}, false},
		{"not_ip", "sub.do.ma.in.in-addr.arpa.", netip.Addr{}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, ok := rdnsNameToIPv4(tt.input)
			if ok != tt.wantOK {
				t.Errorf("ok = %v; want %v", ok, tt.wantOK)
			} else if ok && ip != tt.wantIP {
				t.Errorf("ip = %v; want %v", ip, tt.wantIP)
			}
		})
	}
}

func TestRDNSNameToIPv6(t *testing.T) {
	tests := []struct {
		name   string
		input  dnsname.FQDN
		wantIP netip.Addr
		wantOK bool
	}{
		{
			"valid",
			"b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
			mustIP("2001:db8::567:89ab"),
			true,
		},
		{
			"double_dot",
			"b..9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
			netip.Addr{},
			false,
		},
		{
			"double_hex",
			"b.a.98.0.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
			netip.Addr{},
			false,
		},
		{
			"not_hex",
			"b.a.g.0.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
			netip.Addr{},
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, ok := rdnsNameToIPv6(tt.input)
			if ok != tt.wantOK {
				t.Errorf("ok = %v; want %v", ok, tt.wantOK)
			} else if ok && ip != tt.wantIP {
				t.Errorf("ip = %v; want %v", ip, tt.wantIP)
			}
		})
	}
}

func newResolver(t testing.TB) *Resolver {
	bus := eventbustest.NewBus(t)
	dialer := tsdial.NewDialer(netmon.NewStatic())
	dialer.SetBus(bus)
	return New(t.Logf,
		nil, // no link selector
		dialer,
		health.NewTracker(bus),
		nil, // no control knobs
	)
}

func TestResolveLocal(t *testing.T) {
	r := newResolver(t)
	defer r.Close()

	r.SetConfig(dnsCfg)

	tests := []struct {
		name  string
		qname dnsname.FQDN
		qtype dns.Type
		ip    netip.Addr
		code  dns.RCode
	}{
		{"ipv4", "test1.ipn.dev.", dns.TypeA, testipv4, dns.RCodeSuccess},
		{"ipv6", "test2.ipn.dev.", dns.TypeAAAA, testipv6, dns.RCodeSuccess},
		{"no-ipv6", "test1.ipn.dev.", dns.TypeAAAA, netip.Addr{}, dns.RCodeSuccess},
		{"nxdomain", "test3.ipn.dev.", dns.TypeA, netip.Addr{}, dns.RCodeNameError},
		{"foreign domain", "google.com.", dns.TypeA, netip.Addr{}, dns.RCodeRefused},
		{"all", "test1.ipn.dev.", dns.TypeA, testipv4, dns.RCodeSuccess},
		{"mx-ipv4", "test1.ipn.dev.", dns.TypeMX, netip.Addr{}, dns.RCodeSuccess},
		{"mx-ipv6", "test2.ipn.dev.", dns.TypeMX, netip.Addr{}, dns.RCodeSuccess},
		{"mx-nxdomain", "test3.ipn.dev.", dns.TypeMX, netip.Addr{}, dns.RCodeNameError},
		{"ns-nxdomain", "test3.ipn.dev.", dns.TypeNS, netip.Addr{}, dns.RCodeNameError},
		{"onion-domain", "footest.onion.", dns.TypeA, netip.Addr{}, dns.RCodeNameError},
		{"magicdns", dnsSymbolicFQDN, dns.TypeA, netip.MustParseAddr("100.100.100.100"), dns.RCodeSuccess},
		{"via_invalid", dnsname.FQDN("via-."), dns.TypeAAAA, netip.Addr{}, dns.RCodeRefused},
		{"via_invalid_2", dnsname.FQDN("2-3-4-5-via-."), dns.TypeAAAA, netip.Addr{}, dns.RCodeRefused},

		// Hyphenated 4via6 format.
		// Without any suffix domain:
		{"via_form3_hex_bare", dnsname.FQDN("1-2-3-4-via-0xff."), dns.TypeAAAA, netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:ff:1.2.3.4"), dns.RCodeSuccess},
		{"via_form3_dec_bare", dnsname.FQDN("1-2-3-4-via-1."), dns.TypeAAAA, netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:1:1.2.3.4"), dns.RCodeSuccess},
		// With a Tailscale domain:
		{"via_form3_dec_ts.net", dnsname.FQDN("1-2-3-4-via-1.foo.ts.net."), dns.TypeAAAA, netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:1:1.2.3.4"), dns.RCodeSuccess},
		{"via_form3_dec_tailscale.net", dnsname.FQDN("1-2-3-4-via-1.foo.tailscale.net."), dns.TypeAAAA, netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:1:1.2.3.4"), dns.RCodeSuccess},
		// Non-Tailscale domain suffixes aren't allowed for now: (the allowed
		// suffixes are currently hard-coded and not plumbed via the netmap)
		{"via_form3_dec_example.com", dnsname.FQDN("1-2-3-4-via-1.example.com."), dns.TypeAAAA, netip.Addr{}, dns.RCodeRefused},
		{"via_form3_dec_examplets.net", dnsname.FQDN("1-2-3-4-via-1.examplets.net."), dns.TypeAAAA, netip.Addr{}, dns.RCodeRefused},

		// Resolve A and ALL types of resource records.
		{"via_type_a", dnsname.FQDN("1-2-3-4-via-1."), dns.TypeA, netip.Addr{}, dns.RCodeSuccess},
		{"via_invalid_type_a", dnsname.FQDN("1-2-3-4-via-."), dns.TypeA, netip.Addr{}, dns.RCodeRefused},
		{"via_type_all", dnsname.FQDN("1-2-3-4-via-1."), dns.TypeALL, netip.MustParseAddr("fd7a:115c:a1e0:b1a:0:1:1.2.3.4"), dns.RCodeSuccess},
		{"via_invalid_type_all", dnsname.FQDN("1-2-3-4-via-."), dns.TypeALL, netip.Addr{}, dns.RCodeRefused},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, code := r.resolveLocal(tt.qname, tt.qtype)
			if code != tt.code {
				t.Errorf("code = %v; want %v", code, tt.code)
			}
			// Only check ip for non-err
			if ip != tt.ip {
				t.Errorf("ip = %v; want %v", ip, tt.ip)
			}
		})
	}
}

func TestResolveLocalSubdomain(t *testing.T) {
	r := newResolver(t)
	defer r.Close()

	// Configure with SubdomainHosts set for test1.ipn.dev
	cfg := Config{
		Hosts: map[dnsname.FQDN][]netip.Addr{
			"test1.ipn.dev.": {testipv4},
			"test2.ipn.dev.": {testipv6},
		},
		LocalDomains:   []dnsname.FQDN{"ipn.dev."},
		SubdomainHosts: set.Of[dnsname.FQDN]("test1.ipn.dev."),
	}
	r.SetConfig(cfg)

	tests := []struct {
		name  string
		qname dnsname.FQDN
		qtype dns.Type
		ip    netip.Addr
		code  dns.RCode
	}{
		// Exact matches still work
		{"exact-ipv4", "test1.ipn.dev.", dns.TypeA, testipv4, dns.RCodeSuccess},
		{"exact-ipv6", "test2.ipn.dev.", dns.TypeAAAA, testipv6, dns.RCodeSuccess},

		// Subdomain of test1 resolves (test1 has SubdomainHosts set)
		{"subdomain-ipv4", "foo.test1.ipn.dev.", dns.TypeA, testipv4, dns.RCodeSuccess},
		{"subdomain-deep", "bar.foo.test1.ipn.dev.", dns.TypeA, testipv4, dns.RCodeSuccess}, // Multi-level subdomain

		// Subdomain of test2 does NOT resolve (test2 lacks SubdomainHosts)
		{"subdomain-no-cap", "foo.test2.ipn.dev.", dns.TypeAAAA, netip.Addr{}, dns.RCodeNameError},

		// Non-existent parent still returns NXDOMAIN
		{"subdomain-no-parent", "foo.test3.ipn.dev.", dns.TypeA, netip.Addr{}, dns.RCodeNameError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, code := r.resolveLocal(tt.qname, tt.qtype)
			if code != tt.code {
				t.Errorf("code = %v; want %v", code, tt.code)
			}
			if ip != tt.ip {
				t.Errorf("ip = %v; want %v", ip, tt.ip)
			}
		})
	}
}

// fakeMagicDNSHosts is a MagicDNSHosts for tests, serving from fixed maps.
type fakeMagicDNSHosts struct {
	hosts     map[dnsname.FQDN][]netip.Addr
	subdomain set.Set[dnsname.FQDN]
	ptr       map[netip.Addr]dnsname.FQDN
}

func (f fakeMagicDNSHosts) LookupHost(fqdn dnsname.FQDN) (ips []netip.Addr, ok bool) {
	ips, ok = f.hosts[fqdn]
	return ips, ok
}

func (f fakeMagicDNSHosts) LookupPTR(ip netip.Addr) (_ dnsname.FQDN, ok bool) {
	name, ok := f.ptr[ip]
	return name, ok
}

func (f fakeMagicDNSHosts) SubdomainHost(fqdn dnsname.FQDN) bool {
	return f.subdomain.Contains(fqdn)
}

// Tests forward, subdomain, and reverse resolution served on demand
// via the MagicDNSHosts hook, and that entries pushed via Config.Hosts
// take precedence over the hook.
func TestResolveLocalMagicDNSHosts(t *testing.T) {
	r := newResolver(t)
	defer r.Close()

	r.SetConfig(Config{
		Hosts: map[dnsname.FQDN][]netip.Addr{
			"extra.ipn.dev.": {netip.MustParseAddr("100.100.1.1")},
			"both.ipn.dev.":  {netip.MustParseAddr("100.100.2.2")},
		},
		LocalDomains: []dnsname.FQDN{"ipn.dev.", "64.100.in-addr.arpa."},
	})
	node4 := netip.MustParseAddr("100.64.0.7")
	node6 := netip.MustParseAddr("fd7a:115c:a1e0::7")
	r.SetMagicDNSHosts(fakeMagicDNSHosts{
		hosts: map[dnsname.FQDN][]netip.Addr{
			"node.ipn.dev.":   {node4, node6},
			"v4only.ipn.dev.": {node4},
			"subber.ipn.dev.": {node4},
			"both.ipn.dev.":   {netip.MustParseAddr("100.100.9.9")}, // masked by Config.Hosts
		},
		subdomain: set.Of[dnsname.FQDN]("subber.ipn.dev."),
		ptr:       map[netip.Addr]dnsname.FQDN{node4: "node.ipn.dev."},
	})

	tests := []struct {
		name  string
		qname dnsname.FQDN
		qtype dns.Type
		ip    netip.Addr
		code  dns.RCode
	}{
		{"hook-ipv4", "node.ipn.dev.", dns.TypeA, node4, dns.RCodeSuccess},
		{"hook-ipv6", "node.ipn.dev.", dns.TypeAAAA, node6, dns.RCodeSuccess},
		// A known name with no records of the queried family is
		// "name exists, no records", not NXDOMAIN.
		{"hook-no-ipv6", "v4only.ipn.dev.", dns.TypeAAAA, netip.Addr{}, dns.RCodeSuccess},
		{"hook-nxdomain", "gone.ipn.dev.", dns.TypeA, netip.Addr{}, dns.RCodeNameError},
		{"hook-foreign", "google.com.", dns.TypeA, netip.Addr{}, dns.RCodeRefused},
		{"hook-subdomain", "foo.subber.ipn.dev.", dns.TypeA, node4, dns.RCodeSuccess},
		{"hook-subdomain-deep", "bar.foo.subber.ipn.dev.", dns.TypeA, node4, dns.RCodeSuccess},
		{"hook-subdomain-no-cap", "foo.node.ipn.dev.", dns.TypeA, netip.Addr{}, dns.RCodeNameError},
		// Config.Hosts entries (control's ExtraRecords) are
		// consulted before the hook.
		{"config-hosts", "extra.ipn.dev.", dns.TypeA, netip.MustParseAddr("100.100.1.1"), dns.RCodeSuccess},
		{"config-hosts-precedence", "both.ipn.dev.", dns.TypeA, netip.MustParseAddr("100.100.2.2"), dns.RCodeSuccess},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip, code := r.resolveLocal(tt.qname, tt.qtype)
			if code != tt.code {
				t.Errorf("code = %v; want %v", code, tt.code)
			}
			if ip != tt.ip {
				t.Errorf("ip = %v; want %v", ip, tt.ip)
			}
		})
	}

	revTests := []struct {
		name string
		q    dnsname.FQDN
		want dnsname.FQDN
		code dns.RCode
	}{
		{"hook-ptr", "7.0.64.100.in-addr.arpa.", "node.ipn.dev.", dns.RCodeSuccess},
		{"hook-ptr-nxdomain", "8.0.64.100.in-addr.arpa.", "", dns.RCodeNameError},
		{"hook-ptr-foreign", "5.4.3.2.in-addr.arpa.", "", dns.RCodeRefused},
	}
	for _, tt := range revTests {
		t.Run(tt.name, func(t *testing.T) {
			name, code := r.resolveLocalReverse(tt.q)
			if code != tt.code {
				t.Errorf("code = %v; want %v", code, tt.code)
			}
			if name != tt.want {
				t.Errorf("name = %v; want %v", name, tt.want)
			}
		})
	}
}

func TestResolveLocalReverse(t *testing.T) {
	r := newResolver(t)
	defer r.Close()

	r.SetConfig(dnsCfg)

	tests := []struct {
		name string
		q    dnsname.FQDN
		want dnsname.FQDN
		code dns.RCode
	}{
		{"ipv4", testipv4Arpa, "test1.ipn.dev.", dns.RCodeSuccess},
		{"ipv6", testipv6Arpa, "test2.ipn.dev.", dns.RCodeSuccess},
		{"ipv4_nxdomain", dnsname.FQDN("5.3.2.1.in-addr.arpa."), "", dns.RCodeNameError},
		{"ipv6_nxdomain", dnsname.FQDN("0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.1.0.0.0.ip6.arpa."), "", dns.RCodeNameError},
		{"nxdomain", dnsname.FQDN("2.3.4.5.in-addr.arpa."), "", dns.RCodeRefused},
		{"magicdns", dnsname.FQDN("100.100.100.100.in-addr.arpa."), dnsSymbolicFQDN, dns.RCodeSuccess},
		{"ipv6_4to6", dnsname.FQDN("4.6.4.6.4.6.2.6.6.9.d.c.3.4.8.4.2.1.b.a.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa."), dnsSymbolicFQDN, dns.RCodeSuccess},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, code := r.resolveLocalReverse(tt.q)
			if code != tt.code {
				t.Errorf("code = %v; want %v", code, tt.code)
			}
			if name != tt.want {
				t.Errorf("ip = %v; want %v", name, tt.want)
			}
		})
	}
}

func ipv6Works() bool {
	c, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func generateTXT(size int, source rand.Source) []string {
	const sizePerTXT = 120

	if size%2 != 0 {
		panic("even lengths only")
	}

	rng := rand.New(source)

	txts := make([]string, 0, size/sizePerTXT+1)

	raw := make([]byte, sizePerTXT/2)

	rem := size
	for ; rem > sizePerTXT; rem -= sizePerTXT {
		rng.Read(raw)
		txts = append(txts, hex.EncodeToString(raw))
	}
	if rem > 0 {
		rng.Read(raw[:rem/2])
		txts = append(txts, hex.EncodeToString(raw[:rem/2]))
	}

	return txts
}

func TestDelegate(t *testing.T) {
	tstest.ResourceCheck(t)

	if !ipv6Works() {
		t.Skip("skipping test that requires localhost IPv6")
	}

	randSource := rand.NewSource(4)

	// smallTXT does not require EDNS
	smallTXT := generateTXT(300, randSource)

	// medTXT and largeTXT are responses that require EDNS but we would like to
	// support these sizes of response without truncation because they are
	// moderately common.
	medTXT := generateTXT(1200, randSource)
	largeTXT := generateTXT(3900, randSource)

	// xlargeTXT is slightly above the maximum response size that we support,
	// so there should be truncation.
	xlargeTXT := generateTXT(5000, randSource)

	// hugeTXT is significantly larger than any typical MTU and will require
	// significant fragmentation. For buffer management reasons, we do not
	// intend to handle responses this large, so there should be truncation.
	hugeTXT := generateTXT(64000, randSource)

	records := []any{
		"test.site.",
		resolveToIP(testipv4, testipv6, "dns.test.site."),
		"LCtesT.SiTe.",
		resolveToIPLowercase(testipv4, testipv6, "dns.test.site."),
		"nxdomain.site.", resolveToNXDOMAIN,
		"small.txt.", resolveToTXT(smallTXT, noEdns),
		"smalledns.txt.", resolveToTXT(smallTXT, 512),
		"med.txt.", resolveToTXT(medTXT, 1500),
		"large.txt.", resolveToTXT(largeTXT, maxResponseBytes),
		"xlarge.txt.", resolveToTXT(xlargeTXT, 8000),
		"huge.txt.", resolveToTXT(hugeTXT, 65527),
	}
	v4server := serveDNS(t, "127.0.0.1:0", records...)
	defer v4server.Shutdown()
	v6server := serveDNS(t, "[::1]:0", records...)
	defer v6server.Shutdown()

	r := newResolver(t)
	defer r.Close()

	cfg := dnsCfg
	cfg.Routes = map[dnsname.FQDN][]*dnstype.Resolver{
		".": {
			&dnstype.Resolver{Addr: v4server.PacketConn.LocalAddr().String()},
			&dnstype.Resolver{Addr: v6server.PacketConn.LocalAddr().String()},
		},
	}
	r.SetConfig(cfg)

	tests := []struct {
		title    string
		query    []byte
		response dnsResponse
	}{
		{
			"ipv4",
			dnspacket("test.site.", dns.TypeA, noEdns),
			dnsResponse{ip: testipv4, rcode: dns.RCodeSuccess},
		},
		{
			"ipv6",
			dnspacket("test.site.", dns.TypeAAAA, noEdns),
			dnsResponse{ip: testipv6, rcode: dns.RCodeSuccess},
		},
		{
			"ns",
			dnspacket("test.site.", dns.TypeNS, noEdns),
			dnsResponse{name: "dns.test.site.", rcode: dns.RCodeSuccess},
		},
		{
			"ipv4",
			dnspacket("LCtesT.SiTe.", dns.TypeA, noEdns),
			dnsResponse{ip: testipv4, rcode: dns.RCodeSuccess},
		},
		{
			"ipv6",
			dnspacket("LCtesT.SiTe.", dns.TypeAAAA, noEdns),
			dnsResponse{ip: testipv6, rcode: dns.RCodeSuccess},
		},
		{
			"ns",
			dnspacket("LCtesT.SiTe.", dns.TypeNS, noEdns),
			dnsResponse{name: "dns.test.site.", rcode: dns.RCodeSuccess},
		},
		{
			"nxdomain",
			dnspacket("nxdomain.site.", dns.TypeA, noEdns),
			dnsResponse{rcode: dns.RCodeNameError},
		},
		{
			"smalltxt",
			dnspacket("small.txt.", dns.TypeTXT, 8000),
			dnsResponse{txt: smallTXT, rcode: dns.RCodeSuccess, requestEdns: true, requestEdnsSize: maxResponseBytes},
		},
		{
			"smalltxtedns",
			dnspacket("smalledns.txt.", dns.TypeTXT, 512),
			dnsResponse{
				txt:              smallTXT,
				rcode:            dns.RCodeSuccess,
				requestEdns:      true,
				requestEdnsSize:  512,
				responseEdns:     true,
				responseEdnsSize: 512,
			},
		},
		{
			"medtxt",
			dnspacket("med.txt.", dns.TypeTXT, 2000),
			dnsResponse{
				txt:              medTXT,
				rcode:            dns.RCodeSuccess,
				requestEdns:      true,
				requestEdnsSize:  2000,
				responseEdns:     true,
				responseEdnsSize: 1500,
			},
		},
		{
			"largetxt",
			dnspacket("large.txt.", dns.TypeTXT, maxResponseBytes),
			dnsResponse{
				txt:              largeTXT,
				rcode:            dns.RCodeSuccess,
				requestEdns:      true,
				requestEdnsSize:  maxResponseBytes,
				responseEdns:     true,
				responseEdnsSize: maxResponseBytes,
			},
		},
		{
			"xlargetxt",
			dnspacket("xlarge.txt.", dns.TypeTXT, 8000),
			dnsResponse{
				rcode:     dns.RCodeSuccess,
				truncated: true,
				// request/response EDNS fields will be unset because of
				// they were truncated away
			},
		},
		{
			"hugetxt",
			dnspacket("huge.txt.", dns.TypeTXT, 8000),
			dnsResponse{
				rcode:     dns.RCodeSuccess,
				truncated: true,
				// request/response EDNS fields will be unset because of
				// they were truncated away
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.title, func(t *testing.T) {
			if tt.title == "hugetxt" && runtime.GOOS == "darwin" {
				t.Skip("known to not work on macOS: https://github.com/tailscale/tailscale/issues/2229")
			}
			if tt.title == "hugetxt" && runtime.GOOS == "openbsd" {
				// OpenBSD's default UDP socket buffers are smaller
				// than the response, so the server can't send it
				// and the forwarder couldn't receive it.
				t.Skip("UDP socket buffers too small on OpenBSD")
			}
			payload, err := syncRespond(r, tt.query)
			if err != nil {
				t.Errorf("err = %v; want nil", err)
				return
			}
			response, err := unpackResponse(payload)
			if err != nil {
				t.Errorf("extract: err = %v; want nil (in %x)", err, payload)
				return
			}
			if response.rcode != tt.response.rcode {
				t.Errorf("rcode = %v; want %v", response.rcode, tt.response.rcode)
			}
			if response.ip != tt.response.ip {
				t.Errorf("ip = %v; want %v", response.ip, tt.response.ip)
			}
			if response.name != tt.response.name {
				t.Errorf("name = %v; want %v", response.name, tt.response.name)
			}
			if len(response.txt) != len(tt.response.txt) {
				t.Errorf("%v txt records, want %v txt records", len(response.txt), len(tt.response.txt))
			} else {
				for i := range response.txt {
					if response.txt[i] != tt.response.txt[i] {
						t.Errorf("txt record %v is %s, want %s", i, response.txt[i], tt.response.txt[i])
					}
				}
			}
			if response.requestEdns != tt.response.requestEdns {
				t.Errorf("requestEdns = %v; want %v", response.requestEdns, tt.response.requestEdns)
			}
			if response.requestEdnsSize != tt.response.requestEdnsSize {
				t.Errorf("requestEdnsSize = %v; want %v", response.requestEdnsSize, tt.response.requestEdnsSize)
			}
			if response.responseEdns != tt.response.responseEdns {
				t.Errorf("responseEdns = %v; want %v", response.requestEdns, tt.response.requestEdns)
			}
			if response.responseEdnsSize != tt.response.responseEdnsSize {
				t.Errorf("responseEdnsSize = %v; want %v", response.responseEdnsSize, tt.response.responseEdnsSize)
			}
		})
	}
}

func TestDelegateSplitRoute(t *testing.T) {
	test4 := netip.MustParseAddr("2.3.4.5")
	test6 := netip.MustParseAddr("ff::1")

	server1 := serveDNS(t, "127.0.0.1:0",
		"test.site.", resolveToIP(testipv4, testipv6, "dns.test.site."))
	defer server1.Shutdown()
	server2 := serveDNS(t, "127.0.0.1:0",
		"test.other.", resolveToIP(test4, test6, "dns.other."))
	defer server2.Shutdown()

	r := newResolver(t)
	defer r.Close()

	cfg := dnsCfg
	cfg.Routes = map[dnsname.FQDN][]*dnstype.Resolver{
		".":      {{Addr: server1.PacketConn.LocalAddr().String()}},
		"other.": {{Addr: server2.PacketConn.LocalAddr().String()}},
	}
	r.SetConfig(cfg)

	tests := []struct {
		title    string
		query    []byte
		response dnsResponse
	}{
		{
			"general",
			dnspacket("test.site.", dns.TypeA, noEdns),
			dnsResponse{ip: testipv4, rcode: dns.RCodeSuccess},
		},
		{
			"override",
			dnspacket("test.other.", dns.TypeA, noEdns),
			dnsResponse{ip: test4, rcode: dns.RCodeSuccess},
		},
	}

	for _, tt := range tests {
		t.Run(tt.title, func(t *testing.T) {
			payload, err := syncRespond(r, tt.query)
			if err != nil {
				t.Errorf("err = %v; want nil", err)
				return
			}
			response, err := unpackResponse(payload)
			if err != nil {
				t.Errorf("extract: err = %v; want nil (in %x)", err, payload)
				return
			}
			if response.rcode != tt.response.rcode {
				t.Errorf("rcode = %v; want %v", response.rcode, tt.response.rcode)
			}
			if response.ip != tt.response.ip {
				t.Errorf("ip = %v; want %v", response.ip, tt.response.ip)
			}
			if response.name != tt.response.name {
				t.Errorf("name = %v; want %v", response.name, tt.response.name)
			}
		})
	}
}

var allResponse = []byte{
	0x00, 0x00, // transaction id: 0
	0x84, 0x00, // flags: response, authoritative, no error
	0x00, 0x01, // one question
	0x00, 0x01, // one answer
	0x00, 0x00, 0x00, 0x00, // no authority or additional RRs
	// Question:
	0x05, 0x74, 0x65, 0x73, 0x74, 0x31, 0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00, // name
	0x00, 0xff, 0x00, 0x01, // type ALL, class IN
	// Answer:
	0x05, 0x74, 0x65, 0x73, 0x74, 0x31, 0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00, // name
	0x00, 0x01, 0x00, 0x01, // type A, class IN
	0x00, 0x00, 0x00, 0x05, // TTL: 5
	0x00, 0x04, // length: 4 bytes
	0x01, 0x02, 0x03, 0x04, // A: 1.2.3.4
}

var ipv4Response = []byte{
	0x00, 0x00, // transaction id: 0
	0x84, 0x00, // flags: response, authoritative, no error
	0x00, 0x01, // one question
	0x00, 0x01, // one answer
	0x00, 0x00, 0x00, 0x00, // no authority or additional RRs
	// Question:
	0x05, 0x74, 0x65, 0x73, 0x74, 0x31, 0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00, // name
	0x00, 0x01, 0x00, 0x01, // type A, class IN
	// Answer:
	0x05, 0x74, 0x65, 0x73, 0x74, 0x31, 0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00, // name
	0x00, 0x01, 0x00, 0x01, // type A, class IN
	0x00, 0x00, 0x00, 0x05, // TTL: 5
	0x00, 0x04, // length: 4 bytes
	0x01, 0x02, 0x03, 0x04, // A: 1.2.3.4
}

var ipv6Response = []byte{
	0x00, 0x00, // transaction id: 0
	0x84, 0x00, // flags: response, authoritative, no error
	0x00, 0x01, // one question
	0x00, 0x01, // one answer
	0x00, 0x00, 0x00, 0x00, // no authority or additional RRs
	// Question:
	0x05, 0x74, 0x65, 0x73, 0x74, 0x32, 0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00, // name
	0x00, 0x1c, 0x00, 0x01, // type AAAA, class IN
	// Answer:
	0x05, 0x74, 0x65, 0x73, 0x74, 0x32, 0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00, // name
	0x00, 0x1c, 0x00, 0x01, // type AAAA, class IN
	0x00, 0x00, 0x00, 0x05, // TTL: 5
	0x00, 0x10, // length: 16 bytes
	// AAAA: 0001:0203:0405:0607:0809:0A0B:0C0D:0E0F
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0xb, 0xc, 0xd, 0xe, 0xf,
}

var ipv4UppercaseResponse = []byte{
	0x00, 0x00, // transaction id: 0
	0x84, 0x00, // flags: response, authoritative, no error
	0x00, 0x01, // one question
	0x00, 0x01, // one answer
	0x00, 0x00, 0x00, 0x00, // no authority or additional RRs
	// Question:
	0x05, 0x54, 0x45, 0x53, 0x54, 0x31, 0x03, 0x49, 0x50, 0x4e, 0x03, 0x44, 0x45, 0x56, 0x00, // name
	0x00, 0x01, 0x00, 0x01, // type A, class IN
	// Answer:
	0x05, 0x54, 0x45, 0x53, 0x54, 0x31, 0x03, 0x49, 0x50, 0x4e, 0x03, 0x44, 0x45, 0x56, 0x00, // name
	0x00, 0x01, 0x00, 0x01, // type A, class IN
	0x00, 0x00, 0x00, 0x05, // TTL: 5
	0x00, 0x04, // length: 4 bytes
	0x01, 0x02, 0x03, 0x04, // A: 1.2.3.4
}

var ptrResponse = []byte{
	0x00, 0x00, // transaction id: 0
	0x84, 0x00, // flags: response, authoritative, no error
	0x00, 0x01, // one question
	0x00, 0x01, // one answer
	0x00, 0x00, 0x00, 0x00, // no authority or additional RRs
	// Question: 4.3.2.1.in-addr.arpa
	0x01, 0x34, 0x01, 0x33, 0x01, 0x32, 0x01, 0x31, 0x07,
	0x69, 0x6e, 0x2d, 0x61, 0x64, 0x64, 0x72, 0x04, 0x61, 0x72, 0x70, 0x61, 0x00,
	0x00, 0x0c, 0x00, 0x01, // type PTR, class IN
	// Answer: 4.3.2.1.in-addr.arpa
	0x01, 0x34, 0x01, 0x33, 0x01, 0x32, 0x01, 0x31, 0x07,
	0x69, 0x6e, 0x2d, 0x61, 0x64, 0x64, 0x72, 0x04, 0x61, 0x72, 0x70, 0x61, 0x00,
	0x00, 0x0c, 0x00, 0x01, // type PTR, class IN
	0x00, 0x00, 0x00, 0x05, // TTL: 5
	0x00, 0x0f, // length: 15 bytes
	// PTR: test1.ipn.dev
	0x05, 0x74, 0x65, 0x73, 0x74, 0x31, 0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00,
}

var ptrResponse6 = []byte{
	0x00, 0x00, // transaction id: 0
	0x84, 0x00, // flags: response, authoritative, no error
	0x00, 0x01, // one question
	0x00, 0x01, // one answer
	0x00, 0x00, 0x00, 0x00, // no authority or additional RRs
	// Question: f.0.e.0.d.0.c.0.b.0.a.0.9.0.8.0.7.0.6.0.5.0.4.0.3.0.2.0.1.0.0.0.ip6.arpa
	0x01, 0x66, 0x01, 0x30, 0x01, 0x65, 0x01, 0x30,
	0x01, 0x64, 0x01, 0x30, 0x01, 0x63, 0x01, 0x30,
	0x01, 0x62, 0x01, 0x30, 0x01, 0x61, 0x01, 0x30,
	0x01, 0x39, 0x01, 0x30, 0x01, 0x38, 0x01, 0x30,
	0x01, 0x37, 0x01, 0x30, 0x01, 0x36, 0x01, 0x30,
	0x01, 0x35, 0x01, 0x30, 0x01, 0x34, 0x01, 0x30,
	0x01, 0x33, 0x01, 0x30, 0x01, 0x32, 0x01, 0x30,
	0x01, 0x31, 0x01, 0x30, 0x01, 0x30, 0x01, 0x30,
	0x03, 0x69, 0x70, 0x36,
	0x04, 0x61, 0x72, 0x70, 0x61, 0x00,
	0x00, 0x0c, 0x00, 0x01, // type PTR, class IN6
	// Answer: f.0.e.0.d.0.c.0.b.0.a.0.9.0.8.0.7.0.6.0.5.0.4.0.3.0.2.0.1.0.0.0.ip6.arpa
	0x01, 0x66, 0x01, 0x30, 0x01, 0x65, 0x01, 0x30,
	0x01, 0x64, 0x01, 0x30, 0x01, 0x63, 0x01, 0x30,
	0x01, 0x62, 0x01, 0x30, 0x01, 0x61, 0x01, 0x30,
	0x01, 0x39, 0x01, 0x30, 0x01, 0x38, 0x01, 0x30,
	0x01, 0x37, 0x01, 0x30, 0x01, 0x36, 0x01, 0x30,
	0x01, 0x35, 0x01, 0x30, 0x01, 0x34, 0x01, 0x30,
	0x01, 0x33, 0x01, 0x30, 0x01, 0x32, 0x01, 0x30,
	0x01, 0x31, 0x01, 0x30, 0x01, 0x30, 0x01, 0x30,
	0x03, 0x69, 0x70, 0x36,
	0x04, 0x61, 0x72, 0x70, 0x61, 0x00,
	0x00, 0x0c, 0x00, 0x01, // type PTR, class IN
	0x00, 0x00, 0x00, 0x05, // TTL: 5
	0x00, 0x0f, // length: 15 bytes
	// PTR: test2.ipn.dev
	0x05, 0x74, 0x65, 0x73, 0x74, 0x32, 0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00,
}

// soaTestTime is what tests pin timeNow to when comparing golden
// packets containing an SOA, whose serial is the response time in
// unix seconds.
var soaTestTime = time.Unix(0x12345678, 0)

// soaAuthority is the authority section attached to negative
// responses (NXDOMAIN and no-data) for the ipn.dev zone, communicating
// the negative-caching TTL per RFC 2308.
var soaAuthority = []byte{
	0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00, // zone: ipn.dev.
	0x00, 0x06, 0x00, 0x01, // type SOA, class IN
	0x00, 0x00, 0x00, 0x0a, // TTL: 10
	0x00, 0x26, // rdlength: 38
	0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00, // mname: ipn.dev.
	0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00, // rname: ipn.dev.
	0x12, 0x34, 0x56, 0x78, // serial: soaTestTime as unix seconds
	0x00, 0x00, 0x00, 0x0a, // refresh: 10
	0x00, 0x00, 0x00, 0x0a, // retry: 10
	0x00, 0x00, 0x00, 0x0a, // expire: 10
	0x00, 0x00, 0x00, 0x0a, // minimum (negative-caching TTL): 10
}

var nxdomainResponse = append([]byte{
	0x00, 0x00, // transaction id: 0
	0x84, 0x03, // flags: response, authoritative, error: nxdomain
	0x00, 0x01, // one question
	0x00, 0x00, // no answers
	0x00, 0x01, 0x00, 0x00, // one authority RR (the SOA), no additional RRs
	// Question:
	0x05, 0x74, 0x65, 0x73, 0x74, 0x33, 0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00, // name
	0x00, 0x01, 0x00, 0x01, // type A, class IN
}, soaAuthority...)

var emptyResponse = append([]byte{
	0x00, 0x00, // transaction id: 0
	0x84, 0x00, // flags: response, authoritative, no error
	0x00, 0x01, // one question
	0x00, 0x00, // no answers
	0x00, 0x01, 0x00, 0x00, // one authority RR (the SOA), no additional RRs
	// Question:
	0x05, 0x74, 0x65, 0x73, 0x74, 0x31, 0x03, 0x69, 0x70, 0x6e, 0x03, 0x64, 0x65, 0x76, 0x00, // name
	0x00, 0x1c, 0x00, 0x01, // type AAAA, class IN
}, soaAuthority...)

func TestFull(t *testing.T) {
	tstest.Replace(t, &timeNow, func() time.Time { return soaTestTime })
	r := newResolver(t)
	defer r.Close()

	r.SetConfig(dnsCfg)

	// One full packet and one error packet
	tests := []struct {
		name     string
		request  []byte
		response []byte
	}{
		{"all", dnspacket("test1.ipn.dev.", dns.TypeALL, noEdns), allResponse},
		{"ipv4", dnspacket("test1.ipn.dev.", dns.TypeA, noEdns), ipv4Response},
		{"ipv6", dnspacket("test2.ipn.dev.", dns.TypeAAAA, noEdns), ipv6Response},
		{"no-ipv6", dnspacket("test1.ipn.dev.", dns.TypeAAAA, noEdns), emptyResponse},
		{"upper", dnspacket("TEST1.IPN.DEV.", dns.TypeA, noEdns), ipv4UppercaseResponse},
		{"ptr4", dnspacket("4.3.2.1.in-addr.arpa.", dns.TypePTR, noEdns), ptrResponse},
		{"ptr6", dnspacket("f.0.e.0.d.0.c.0.b.0.a.0.9.0.8.0.7.0.6.0.5.0.4.0.3.0.2.0.1.0.0.0.ip6.arpa.",
			dns.TypePTR, noEdns), ptrResponse6},
		{"nxdomain", dnspacket("test3.ipn.dev.", dns.TypeA, noEdns), nxdomainResponse},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response, err := syncRespond(r, tt.request)
			if err != nil {
				t.Errorf("err = %v; want nil", err)
			}
			if !bytes.Equal(response, tt.response) {
				t.Errorf("response = %x; want %x", response, tt.response)
			}
		})
	}
}

// TestNegativeCachingSOA verifies that negative responses (NXDOMAIN
// and no-data) for zones we're authoritative for carry an SOA record
// in the authority section, bounding downstream resolvers' negative
// caching to negativeTTL per RFC 2308. Without it, some resolvers
// (notably macOS's mDNSResponder) seem to cache the nonexistence of
// a name for a really long time, so nodes renamed in the admin
// console don't start resolving under their new name for a while
// (tailscale/corp#45631).
func TestNegativeCachingSOA(t *testing.T) {
	r := newResolver(t)
	defer r.Close()
	r.SetConfig(dnsCfg)

	tests := []struct {
		name     string
		request  []byte
		zone     string
		wantCode dns.RCode
	}{
		{"nxdomain", dnspacket("test3.ipn.dev.", dns.TypeA, noEdns), "ipn.dev.", dns.RCodeNameError},
		{"nodata-aaaa", dnspacket("test1.ipn.dev.", dns.TypeAAAA, noEdns), "ipn.dev.", dns.RCodeSuccess},
		{"nxdomain-ptr", dnspacket("9.3.2.1.in-addr.arpa.", dns.TypePTR, noEdns), "3.2.1.in-addr.arpa.", dns.RCodeNameError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response, err := syncRespond(r, tt.request)
			if err != nil {
				t.Fatalf("err = %v; want nil", err)
			}
			var p dns.Parser
			hdr, err := p.Start(response)
			if err != nil {
				t.Fatal(err)
			}
			if hdr.RCode != tt.wantCode {
				t.Errorf("RCode = %v; want %v", hdr.RCode, tt.wantCode)
			}
			if err := p.SkipAllQuestions(); err != nil {
				t.Fatal(err)
			}
			if err := p.SkipAllAnswers(); err != nil {
				t.Fatal(err)
			}
			ah, err := p.AuthorityHeader()
			if err != nil {
				t.Fatalf("AuthorityHeader: %v (no authority section?)", err)
			}
			if got := ah.Name.String(); got != tt.zone {
				t.Errorf("authority name = %q; want %q", got, tt.zone)
			}
			if ah.Type != dns.TypeSOA {
				t.Errorf("authority type = %v; want SOA", ah.Type)
			}
			wantTTL := uint32(negativeTTL / time.Second)
			if ah.TTL != wantTTL {
				t.Errorf("authority TTL = %v; want %v", ah.TTL, wantTTL)
			}
			soa, err := p.SOAResource()
			if err != nil {
				t.Fatal(err)
			}
			if soa.MinTTL != wantTTL {
				t.Errorf("SOA minimum = %v; want %v", soa.MinTTL, wantTTL)
			}
		})
	}
}

func TestAllocs(t *testing.T) {
	r := newResolver(t)
	defer r.Close()
	r.SetConfig(dnsCfg)

	// It is seemingly pointless to test allocs in the delegate path,
	// as dialer.Dial -> Read -> Write alone comprise 12 allocs.
	tests := []struct {
		name  string
		query []byte
		want  uint64
	}{
		// Name lowercasing, response slice created by dns.NewBuilder,
		// and closure allocation from go call.
		{"forward", dnspacket("test1.ipn.dev.", dns.TypeA, noEdns), 3},
		// 3 extra allocs in rdnsNameToIPv4 and one in marshalPTRRecord (dns.NewName).
		{"reverse", dnspacket("4.3.2.1.in-addr.arpa.", dns.TypePTR, noEdns), 5},
	}

	for _, tt := range tests {
		err := tstest.MinAllocsPerRun(t, tt.want, func() {
			syncRespond(r, tt.query)
		})
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

func TestTrimRDNSBonjourPrefix(t *testing.T) {
	tests := []struct {
		in   dnsname.FQDN
		want bool
	}{
		{"b._dns-sd._udp.0.10.20.172.in-addr.arpa.", true},
		{"db._dns-sd._udp.0.10.20.172.in-addr.arpa.", true},
		{"r._dns-sd._udp.0.10.20.172.in-addr.arpa.", true},
		{"dr._dns-sd._udp.0.10.20.172.in-addr.arpa.", true},
		{"lb._dns-sd._udp.0.10.20.172.in-addr.arpa.", true},
		{"qq._dns-sd._udp.0.10.20.172.in-addr.arpa.", false},
		{"0.10.20.172.in-addr.arpa.", false},
		{"lb._dns-sd._udp.ts-dns.test.", true},
	}

	for _, test := range tests {
		got := hasRDNSBonjourPrefix(test.in)
		if got != test.want {
			t.Errorf("trimRDNSBonjourPrefix(%q) = %v, want %v", test.in, got, test.want)
		}
	}
}

func BenchmarkFull(b *testing.B) {
	server := serveDNS(b, "127.0.0.1:0",
		"test.site.", resolveToIP(testipv4, testipv6, "dns.test.site."))
	defer server.Shutdown()

	r := newResolver(b)
	defer r.Close()

	cfg := dnsCfg
	cfg.Routes = map[dnsname.FQDN][]*dnstype.Resolver{
		".": {{Addr: server.PacketConn.LocalAddr().String()}},
	}

	tests := []struct {
		name    string
		request []byte
	}{
		{"forward", dnspacket("test1.ipn.dev.", dns.TypeA, noEdns)},
		{"reverse", dnspacket("4.3.2.1.in-addr.arpa.", dns.TypePTR, noEdns)},
		{"delegated", dnspacket("test.site.", dns.TypeA, noEdns)},
	}

	for _, tt := range tests {
		b.Run(tt.name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				syncRespond(r, tt.request)
			}
		})
	}
}

func TestMarshalResponseFormatError(t *testing.T) {
	resp := new(response)
	resp.Header.RCode = dns.RCodeFormatError
	v, err := marshalResponse(resp)
	if err != nil {
		t.Errorf("marshal error: %v", err)
	}
	t.Logf("response: %q", v)
}

func TestForwardLinkSelection(t *testing.T) {
	configCall := make(chan string, 1)
	tstest.Replace(t, &initListenConfig, func(nc *net.ListenConfig, netMon *netmon.Monitor, tunName string) error {
		select {
		case configCall <- tunName:
			return nil
		default:
			t.Error("buffer full")
			return errors.New("buffer full")
		}
	})

	// specialIP is some IP we pretend that our link selector
	// routes differently.
	specialIP := netaddr.IPv4(1, 2, 3, 4)

	bus := eventbustest.NewBus(t)

	netMon, err := netmon.New(bus, logger.WithPrefix(t.Logf, ".... netmon: "))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { netMon.Close() })

	fwd := newForwarder(t.Logf, netMon, linkSelFunc(func(ip netip.Addr) string {
		if ip == netaddr.IPv4(1, 2, 3, 4) {
			return "special"
		}
		return ""
	}), new(tsdial.Dialer), health.NewTracker(bus), nil /* no control knobs */)

	// Test non-special IP.
	if got, err := fwd.packetListener(netip.Addr{}); err != nil {
		t.Fatal(err)
	} else if got != stdNetPacketListener {
		t.Errorf("for IP zero value, didn't get expected packet listener")
	}
	select {
	case v := <-configCall:
		t.Errorf("unexpected ListenConfig call, with tunName %q", v)
	default:
	}

	// Test that our special IP generates a call to initListenConfig.
	if got, err := fwd.packetListener(specialIP); err != nil {
		t.Fatal(err)
	} else if got == stdNetPacketListener {
		t.Errorf("special IP returned std packet listener; expected unique one")
	}
	if v, ok := <-configCall; !ok {
		t.Errorf("didn't get ListenConfig call")
	} else if v != "special" {
		t.Errorf("got tunName %q; want 'special'", v)
	}
}

type linkSelFunc func(ip netip.Addr) string

func (f linkSelFunc) PickLink(ip netip.Addr) string { return f(ip) }

func TestAndroidProtectedPacketListener(t *testing.T) {
	protectedPL := nettype.MakePacketListenerWithNetIP(new(net.ListenConfig))
	var gotProtectedIPs []netip.Addr
	tstest.Replace(t, &initListenConfig, nil)
	tstest.Replace(t, &androidProtectedPacketListener, func(logf logger.Logf, netMon *netmon.Monitor, ip netip.Addr) nettype.PacketListenerWithNetIP {
		if netMon == nil || !ip.IsValid() {
			return nil
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || tsaddr.IsTailscaleIP(ip) {
			return nil
		}
		gotProtectedIPs = append(gotProtectedIPs, ip)
		return protectedPL
	})

	bus := eventbustest.NewBus(t)
	netMon, err := netmon.New(bus, logger.WithPrefix(t.Logf, "netmon: "))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { netMon.Close() })

	splitDNSIP := netip.MustParseAddr("10.50.0.53")
	extDNSIP := netip.MustParseAddr("8.8.8.8")
	tsIP := netip.MustParseAddr("100.64.0.53")

	fwd := newForwarder(t.Logf, netMon, linkSelFunc(func(ip netip.Addr) string {
		if ip == splitDNSIP {
			return "tun0"
		}
		return ""
	}), new(tsdial.Dialer), health.NewTracker(bus), nil)

	// External upstream DNS IP: must use protected listener (VpnService.protect).
	if got, err := fwd.packetListener(extDNSIP); err != nil {
		t.Fatal(err)
	} else if got != protectedPL {
		t.Errorf("external IP %v did not use protected packet listener", extDNSIP)
	}

	// Split-DNS server routed over Tailscale (PickLink != ""): must NOT be protected.
	if got, err := fwd.packetListener(splitDNSIP); err != nil {
		t.Fatal(err)
	} else if got != stdNetPacketListener {
		t.Errorf("Tailscale-routed split DNS IP %v used protected listener; want stdNetPacketListener", splitDNSIP)
	}

	// Tailscale IP: must NOT be protected.
	if got, err := fwd.packetListener(tsIP); err != nil {
		t.Fatal(err)
	} else if got != stdNetPacketListener {
		t.Errorf("Tailscale IP %v used protected listener; want stdNetPacketListener", tsIP)
	}

	// Loopback, IPv4-mapped loopback, IPv4-mapped Tailscale IP, and invalid IP: must NOT be protected.
	for _, skipIP := range []netip.Addr{
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("::ffff:127.0.0.1"),
		netip.MustParseAddr("::ffff:100.64.0.53"),
		{},
	} {
		if got, err := fwd.packetListener(skipIP); err != nil {
			t.Fatal(err)
		} else if got != stdNetPacketListener {
			t.Errorf("IP %v used protected listener; want stdNetPacketListener", skipIP)
		}
	}

	// Nil netMon must safely fall back to stdNetPacketListener.
	fwdNilNetMon := &forwarder{logf: t.Logf}
	if got, err := fwdNilNetMon.packetListener(extDNSIP); err != nil {
		t.Fatal(err)
	} else if got != stdNetPacketListener {
		t.Errorf("nil netMon used protected listener; want stdNetPacketListener")
	}

	// Nil linkSel with valid netMon must still protect external IPs.
	fwdNilLinkSel := newForwarder(t.Logf, netMon, nil, new(tsdial.Dialer), health.NewTracker(bus), nil)
	if got, err := fwdNilLinkSel.packetListener(extDNSIP); err != nil {
		t.Fatal(err)
	} else if got != protectedPL {
		t.Errorf("nil linkSel with external IP did not use protected listener")
	}

	if len(gotProtectedIPs) != 2 || gotProtectedIPs[0] != extDNSIP || gotProtectedIPs[1] != extDNSIP {
		t.Errorf("protected IPs = %v, want [%v %v]", gotProtectedIPs, extDNSIP, extDNSIP)
	}
}

func TestHandleExitNodeDNSQueryWithNetPkg(t *testing.T) {
	records := []any{
		"no-records.test.",
		dnsHandler(),

		"one-a.test.",
		dnsHandler(netip.MustParseAddr("1.2.3.4")),

		"two-a.test.",
		dnsHandler(netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("5.6.7.8")),

		"one-aaaa.test.",
		dnsHandler(netip.MustParseAddr("1::2")),

		"two-aaaa.test.",
		dnsHandler(netip.MustParseAddr("1::2"), netip.MustParseAddr("3::4")),

		"nx-domain.test.",
		resolveToNXDOMAIN,

		"4.3.2.1.in-addr.arpa.",
		dnsHandler(miekdns.PTR{Ptr: "foo.com."}),

		"cname.test.",
		weirdoGoCNAMEHandler("the-target.foo."),

		"txt.test.",
		dnsHandler(
			miekdns.TXT{Txt: []string{"txt1=one"}},
			miekdns.TXT{Txt: []string{"txt2=two"}},
			miekdns.TXT{Txt: []string{"txt3=three"}},
		),

		"srv.test.",
		dnsHandler(
			miekdns.SRV{
				Priority: 1,
				Weight:   2,
				Port:     3,
				Target:   "foo.com.",
			},
			miekdns.SRV{
				Priority: 4,
				Weight:   5,
				Port:     6,
				Target:   "bar.com.",
			},
		),

		"ns.test.",
		dnsHandler(miekdns.NS{Ns: "ns1.foo."}, miekdns.NS{Ns: "ns2.bar."}),
	}
	v4server := serveDNS(t, "127.0.0.1:0", records...)
	defer v4server.Shutdown()

	// backendResolver is the resolver between
	// handleExitNodeDNSQueryWithNetPkg and its upstream resolver,
	// which in this test's case is the miekg/dns test DNS server
	// (v4server).
	backResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", v4server.PacketConn.LocalAddr().String())
		},
	}

	t.Run("no_such_host", func(t *testing.T) {
		res, err := handleExitNodeDNSQueryWithNetPkg(context.Background(), t.Logf, backResolver, &response{
			Header: dns.Header{
				ID:       123,
				Response: true,
				OpCode:   0, // query
			},
			Question: dns.Question{
				Name:  dns.MustNewName("nx-domain.test."),
				Type:  dns.TypeA,
				Class: dns.ClassINET,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res) < dnsHeaderLen {
			t.Fatal("short reply")
		}
		rcode := dns.RCode(res[3] & 0x0f)
		if rcode != dns.RCodeNameError {
			t.Errorf("RCode = %v; want dns.RCodeNameError", rcode)
			t.Logf("Response was: %q", res)
		}
	})

	matchPacked := func(want string) func(t testing.TB, got []byte) {
		return func(t testing.TB, got []byte) {
			if string(got) == want {
				return
			}
			t.Errorf("unexpected reply.\n got: %q\nwant: %q\n", got, want)
			t.Errorf("\nin hex:\n got: % 2x\nwant: % 2x\n", got, want)
		}
	}

	tests := []struct {
		Type  dns.Type
		Name  string
		Check func(t testing.TB, got []byte)
	}{
		{
			Type:  dns.TypeA,
			Name:  "one-a.test.",
			Check: matchPacked("\x00{\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00\x05one-a\x04test\x00\x00\x01\x00\x01\x05one-a\x04test\x00\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04\x01\x02\x03\x04"),
		},
		{
			Type:  dns.TypeA,
			Name:  "two-a.test.",
			Check: matchPacked("\x00{\x84\x00\x00\x01\x00\x02\x00\x00\x00\x00\x05two-a\x04test\x00\x00\x01\x00\x01\xc0\f\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04\x01\x02\x03\x04\xc0\f\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04\x05\x06\a\b"),
		},
		{
			Type:  dns.TypeAAAA,
			Name:  "one-aaaa.test.",
			Check: matchPacked("\x00{\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00\bone-aaaa\x04test\x00\x00\x1c\x00\x01\bone-aaaa\x04test\x00\x00\x1c\x00\x01\x00\x00\x00\x05\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02"),
		},
		{
			Type:  dns.TypeAAAA,
			Name:  "two-aaaa.test.",
			Check: matchPacked("\x00{\x84\x00\x00\x01\x00\x02\x00\x00\x00\x00\btwo-aaaa\x04test\x00\x00\x1c\x00\x01\xc0\f\x00\x1c\x00\x01\x00\x00\x00\x05\x00\x10\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\xc0\f\x00\x1c\x00\x01\x00\x00\x00\x05\x00\x10\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04"),
		},
		{
			Type:  dns.TypePTR,
			Name:  "4.3.2.1.in-addr.arpa.",
			Check: matchPacked("\x00{\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00\x014\x013\x012\x011\ain-addr\x04arpa\x00\x00\f\x00\x01\x014\x013\x012\x011\ain-addr\x04arpa\x00\x00\f\x00\x01\x00\x00\x00\x05\x00\t\x03foo\x03com\x00"),
		},
		{
			Type:  dns.TypeCNAME,
			Name:  "cname.test.",
			Check: matchPacked("\x00{\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00\x05cname\x04test\x00\x00\x05\x00\x01\x05cname\x04test\x00\x00\x05\x00\x01\x00\x00\x00\x05\x00\x10\nthe-target\x03foo\x00"),
		},

		// No records of various types
		{
			Type:  dns.TypeA,
			Name:  "no-records.test.",
			Check: matchPacked("\x00{\x84\x03\x00\x01\x00\x00\x00\x00\x00\x00\nno-records\x04test\x00\x00\x01\x00\x01"),
		},
		{
			Type:  dns.TypeAAAA,
			Name:  "no-records.test.",
			Check: matchPacked("\x00{\x84\x03\x00\x01\x00\x00\x00\x00\x00\x00\nno-records\x04test\x00\x00\x1c\x00\x01"),
		},
		{
			Type:  dns.TypeCNAME,
			Name:  "no-records.test.",
			Check: matchPacked("\x00{\x84\x03\x00\x01\x00\x00\x00\x00\x00\x00\nno-records\x04test\x00\x00\x05\x00\x01"),
		},
		{
			Type:  dns.TypeSRV,
			Name:  "no-records.test.",
			Check: matchPacked("\x00{\x84\x03\x00\x01\x00\x00\x00\x00\x00\x00\nno-records\x04test\x00\x00!\x00\x01"),
		},
		{
			Type:  dns.TypeTXT,
			Name:  "txt.test.",
			Check: matchPacked("\x00{\x84\x00\x00\x01\x00\x03\x00\x00\x00\x00\x03txt\x04test\x00\x00\x10\x00\x01\x03txt\x04test\x00\x00\x10\x00\x01\x00\x00\x00\x05\x00\t\btxt1=one\x03txt\x04test\x00\x00\x10\x00\x01\x00\x00\x00\x05\x00\t\btxt2=two\x03txt\x04test\x00\x00\x10\x00\x01\x00\x00\x00\x05\x00\v\ntxt3=three"),
		},
		{
			Type:  dns.TypeSRV,
			Name:  "srv.test.",
			Check: matchPacked("\x00{\x84\x00\x00\x01\x00\x02\x00\x00\x00\x00\x03srv\x04test\x00\x00!\x00\x01\x03srv\x04test\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x0f\x00\x01\x00\x02\x00\x03\x03foo\x03com\x00\x03srv\x04test\x00\x00!\x00\x01\x00\x00\x00\x05\x00\x0f\x00\x04\x00\x05\x00\x06\x03bar\x03com\x00"),
		},
		{
			Type:  dns.TypeNS,
			Name:  "ns.test.",
			Check: matchPacked("\x00{\x84\x00\x00\x01\x00\x02\x00\x00\x00\x00\x02ns\x04test\x00\x00\x02\x00\x01\x02ns\x04test\x00\x00\x02\x00\x01\x00\x00\x00\x05\x00\t\x03ns1\x03foo\x00\x02ns\x04test\x00\x00\x02\x00\x01\x00\x00\x00\x05\x00\t\x03ns2\x03bar\x00"),
		},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%v_%v", tt.Type, strings.Trim(tt.Name, ".")), func(t *testing.T) {
			got, err := handleExitNodeDNSQueryWithNetPkg(context.Background(), t.Logf, backResolver, &response{
				Header: dns.Header{
					ID:       123,
					Response: true,
					OpCode:   0, // query
				},
				Question: dns.Question{
					Name:  dns.MustNewName(tt.Name),
					Type:  tt.Type,
					Class: dns.ClassINET,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) < dnsHeaderLen {
				t.Errorf("short record")
			}
			if tt.Check != nil {
				tt.Check(t, got)
				if t.Failed() {
					t.Errorf("Got: %q\nIn hex: % 02x", got, got)
				}
			}
		})
	}

	wrapRes := newWrapResolver(backResolver)
	ctx := context.Background()

	t.Run("wrap_ip_a", func(t *testing.T) {
		ips, err := wrapRes.LookupIP(ctx, "ip", "two-a.test.")
		if err != nil {
			t.Fatal(err)
		}
		if got, want := ips, []net.IP{
			net.ParseIP("1.2.3.4").To4(),
			net.ParseIP("5.6.7.8").To4(),
		}; !reflect.DeepEqual(got, want) {
			t.Errorf("LookupIP = %v; want %v", got, want)
		}
	})

	t.Run("wrap_ip_aaaa", func(t *testing.T) {
		ips, err := wrapRes.LookupIP(ctx, "ip", "two-aaaa.test.")
		if err != nil {
			t.Fatal(err)
		}
		if got, want := ips, []net.IP{
			net.ParseIP("1::2"),
			net.ParseIP("3::4"),
		}; !reflect.DeepEqual(got, want) {
			t.Errorf("LookupIP(v6) = %v; want %v", got, want)
		}
	})

	t.Run("wrap_ip_nx", func(t *testing.T) {
		ips, err := wrapRes.LookupIP(ctx, "ip", "nx-domain.test.")
		if !isGoNoSuchHostError(err) {
			t.Errorf("no NX domain = (%v, %v); want no host error", ips, err)
		}
	})

	t.Run("wrap_srv", func(t *testing.T) {
		_, srvs, err := wrapRes.LookupSRV(ctx, "", "", "srv.test.")
		if err != nil {
			t.Fatal(err)
		}
		if got, want := srvs, []*net.SRV{
			{
				Target:   "foo.com.",
				Priority: 1,
				Weight:   2,
				Port:     3,
			},
			{
				Target:   "bar.com.",
				Priority: 4,
				Weight:   5,
				Port:     6,
			},
		}; !reflect.DeepEqual(got, want) {
			jgot, _ := json.Marshal(got)
			jwant, _ := json.Marshal(want)
			t.Errorf("SRV = %s; want %s", jgot, jwant)
		}
	})

	t.Run("wrap_txt", func(t *testing.T) {
		txts, err := wrapRes.LookupTXT(ctx, "txt.test.")
		if err != nil {
			t.Fatal(err)
		}
		if got, want := txts, []string{"txt1=one", "txt2=two", "txt3=three"}; !reflect.DeepEqual(got, want) {
			t.Errorf("TXT = %q; want %q", got, want)
		}
	})

	t.Run("wrap_ns", func(t *testing.T) {
		nss, err := wrapRes.LookupNS(ctx, "ns.test.")
		if err != nil {
			t.Fatal(err)
		}
		if got, want := nss, []*net.NS{
			{Host: "ns1.foo."},
			{Host: "ns2.bar."},
		}; !reflect.DeepEqual(got, want) {
			jgot, _ := json.Marshal(got)
			jwant, _ := json.Marshal(want)
			t.Errorf("NS = %s; want %s", jgot, jwant)
		}
	})
}

// newWrapResolver returns a resolver that uses r (via handleExitNodeDNSQueryWithNetPkg)
// to make DNS requests.
func newWrapResolver(r *net.Resolver) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return &wrapResolverConn{ctx: ctx, r: r}, nil
		},
	}
}

type wrapResolverConn struct {
	ctx context.Context
	r   *net.Resolver
	buf bytes.Buffer
}

var _ net.PacketConn = (*wrapResolverConn)(nil)

func (*wrapResolverConn) Close() error                       { return nil }
func (*wrapResolverConn) LocalAddr() net.Addr                { return fakeAddr{} }
func (*wrapResolverConn) RemoteAddr() net.Addr               { return fakeAddr{} }
func (*wrapResolverConn) SetDeadline(t time.Time) error      { return nil }
func (*wrapResolverConn) SetReadDeadline(t time.Time) error  { return nil }
func (*wrapResolverConn) SetWriteDeadline(t time.Time) error { return nil }

func (a *wrapResolverConn) Read(p []byte) (n int, err error) {
	n, _, err = a.ReadFrom(p)
	return
}

func (a *wrapResolverConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	n, err = a.buf.Read(p)
	return n, fakeAddr{}, err
}

func (a *wrapResolverConn) Write(packet []byte) (n int, err error) {
	return a.WriteTo(packet, fakeAddr{})
}

func (a *wrapResolverConn) WriteTo(q []byte, _ net.Addr) (n int, err error) {
	resp := parseExitNodeQuery(q)
	if resp == nil {
		return 0, errors.New("bad query")
	}
	res, err := handleExitNodeDNSQueryWithNetPkg(context.Background(), log.Printf, a.r, resp)
	if err != nil {
		return 0, err
	}
	a.buf.Write(res)
	return len(q), nil
}

type fakeAddr struct{}

func (fakeAddr) Network() string { return "unused" }
func (fakeAddr) String() string  { return "unused-todoAddr" }

func TestUnARPA(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", ""},
		{"bad", ""},
		{"4.4.8.8.in-addr.arpa.", "8.8.4.4"},
		{".in-addr.arpa.", ""},
		{"e.0.0.2.0.0.0.0.0.0.0.0.0.0.0.0.b.0.8.0.a.0.0.4.0.b.8.f.7.0.6.2.ip6.arpa.", "2607:f8b0:400a:80b::200e"},
		{".ip6.arpa.", ""},
	}
	for _, tt := range tests {
		got, ok := unARPA(tt.in)
		if ok != (got != "") {
			t.Errorf("inconsistent results for %q: (%q, %v)", tt.in, got, ok)
		}
		if got != tt.want {
			t.Errorf("unARPA(%q) = %q; want %q", tt.in, got, tt.want)
		}
	}
}

// TestServfail validates that a SERVFAIL error response is returned if
// all upstream resolvers respond with SERVFAIL.
//
// See: https://github.com/tailscale/tailscale/issues/4722
func TestServfail(t *testing.T) {
	server := serveDNS(t, "127.0.0.1:0", "test.site.", miekdns.HandlerFunc(func(w miekdns.ResponseWriter, req *miekdns.Msg) {
		m := new(miekdns.Msg)
		m.Rcode = miekdns.RcodeServerFailure
		w.WriteMsg(m)
	}))
	defer server.Shutdown()

	r := newResolver(t)
	defer r.Close()

	cfg := dnsCfg
	cfg.Routes = map[dnsname.FQDN][]*dnstype.Resolver{
		".": {{Addr: server.PacketConn.LocalAddr().String()}},
	}
	r.SetConfig(cfg)

	pkt, err := syncRespond(r, dnspacket("test.site.", dns.TypeA, noEdns))
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}

	// The upstream server's SERVFAIL bytes are returned directly.
	wantPkt := []byte{
		0x00, 0x00, // transaction id: 0
		0x00, 0x02, // flags: error: servfail
		0x00, 0x00, // no questions (upstream sent a minimal response)
		0x00, 0x00, // no answers
		0x00, 0x00, 0x00, 0x00, // no authority or additional RRs
	}

	if !bytes.Equal(pkt, wantPkt) {
		t.Errorf("response was %X, want %X", pkt, wantPkt)
	}
}

// TestLocalResponseTCFlagIntegration tests that checkResponseSizeAndSetTC is
// correctly applied to local DNS responses through the Resolver.Query integration path.
// This complements the unit test in forwarder_test.go by verifying the end-to-end behavior.
func TestLocalResponseTCFlagIntegration(t *testing.T) {
	r := newResolver(t)
	defer r.Close()

	r.SetConfig(dnsCfg)

	tests := []struct {
		name      string
		query     []byte
		family    string
		wantTCSet bool
		desc      string
	}{
		{
			name:      "UDP_small_local_response_no_TC",
			query:     dnspacket("test1.ipn.dev.", dns.TypeA, noEdns),
			family:    "udp",
			wantTCSet: false,
			desc:      "Small local response (< 512 bytes) should not have TC flag set",
		},
		{
			name:      "TCP_local_response_no_TC",
			query:     dnspacket("test1.ipn.dev.", dns.TypeA, noEdns),
			family:    "tcp",
			wantTCSet: false,
			desc:      "TCP queries should skip TC flag setting (even for large responses)",
		},
		{
			name:      "UDP_EDNS_request_small_response",
			query:     dnspacket("test1.ipn.dev.", dns.TypeA, 1500),
			family:    "udp",
			wantTCSet: false,
			desc:      "Small response with EDNS request should not have TC flag set",
		},
		{
			name:      "UDP_IPv6_response_no_TC",
			query:     dnspacket("test2.ipn.dev.", dns.TypeAAAA, noEdns),
			family:    "udp",
			wantTCSet: false,
			desc:      "Small IPv6 local response should not have TC flag set",
		},
		{
			name:      "UDP_reverse_lookup_no_TC",
			query:     dnspacket("4.3.2.1.in-addr.arpa.", dns.TypePTR, noEdns),
			family:    "udp",
			wantTCSet: false,
			desc:      "Small reverse lookup response should not have TC flag set",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := r.Query(context.Background(), tt.query, tt.family, netip.AddrPort{})
			if err != nil {
				t.Fatalf("Query failed: %v", err)
			}
			response := res.Bs

			if len(response) < headerBytes {
				t.Fatalf("Response too small: %d bytes", len(response))
			}

			hasTC := truncatedFlagSet(response)
			if hasTC != tt.wantTCSet {
				t.Errorf("%s: TC flag = %v, want %v (response size=%d bytes)", tt.desc, hasTC, tt.wantTCSet, len(response))
			}

			// Verify response is valid by parsing it (if possible)
			// Note: unpackResponse may not support all record types (e.g., PTR)
			parsed, err := unpackResponse(response)
			if err == nil {
				// Verify the truncated field in parsed response matches the flag
				if parsed.truncated != hasTC {
					t.Errorf("Parsed truncated field (%v) doesn't match TC flag (%v)", parsed.truncated, hasTC)
				}
			} else {
				// For unsupported types, just verify we can parse the header
				var parser dns.Parser
				h, err := parser.Start(response)
				if err != nil {
					t.Errorf("Failed to parse DNS header: %v", err)
				} else {
					// Verify header truncated flag matches
					if h.Truncated != hasTC {
						t.Errorf("Header truncated field (%v) doesn't match TC flag (%v)", h.Truncated, hasTC)
					}
				}
			}

			// Verify response size is reasonable (local responses are typically small)
			if len(response) > 1000 {
				t.Logf("Warning: Local response is unusually large: %d bytes", len(response))
			}
		})
	}
}

func TestHostResolverFallbackUnix(t *testing.T) {
	const (
		otherTSNet = "funnel.other-tailnet.ts.net."
		otherIP    = "198.51.100.7"
		corpHost   = "app.corp.example.com."
		corpIP     = "192.0.2.53"
		globalIP   = "192.0.2.99"
	)

	var hostHits atomic.Int32
	hostServer := serveDNS(t, "127.0.0.1:0", ".", miekdns.HandlerFunc(func(w miekdns.ResponseWriter, req *miekdns.Msg) {
		hostHits.Add(1)
		m := new(miekdns.Msg)
		m.SetReply(req)
		if len(req.Question) > 0 && req.Question[0].Name == otherTSNet && req.Question[0].Qtype == miekdns.TypeA {
			m.Answer = append(m.Answer, &miekdns.A{
				Hdr: miekdns.RR_Header{Name: otherTSNet, Rrtype: miekdns.TypeA, Class: miekdns.ClassINET, Ttl: 60},
				A:   net.ParseIP(otherIP),
			})
		} else {
			m.Rcode = miekdns.RcodeNameError
		}
		w.WriteMsg(m)
	}))
	defer hostServer.Shutdown()
	hostAddr := netip.MustParseAddrPort(hostServer.PacketConn.LocalAddr().String())

	splitServer := serveDNS(t, "127.0.0.1:0", ".", miekdns.HandlerFunc(func(w miekdns.ResponseWriter, req *miekdns.Msg) {
		m := new(miekdns.Msg)
		m.SetReply(req)
		m.Answer = append(m.Answer, &miekdns.A{
			Hdr: miekdns.RR_Header{Name: req.Question[0].Name, Rrtype: miekdns.TypeA, Class: miekdns.ClassINET, Ttl: 60},
			A:   net.ParseIP(corpIP),
		})
		w.WriteMsg(m)
	}))
	defer splitServer.Shutdown()

	globalServer := serveDNS(t, "127.0.0.1:0", ".", miekdns.HandlerFunc(func(w miekdns.ResponseWriter, req *miekdns.Msg) {
		m := new(miekdns.Msg)
		m.SetReply(req)
		m.Answer = append(m.Answer, &miekdns.A{
			Hdr: miekdns.RR_Header{Name: req.Question[0].Name, Rrtype: miekdns.TypeA, Class: miekdns.ClassINET, Ttl: 60},
			A:   net.ParseIP(globalIP),
		})
		w.WriteMsg(m)
	}))
	defer globalServer.Shutdown()

	baseCfg := Config{
		Hosts: map[dnsname.FQDN][]netip.Addr{
			"node.my-tailnet.ts.net.": {netip.MustParseAddr("100.64.0.1")},
		},
		LocalDomains: []dnsname.FQDN{"my-tailnet.ts.net."},
		Routes: map[dnsname.FQDN][]*dnstype.Resolver{
			"corp.example.com.": {{Addr: splitServer.PacketConn.LocalAddr().String()}},
		},
	}

	parseRCodeAndIP := func(t *testing.T, bs []byte) (dns.RCode, netip.Addr) {
		t.Helper()
		var p dns.Parser
		hdr, err := p.Start(bs)
		if err != nil {
			t.Fatalf("parse header: %v", err)
		}
		if err := p.SkipAllQuestions(); err != nil {
			t.Fatalf("skip questions: %v", err)
		}
		var ip netip.Addr
		for {
			ah, err := p.AnswerHeader()
			if err == dns.ErrSectionDone {
				break
			}
			if err != nil {
				t.Fatalf("answer header: %v", err)
			}
			switch ah.Type {
			case dns.TypeA:
				a, err := p.AResource()
				if err != nil {
					t.Fatalf("A resource: %v", err)
				}
				ip = netip.AddrFrom4(a.A)
			default:
				if err := p.SkipAnswer(); err != nil {
					t.Fatalf("skip answer: %v", err)
				}
			}
		}
		return hdr.RCode, ip
	}

	t.Run("non_local_ts_net", func(t *testing.T) {
		hostHits.Store(0)
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			return []netip.AddrPort{hostAddr}, nil
		}
		r.SetConfig(baseCfg)

		bs, err := syncRespond(r, dnspacket(otherTSNet, dns.TypeA, noEdns))
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		rcode, ip := parseRCodeAndIP(t, bs)
		if rcode != dns.RCodeSuccess || ip != netip.MustParseAddr(otherIP) {
			t.Fatalf("got (%v, %v), want (NOERROR, %s)", rcode, ip, otherIP)
		}
		if hostHits.Load() == 0 {
			t.Fatal("expected host resolver to be queried")
		}
	})

	t.Run("filters_tailscale_service_ips", func(t *testing.T) {
		hostHits.Store(0)
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "darwin"
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			return []netip.AddrPort{
				netip.AddrPortFrom(tsaddr.TailscaleServiceIP(), 53),
				netip.AddrPortFrom(tsaddr.TailscaleServiceIPv6(), 53),
				hostAddr,
			}, nil
		}
		r.SetConfig(baseCfg)

		bs, err := syncRespond(r, dnspacket(otherTSNet, dns.TypeA, noEdns))
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		rcode, ip := parseRCodeAndIP(t, bs)
		if rcode != dns.RCodeSuccess || ip != netip.MustParseAddr(otherIP) {
			t.Fatalf("got (%v, %v), want (NOERROR, %s)", rcode, ip, otherIP)
		}
	})

	t.Run("only_tailscale_service_ips_returns_servfail", func(t *testing.T) {
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			return []netip.AddrPort{
				netip.AddrPortFrom(tsaddr.TailscaleServiceIP(), 53),
				netip.AddrPortFrom(tsaddr.TailscaleServiceIPv6(), 53),
			}, nil
		}
		r.SetConfig(baseCfg)
		r.forwarder.cloudHostFallback = nil

		bs, err := syncRespond(r, dnspacket(otherTSNet, dns.TypeA, noEdns))
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		rcode, _ := parseRCodeAndIP(t, bs)
		if rcode != dns.RCodeServerFailure {
			t.Fatalf("rcode = %v, want SERVFAIL", rcode)
		}
	})

	t.Run("resolv_conf_error_returns_servfail", func(t *testing.T) {
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			return nil, errors.New("no resolv.conf")
		}
		r.SetConfig(baseCfg)
		r.forwarder.cloudHostFallback = nil

		bs, err := syncRespond(r, dnspacket(otherTSNet, dns.TypeA, noEdns))
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		rcode, _ := parseRCodeAndIP(t, bs)
		if rcode != dns.RCodeServerFailure {
			t.Fatalf("rcode = %v, want SERVFAIL", rcode)
		}
	})

	t.Run("local_domain_does_not_fallback", func(t *testing.T) {
		hostHits.Store(0)
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			t.Error("hostStubResolvers should not be called for LocalDomains")
			return []netip.AddrPort{hostAddr}, nil
		}
		r.SetConfig(baseCfg)

		bs, err := syncRespond(r, dnspacket("missing.my-tailnet.ts.net.", dns.TypeA, noEdns))
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		rcode, _ := parseRCodeAndIP(t, bs)
		if rcode != dns.RCodeNameError {
			t.Fatalf("rcode = %v, want NXDOMAIN", rcode)
		}
		if hostHits.Load() != 0 {
			t.Fatalf("hostHits = %d, want 0", hostHits.Load())
		}
	})

	t.Run("local_host_does_not_fallback", func(t *testing.T) {
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			t.Error("hostStubResolvers should not be called for local hosts")
			return []netip.AddrPort{hostAddr}, nil
		}
		r.SetConfig(baseCfg)

		bs, err := syncRespond(r, dnspacket("node.my-tailnet.ts.net.", dns.TypeA, noEdns))
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		rcode, ip := parseRCodeAndIP(t, bs)
		if rcode != dns.RCodeSuccess || ip != netip.MustParseAddr("100.64.0.1") {
			t.Fatalf("got (%v, %v), want (NOERROR, 100.64.0.1)", rcode, ip)
		}
	})

	t.Run("configured_split_route_does_not_fallback", func(t *testing.T) {
		hostHits.Store(0)
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			t.Error("hostStubResolvers should not be called for configured split routes")
			return []netip.AddrPort{hostAddr}, nil
		}
		r.SetConfig(baseCfg)

		bs, err := syncRespond(r, dnspacket(corpHost, dns.TypeA, noEdns))
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		rcode, ip := parseRCodeAndIP(t, bs)
		if rcode != dns.RCodeSuccess || ip != netip.MustParseAddr(corpIP) {
			t.Fatalf("got (%v, %v), want (NOERROR, %s)", rcode, ip, corpIP)
		}
	})

	t.Run("configured_global_route_does_not_fallback", func(t *testing.T) {
		hostHits.Store(0)
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			t.Error("hostStubResolvers should not be called when a global '.' route is set")
			return []netip.AddrPort{hostAddr}, nil
		}
		cfg := baseCfg
		cfg.Routes = map[dnsname.FQDN][]*dnstype.Resolver{
			".": {{Addr: globalServer.PacketConn.LocalAddr().String()}},
		}
		r.SetConfig(cfg)

		bs, err := syncRespond(r, dnspacket(otherTSNet, dns.TypeA, noEdns))
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		rcode, ip := parseRCodeAndIP(t, bs)
		if rcode != dns.RCodeSuccess || ip != netip.MustParseAddr(globalIP) {
			t.Fatalf("got (%v, %v), want (NOERROR, %s)", rcode, ip, globalIP)
		}
	})

	t.Run("bonjour_rdns_does_not_fallback", func(t *testing.T) {
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			t.Error("hostStubResolvers should not be called for Bonjour rDNS")
			return []netip.AddrPort{hostAddr}, nil
		}
		r.SetConfig(baseCfg)

		bs, err := syncRespond(r, dnspacket("b._dns-sd._udp.0.1.168.192.in-addr.arpa.", dns.TypePTR, noEdns))
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		rcode, _ := parseRCodeAndIP(t, bs)
		if rcode != dns.RCodeNameError {
			t.Fatalf("rcode = %v, want NXDOMAIN", rcode)
		}
	})

	t.Run("ambient_suffix_route_does_not_fallback", func(t *testing.T) {
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			t.Error("hostStubResolvers should not be called for ambient suffix routes like internal.")
			return []netip.AddrPort{hostAddr}, nil
		}
		r.SetConfig(baseCfg)
		// Simulate GCP's ambient "internal." route.
		r.forwarder.mu.Lock()
		r.forwarder.routes = append([]route{{
			Suffix:    "internal.",
			Resolvers: resolversWithDelays([]*dnstype.Resolver{{Addr: splitServer.PacketConn.LocalAddr().String()}}),
			ambient:   true,
		}}, r.forwarder.routes...)
		r.forwarder.mu.Unlock()

		bs, err := syncRespond(r, dnspacket("metadata.google.internal.", dns.TypeA, noEdns))
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		rcode, ip := parseRCodeAndIP(t, bs)
		if rcode != dns.RCodeSuccess || ip != netip.MustParseAddr(corpIP) {
			t.Fatalf("got (%v, %v), want (NOERROR, %s)", rcode, ip, corpIP)
		}
	})

	t.Run("loop_protection_singleflight_caps_at_one_hop", func(t *testing.T) {
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"

		var loopHits atomic.Int32
		loopServer := serveDNS(t, "127.0.0.1:0", ".", miekdns.HandlerFunc(func(w miekdns.ResponseWriter, req *miekdns.Msg) {
			loopHits.Add(1)
			raw, err := req.Pack()
			if err != nil {
				t.Errorf("pack: %v", err)
				return
			}
			// Bound the recursive query so the test finishes quickly.
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()
			resp, err := r.Query(ctx, raw, "udp", netip.MustParseAddrPort("127.0.0.1:5353"))
			if err != nil {
				return
			}
			var m miekdns.Msg
			if err := m.Unpack(resp.Bs); err == nil {
				w.WriteMsg(&m)
			}
		}))
		defer loopServer.Shutdown()

		loopAddr := netip.MustParseAddrPort(loopServer.PacketConn.LocalAddr().String())
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			return []netip.AddrPort{loopAddr}, nil
		}
		r.SetConfig(baseCfg)
		r.forwarder.cloudHostFallback = nil

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		_, err := r.Query(ctx, dnspacket(otherTSNet, dns.TypeA, noEdns), "udp", netip.AddrPort{})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Query err = %v, want context.DeadlineExceeded", err)
		}
		if got := loopHits.Load(); got != 1 {
			t.Fatalf("loopHits = %d, want 1", got)
		}
	})

	t.Run("singleflight_coalesces_concurrent_queries_and_preserves_txid", func(t *testing.T) {
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"

		var hits atomic.Int32
		release := make(chan struct{})
		started := make(chan struct{})
		slowServer := serveDNS(t, "127.0.0.1:0", ".", miekdns.HandlerFunc(func(w miekdns.ResponseWriter, req *miekdns.Msg) {
			if hits.Add(1) == 1 {
				close(started)
			}
			<-release
			m := new(miekdns.Msg)
			m.SetReply(req)
			m.Answer = append(m.Answer, &miekdns.A{
				Hdr: miekdns.RR_Header{Name: req.Question[0].Name, Rrtype: miekdns.TypeA, Class: miekdns.ClassINET, Ttl: 60},
				A:   net.ParseIP(otherIP),
			})
			w.WriteMsg(m)
		}))
		defer slowServer.Shutdown()

		slowAddr := netip.MustParseAddrPort(slowServer.PacketConn.LocalAddr().String())
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			return []netip.AddrPort{slowAddr}, nil
		}
		r.SetConfig(baseCfg)

		q1 := dnspacket(otherTSNet, dns.TypeA, noEdns)
		q1[0], q1[1] = 0x11, 0x22
		q2 := dnspacket(otherTSNet, dns.TypeA, noEdns)
		q2[0], q2[1] = 0x33, 0x44

		type result struct {
			resp *Response
			err  error
		}
		ch1 := make(chan result, 1)
		ch2 := make(chan result, 1)

		go func() {
			resp, err := r.Query(context.Background(), q1, "udp", netip.AddrPort{})
			ch1 <- result{resp, err}
		}()
		<-started
		go func() {
			resp, err := r.Query(context.Background(), q2, "udp", netip.AddrPort{})
			ch2 <- result{resp, err}
		}()
		// Give q2 a moment to join the in-flight singleflight call.
		time.Sleep(25 * time.Millisecond)
		close(release)

		r1 := <-ch1
		r2 := <-ch2
		if r1.err != nil || r2.err != nil {
			t.Fatalf("errors: r1=%v, r2=%v", r1.err, r2.err)
		}
		if r1.resp.Bs[0] != 0x11 || r1.resp.Bs[1] != 0x22 {
			t.Errorf("r1 txid = %02x%02x, want 1122", r1.resp.Bs[0], r1.resp.Bs[1])
		}
		if r2.resp.Bs[0] != 0x33 || r2.resp.Bs[1] != 0x44 {
			t.Errorf("r2 txid = %02x%02x, want 3344", r2.resp.Bs[0], r2.resp.Bs[1])
		}
		if got := hits.Load(); got != 1 {
			t.Fatalf("upstream hits = %d, want 1", got)
		}
	})

	t.Run("singleflight_separates_case_and_flags", func(t *testing.T) {
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"

		var hits atomic.Int32
		release := make(chan struct{})
		started := make(chan struct{})
		slowServer := serveDNS(t, "127.0.0.1:0", ".", miekdns.HandlerFunc(func(w miekdns.ResponseWriter, req *miekdns.Msg) {
			if hits.Add(1) == 1 {
				close(started)
			}
			<-release
			m := new(miekdns.Msg)
			m.SetReply(req)
			m.Answer = append(m.Answer, &miekdns.A{
				Hdr: miekdns.RR_Header{Name: req.Question[0].Name, Rrtype: miekdns.TypeA, Class: miekdns.ClassINET, Ttl: 60},
				A:   net.ParseIP(otherIP),
			})
			w.WriteMsg(m)
		}))
		defer slowServer.Shutdown()

		slowAddr := netip.MustParseAddrPort(slowServer.PacketConn.LocalAddr().String())
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			return []netip.AddrPort{slowAddr}, nil
		}
		r.SetConfig(baseCfg)

		buildQuery := func(txid uint16, name string, rd bool) []byte {
			b := dns.NewBuilder(nil, dns.Header{ID: txid, RecursionDesired: rd})
			b.StartQuestions()
			b.Question(dns.Question{
				Name:  dns.MustNewName(name),
				Type:  dns.TypeA,
				Class: dns.ClassINET,
			})
			bs, err := b.Finish()
			if err != nil {
				t.Fatalf("buildQuery(%q): %v", name, err)
			}
			return bs
		}

		const mixedTSNet = "FuNNeL.oThEr-TaIlNeT.Ts.NeT."
		q1 := buildQuery(0x1122, string(otherTSNet), false)
		q2 := buildQuery(0x3344, mixedTSNet, true)

		type result struct {
			resp *Response
			err  error
		}
		ch1 := make(chan result, 1)
		ch2 := make(chan result, 1)

		go func() {
			resp, err := r.Query(context.Background(), q1, "udp", netip.AddrPort{})
			ch1 <- result{resp, err}
		}()
		<-started
		go func() {
			resp, err := r.Query(context.Background(), q2, "udp", netip.AddrPort{})
			ch2 <- result{resp, err}
		}()
		time.Sleep(25 * time.Millisecond)
		close(release)

		r1 := <-ch1
		r2 := <-ch2
		if r1.err != nil || r2.err != nil {
			t.Fatalf("errors: r1=%v, r2=%v", r1.err, r2.err)
		}
		if got := hits.Load(); got != 2 {
			t.Fatalf("upstream hits = %d, want 2 (queries with differing case/flags must not coalesce)", got)
		}

		checkResp := func(label string, bs []byte, wantName string, wantRD bool) {
			t.Helper()
			var p dns.Parser
			hdr, err := p.Start(bs)
			if err != nil {
				t.Fatalf("%s: parse header: %v", label, err)
			}
			q, err := p.Question()
			if err != nil {
				t.Fatalf("%s: parse question: %v", label, err)
			}
			if got := q.Name.String(); got != wantName {
				t.Errorf("%s: question name = %q, want %q", label, got, wantName)
			}
			if hdr.RecursionDesired != wantRD {
				t.Errorf("%s: RD = %v, want %v", label, hdr.RecursionDesired, wantRD)
			}
		}
		checkResp("r1", r1.resp.Bs, string(otherTSNet), false)
		checkResp("r2", r2.resp.Bs, mixedTSNet, true)
	})

	t.Run("host_fallback_does_not_touch_forwarder_health", func(t *testing.T) {
		r := newResolver(t)
		defer r.Close()
		r.hostFallbackGOOS = "linux"

		// Blackhole UDP listener that never answers so fallback hits ctx deadline.
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		blackhole := netip.MustParseAddrPort(pc.LocalAddr().String())

		cfg := baseCfg
		cfg.AcceptDNS = true
		r.SetConfig(cfg)
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			return []netip.AddrPort{blackhole}, nil
		}

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if _, err := r.Query(ctx, dnspacket(otherTSNet, dns.TypeA, noEdns), "udp", netip.AddrPort{}); err == nil {
			t.Fatal("expected timeout error from blackhole host resolver")
		}
		if r.forwarder.health.IsUnhealthy(dnsForwarderFailing) {
			t.Fatal("dnsForwarderFailing was raised by a host-fallback timeout; want healthy")
		}

		// Conversely, a successful host fallback must not clear an existing
		// dnsForwarderFailing warning for configured upstreams.
		r.forwarder.health.SetUnhealthy(dnsForwarderFailing, nil)
		r.hostStubResolvers = func() ([]netip.AddrPort, error) {
			return []netip.AddrPort{hostAddr}, nil
		}
		if _, err := syncRespond(r, dnspacket(otherTSNet, dns.TypeA, noEdns)); err != nil {
			t.Fatalf("host fallback query: %v", err)
		}
		if !r.forwarder.health.IsUnhealthy(dnsForwarderFailing) {
			t.Fatal("host-fallback success cleared dnsForwarderFailing; want still unhealthy")
		}
	})
}

func TestHostResolverFallbackNetPkg(t *testing.T) {
	const (
		otherTSNet = "funnel.other-tailnet.ts.net."
		otherIP4   = "198.51.100.8"
		otherIP6   = "2001:db8::8"
	)

	var hostHits atomic.Int32
	hostServer := serveDNS(t, "127.0.0.1:0", ".", miekdns.HandlerFunc(func(w miekdns.ResponseWriter, req *miekdns.Msg) {
		hostHits.Add(1)
		m := new(miekdns.Msg)
		m.SetReply(req)
		if len(req.Question) > 0 && req.Question[0].Name == otherTSNet {
			switch req.Question[0].Qtype {
			case miekdns.TypeA:
				m.Answer = append(m.Answer, &miekdns.A{
					Hdr: miekdns.RR_Header{Name: otherTSNet, Rrtype: miekdns.TypeA, Class: miekdns.ClassINET, Ttl: 60},
					A:   net.ParseIP(otherIP4),
				})
			case miekdns.TypeAAAA:
				m.Answer = append(m.Answer, &miekdns.AAAA{
					Hdr:  miekdns.RR_Header{Name: otherTSNet, Rrtype: miekdns.TypeAAAA, Class: miekdns.ClassINET, Ttl: 60},
					AAAA: net.ParseIP(otherIP6),
				})
			}
		} else {
			m.Rcode = miekdns.RcodeNameError
		}
		w.WriteMsg(m)
	}))
	defer hostServer.Shutdown()

	fakeNetResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", hostServer.PacketConn.LocalAddr().String())
		},
	}

	for _, goos := range []string{"windows", "android", "ios"} {
		t.Run(goos, func(t *testing.T) {
			hostHits.Store(0)
			r := newResolver(t)
			defer r.Close()
			r.hostFallbackGOOS = goos
			r.hostNetResolver = fakeNetResolver
			r.SetConfig(Config{
				LocalDomains: []dnsname.FQDN{"my-tailnet.ts.net."},
			})

			// A record for non-local *.ts.net resolves via net.Resolver.
			bs, err := syncRespond(r, dnspacket(otherTSNet, dns.TypeA, noEdns))
			if err != nil {
				t.Fatalf("Query A: %v", err)
			}
			var p dns.Parser
			hdr, err := p.Start(bs)
			if err != nil {
				t.Fatalf("parse A header: %v", err)
			}
			if hdr.RCode != dns.RCodeSuccess {
				t.Fatalf("A rcode = %v, want NOERROR", hdr.RCode)
			}
			if err := p.SkipAllQuestions(); err != nil {
				t.Fatal(err)
			}
			ah, err := p.AnswerHeader()
			if err != nil || ah.Type != dns.TypeA {
				t.Fatalf("A answer header = (%v, %v), want TypeA", ah, err)
			}
			a, err := p.AResource()
			if err != nil || netip.AddrFrom4(a.A) != netip.MustParseAddr(otherIP4) {
				t.Fatalf("A resource = (%v, %v), want %s", a, err, otherIP4)
			}

			// AAAA record resolves via net.Resolver.
			bs, err = syncRespond(r, dnspacket(otherTSNet, dns.TypeAAAA, noEdns))
			if err != nil {
				t.Fatalf("Query AAAA: %v", err)
			}
			hdr, err = p.Start(bs)
			if err != nil {
				t.Fatalf("parse AAAA header: %v", err)
			}
			if hdr.RCode != dns.RCodeSuccess {
				t.Fatalf("AAAA rcode = %v, want NOERROR", hdr.RCode)
			}
			if err := p.SkipAllQuestions(); err != nil {
				t.Fatal(err)
			}
			ah, err = p.AnswerHeader()
			if err != nil || ah.Type != dns.TypeAAAA {
				t.Fatalf("AAAA answer header = (%v, %v), want TypeAAAA", ah, err)
			}
			aaaa, err := p.AAAAResource()
			if err != nil || netip.AddrFrom16(aaaa.AAAA) != netip.MustParseAddr(otherIP6) {
				t.Fatalf("AAAA resource = (%v, %v), want %s", aaaa, err, otherIP6)
			}

			// Unknown non-local domain returns NXDOMAIN.
			bs, err = syncRespond(r, dnspacket("nope.other-tailnet.ts.net.", dns.TypeA, noEdns))
			if err != nil {
				t.Fatalf("Query NXDOMAIN: %v", err)
			}
			hdr, err = p.Start(bs)
			if err != nil {
				t.Fatalf("parse NXDOMAIN header: %v", err)
			}
			if hdr.RCode != dns.RCodeNameError {
				t.Fatalf("NXDOMAIN rcode = %v, want NXDOMAIN", hdr.RCode)
			}

			// Unsupported record type returns SERVFAIL.
			bs, err = syncRespond(r, dnspacket(otherTSNet, dns.TypeMX, noEdns))
			if err != nil {
				t.Fatalf("Query MX: %v", err)
			}
			hdr, err = p.Start(bs)
			if err != nil {
				t.Fatalf("parse MX header: %v", err)
			}
			if hdr.RCode != dns.RCodeServerFailure {
				t.Fatalf("MX rcode = %v, want SERVFAIL", hdr.RCode)
			}

			// Local domain miss returns NXDOMAIN without hitting host resolver.
			hitsBefore := hostHits.Load()
			bs, err = syncRespond(r, dnspacket("missing.my-tailnet.ts.net.", dns.TypeA, noEdns))
			if err != nil {
				t.Fatalf("Query local miss: %v", err)
			}
			hdr, err = p.Start(bs)
			if err != nil {
				t.Fatalf("parse local miss header: %v", err)
			}
			if hdr.RCode != dns.RCodeNameError {
				t.Fatalf("local miss rcode = %v, want NXDOMAIN", hdr.RCode)
			}
			if hostHits.Load() != hitsBefore {
				t.Fatalf("host resolver was hit for LocalDomains miss")
			}
		})
	}
}

func TestQueryLocal(t *testing.T) {
	r := newResolver(t)
	defer r.Close()
	r.hostFallbackGOOS = "linux"
	r.hostStubResolvers = func() ([]netip.AddrPort, error) {
		t.Error("hostStubResolvers should not be called by QueryLocal")
		return nil, nil
	}
	r.SetConfig(Config{
		Hosts: map[dnsname.FQDN][]netip.Addr{
			"node.my-tailnet.ts.net.": {netip.MustParseAddr("100.64.0.1")},
		},
		LocalDomains: []dnsname.FQDN{"my-tailnet.ts.net."},
	})

	resp, ok, err := r.QueryLocal(dnspacket("node.my-tailnet.ts.net.", dns.TypeA, noEdns), "tcp")
	if err != nil || !ok || resp == nil {
		t.Fatalf("QueryLocal(local host) = (%v, %v, %v), want non-nil, true, nil", resp, ok, err)
	}

	resp, ok, err = r.QueryLocal(dnspacket("missing.my-tailnet.ts.net.", dns.TypeA, noEdns), "tcp")
	if err != nil || !ok || resp == nil {
		t.Fatalf("QueryLocal(local domain miss) = (%v, %v, %v), want non-nil, true, nil", resp, ok, err)
	}

	resp, ok, err = r.QueryLocal(dnspacket("funnel.other-tailnet.ts.net.", dns.TypeA, noEdns), "tcp")
	if err != nil || ok || resp != nil {
		t.Fatalf("QueryLocal(non-local) = (%v, %v, %v), want nil, false, nil", resp, ok, err)
	}
}
