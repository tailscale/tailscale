// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localservices

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"go4.org/netipx"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnauth"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/localapi"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/packet"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/tstest"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/util/syspolicy/pkey"
	"tailscale.com/util/syspolicy/policytest"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/filter"
)

const (
	perf = "tailperf.io/tailperf"
	web  = "example.com/web"

	selfUser  tailcfg.UserID = 10
	otherUser tailcfg.UserID = 20
)

var (
	selfV4   = netip.MustParseAddr("100.64.0.1")
	selfV6   = netip.MustParseAddr("fd7a:115c:a1e0::1")
	peerV4   = netip.MustParseAddr("100.64.0.2")
	peerV6   = netip.MustParseAddr("fd7a:115c:a1e0::2")
	subnetV4 = netip.MustParseAddr("192.168.1.10")
)

func newTestBackend(t *testing.T, polc *policytest.Config) (*ipnlocal.LocalBackend, *extension) {
	t.Helper()
	sys := tsd.NewSystem()
	sys.Set(new(mem.Store))
	if polc != nil {
		polc.EnableRegisterChangeCallback()
		sys.PolicyClient.Set(polc)
	}
	eng, err := wgengine.NewFakeUserspaceEngine(logger.Discard, sys.Set, sys.HealthTracker.Get(), sys.UserMetricsRegistry(), sys.Bus.Get())
	if err != nil {
		t.Fatalf("NewFakeUserspaceEngine: %v", err)
	}
	t.Cleanup(eng.Close)
	sys.Set(eng)

	b, err := ipnlocal.NewLocalBackend(t.Logf, logid.PublicID{}, sys, 0)
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	t.Cleanup(b.Shutdown)
	b.SetVarRoot(t.TempDir())
	b.ForTest().InitExtensions()

	ext, ok := ipnlocal.GetExt[*extension](b)
	if !ok {
		t.Fatal("localservices extension not registered on LocalBackend")
	}
	return b, ext
}

// makeNode returns an untagged node of selfUser with the given addresses.
func makeNode(id tailcfg.NodeID, name string, addrs ...netip.Addr) *tailcfg.Node {
	n := &tailcfg.Node{
		ID:       id,
		StableID: tailcfg.StableNodeID("n" + name),
		Name:     name + ".example.ts.net.",
		Key:      key.NewNode().Public(),
		User:     selfUser,
	}
	for _, a := range addrs {
		pfx := netip.PrefixFrom(a, a.BitLen())
		n.Addresses = append(n.Addresses, pfx)
		n.AllowedIPs = append(n.AllowedIPs, pfx)
	}
	return n
}

// makeSelf returns a self node that has selfV4 and selfV6,
// and routes a subnet containing subnetV4.
func makeSelf() *tailcfg.Node {
	self := makeNode(1, "self", selfV4, selfV6)
	self.Addresses = append(self.Addresses, netip.MustParsePrefix("192.168.1.0/24"))
	return self
}

func makePeer() *tailcfg.Node { return makeNode(2, "peer", peerV4, peerV6) }

// grant returns a packet filter rule that grants the sources
// the named app capabilities on the self node, and access to no port.
func grant(src string, caps ...string) tailcfg.FilterRule {
	cg := tailcfg.CapGrant{
		Dsts:   []netip.Prefix{netip.PrefixFrom(selfV4, 32), netip.PrefixFrom(selfV6, 128)},
		CapMap: make(tailcfg.PeerCapMap),
	}
	for _, c := range caps {
		cg.CapMap[tailcfg.PeerCapability(c)] = nil
	}
	return tailcfg.FilterRule{SrcIPs: []string{src}, CapGrant: []tailcfg.CapGrant{cg}}
}

func mustMatches(t *testing.T, rules []tailcfg.FilterRule) []filter.Match {
	t.Helper()
	ms, err := filter.MatchesFromFilterRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

// applyNetMap installs a netmap with the given self node,
// packet filter rules and peers.
func applyNetMap(t *testing.T, b *ipnlocal.LocalBackend, self *tailcfg.Node, rules []tailcfg.FilterRule, peers ...*tailcfg.Node) {
	t.Helper()
	nm := &netmap.NetworkMap{SelfNode: self.View(), PacketFilter: mustMatches(t, rules)}
	for _, p := range peers {
		nm.Peers = append(nm.Peers, p.View())
	}
	b.ForTest().ApplyNetMap(nm)
	// As when control sends a netmap,
	// the packet filter is installed after the hooks ran.
	b.UpdatePacketFilter(views.SliceOf(rules), nm.PacketFilter)
}

// parsed returns a packet from src to dst that starts a new flow.
func parsed(proto ipproto.Proto, src, dst netip.Addr, port uint16) packet.Parsed {
	// The filter only looks at the fields set below,
	// but passes packets with no buffer as WireGuard keepalives.
	var p packet.Parsed
	p.Decode(packet.Generate(&packet.UDP4Header{IP4Header: packet.IP4Header{Src: peerV4, Dst: selfV4}}, nil))
	p.IPVersion = 4
	if dst.Is6() {
		p.IPVersion = 6
	}
	p.IPProto = proto
	p.Src = netip.AddrPortFrom(src, 40000)
	p.Dst = netip.AddrPortFrom(dst, port)
	p.TCPFlags = packet.TCPSyn
	return p
}

// allowed reports whether the hook accepts a TCP connection
// from src to the port of r on the self node.
func allowed(ext *extension, src netip.Addr, r *Registration) bool {
	dst := selfV4
	if src.Is6() {
		dst = selfV6
	}
	ok, _ := ext.ingressAllow(parsed(ipproto.TCP, src, dst, r.Port()))
	return ok
}

// reserve registers the named service for TCP and UDP.
func reserve(t *testing.T, ext *extension, name string) *Registration {
	t.Helper()
	r, err := ext.reserve(name, []string{"tcp", "udp"}, "", 0, false)
	if err != nil {
		t.Fatalf("reserve(%q): %v", name, err)
	}
	t.Cleanup(r.Close)
	return r
}

// register registers and activates the named service for TCP and UDP.
func register(t *testing.T, ext *extension, name string) *Registration {
	t.Helper()
	r := reserve(t, ext, name)
	if err := r.Activate(); err != nil {
		t.Fatalf("Activate(%q): %v", name, err)
	}
	return r
}

func isDone(r *Registration) bool {
	select {
	case <-r.Done():
		return true
	default:
		return false
	}
}

func TestValidateName(t *testing.T) {
	tests := []struct {
		name      string
		ok        bool // for a program
		okFeature bool // for a feature of tailscaled
	}{
		{"tailperf.io/tailperf", true, true},
		{"example.com/a/b-c/d1", true, true},
		{"sub.example.co.uk/x", true, true},
		{"a.b/x", true, true},
		{"1.2/3", true, true},
		{"a-b.example.com/x", true, true},
		{strings.Repeat("a", 63) + ".example.com/x", true, true},
		// A name has one spelling only.
		{"example.com./x", false, false},
		{"Example.COM/x", false, false},
		{"example.com/X", false, false},
		{".example.com/x", false, false},
		{"example.com../x", false, false},
		{"./x", false, false},
		// Only letters, digits and inner hyphens in a label.
		{`a.b\c/x`, false, false},
		{`example.com/a\b`, false, false},
		{`example.com\x`, false, false},
		{`a\b.example.com/x`, false, false},
		{"-a.example.com/x", false, false},
		{"a-.example.com/x", false, false},
		{"a_b.example.com/x", false, false},
		{"a*.example.com/x", false, false},
		{"example.com:80/x", false, false},
		{"ex\u00e4mple.com/x", false, false},
		{"example.com/a\x00", false, false},
		{strings.Repeat("a", 64) + ".example.com/x", false, false},
		{strings.Repeat("a", 60) + ".example.com/" + strings.Repeat("b", 63), true, true},
		{"", false, false},
		{"tailperf", false, false},
		{"example.com", false, false},
		{"example.com/", false, false},
		{"/path", false, false},
		{"localhost/x", false, false},
		{"https://example.com/x", false, false},
		{"example.com/a//b", false, false},
		{"example.com/a/", false, false},
		{"example.com/a_b", false, false},
		{"example.com/a.b", false, false},
		{"example.com/-a", false, false},
		{"example.com/a b", false, false},
		{"exa mple.com/a", false, false},
		{"example..com/a", false, false},
		{"example.com/" + strings.Repeat("b", 64), false, false},
		{"example.com/" + strings.Repeat("a/", 122) + "a", false, false}, // 256 bytes
		{"tailscale.com/cap/drive", false, true},
		{"tailscale.com/x", false, true},
		{"TailScale.COM/x", false, false},
		{"tailscale.com./x", false, false},
		{"cap.tailscale.com/x", false, true},
		{"tailscale.dev/x", false, true},
		{"a.b.tailscale.dev/x", false, true},
		{"nottailscale.com/x", true, true},
		{"tailscale.com.example.com/x", true, true},
	}
	for _, tt := range tests {
		if err := validateName(tt.name, false); (err == nil) != tt.ok {
			t.Errorf("validateName(%q) for a program = %v, want ok=%v", tt.name, err, tt.ok)
		}
		if err := validateName(tt.name, true); (err == nil) != tt.okFeature {
			t.Errorf("validateName(%q) for a feature = %v, want ok=%v", tt.name, err, tt.okFeature)
		}
	}
}

func TestReserveValidation(t *testing.T) {
	_, ext := newTestBackend(t, nil)
	tests := []struct {
		name    string
		service string
		protos  []string
		desc    string
		wantErr bool
	}{
		{"tcp", perf, []string{"tcp"}, "", false},
		{"udp", perf, []string{"udp"}, "tailperf 0.1.0", false},
		{"both", perf, []string{"udp", "tcp"}, strings.Repeat("d", maxDescriptionLen), false},
		{"repeated-proto", perf, []string{"tcp", "tcp"}, "", false},
		{"bad-name", "tailperf", []string{"tcp"}, "", true},
		{"tailscale-name", "tailscale.com/tailperf", []string{"tcp"}, "", true},
		{"no-protos", perf, nil, "", true},
		{"bad-proto", perf, []string{"tcp", "sctp"}, "", true},
		{"upper-proto", perf, []string{"TCP"}, "", true},
		{"long-description", perf, []string{"tcp"}, strings.Repeat("d", maxDescriptionLen+1), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := ext.reserve(tt.service, tt.protos, tt.desc, 0, false)
			if gotErr := err != nil; gotErr != tt.wantErr {
				t.Fatalf("reserve error = %v, want error %v", err, tt.wantErr)
			}
			if err == nil {
				if r.Port() < firstPort {
					t.Errorf("port = %v, want one in %v-%v", r.Port(), firstPort, lastPort)
				}
				r.Close()
			}
			if len(ext.registrations) != 0 {
				t.Error("the service remains registered")
			}
		})
	}

	// A feature of tailscaled may use a name in a Tailscale domain.
	r, err := ext.Reserve("tailscale.com/cap/test", []string{"tcp"}, "")
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	r.Close()
}

func TestPortAssignment(t *testing.T) {
	_, ext := newTestBackend(t, nil)

	t.Run("distinct", func(t *testing.T) {
		seen := make(map[uint16]bool)
		for i := range maxRegistrations {
			r := reserve(t, ext, fmt.Sprintf("example.com/svc%d", i))
			if seen[r.Port()] {
				t.Fatalf("port %v assigned twice", r.Port())
			}
			seen[r.Port()] = true
			defer r.Close()
		}
		if _, err := ext.reserve(perf, []string{"tcp"}, "", 0, false); !errors.Is(err, errUnavailable) {
			t.Errorf("reserve beyond the limit of %d = %v, want %v", maxRegistrations, err, errUnavailable)
		}
	})

	// used listens on a port with the given network and returns the port.
	used := func(t *testing.T, network string) uint16 {
		t.Helper()
		var addr net.Addr
		if network == "tcp" {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			addr = ln.Addr()
		} else {
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { pc.Close() })
			addr = pc.LocalAddr()
		}
		return netip.MustParseAddrPort(addr.String()).Port()
	}
	// tryPorts makes the extension try the given ports, in order.
	tryPorts := func(t *testing.T, ports ...uint16) {
		tstest.Replace(t, &randomPort, func() uint16 {
			if len(ports) == 0 {
				return 0
			}
			port := ports[0]
			ports = ports[1:]
			return port
		})
	}
	free := func(t *testing.T) uint16 {
		t.Helper()
		for {
			if port := randomPort(); portIsFree(port, true, true) {
				return port
			}
		}
	}

	for _, network := range []string{"tcp", "udp"} {
		t.Run("in-use-"+network, func(t *testing.T) {
			inUse, want := used(t, network), free(t)
			tryPorts(t, inUse, want)
			r := reserve(t, ext, perf)
			if r.Port() != want {
				t.Errorf("port = %v, want %v as someone listens on %v", r.Port(), want, inUse)
			}
			// The other protocol of the port is free.
			tryPorts(t, inUse)
			other := map[string]string{"tcp": "udp", "udp": "tcp"}[network]
			r2, err := ext.reserve(web, []string{other}, "", 0, false)
			if err != nil {
				t.Fatal(err)
			}
			defer r2.Close()
			if r2.Port() != inUse {
				t.Errorf("port = %v, want %v", r2.Port(), inUse)
			}
		})
	}

	t.Run("reserved", func(t *testing.T) {
		first, second := free(t), free(t)
		tryPorts(t, first, first, second)
		if r := reserve(t, ext, perf); r.Port() != first {
			t.Errorf("port = %v, want %v", r.Port(), first)
		}
		// Even though nobody listens on the port of the first one yet.
		if r := reserve(t, ext, web); r.Port() != second {
			t.Errorf("port = %v, want %v", r.Port(), second)
		}
	})

	t.Run("none-free", func(t *testing.T) {
		inUse := used(t, "tcp")
		tstest.Replace(t, &randomPort, func() uint16 { return inUse })
		if _, err := ext.reserve(perf, []string{"tcp"}, "", 0, false); !errors.Is(err, errUnavailable) {
			t.Errorf("reserve = %v, want %v", err, errUnavailable)
		}
	})
}

// TestReservePort checks that a service gets the port it asks for,
// whether or not someone listens on it,
// unless another service holds it.
func TestReservePort(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, makePeer())

	// The owner of a service normally listens on its port already.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := netip.MustParseAddrPort(ln.Addr().String()).Port()

	r, err := ext.ReservePort(perf, []string{"tcp", "udp"}, "", port)
	if err != nil {
		t.Fatalf("ReservePort: %v", err)
	}
	defer r.Close()
	if r.Port() != port {
		t.Fatalf("port = %v, want %v", r.Port(), port)
	}
	if allowed(ext, peerV4, r) {
		t.Error("packet accepted before the activation")
	}
	if err := r.Activate(); err != nil {
		t.Fatal(err)
	}
	if !allowed(ext, peerV4, r) || !allowed(ext, peerV6, r) {
		t.Error("packet to the active service not accepted")
	}
	if got := ext.selfService(perf); len(got) != 2 || got[0].Port != port {
		t.Errorf("services = %+v, want TCP and UDP on port %v", got, port)
	}

	if _, err := ext.ReservePort(web, []string{"udp"}, "", port); !errors.Is(err, errPortTaken) {
		t.Errorf("ReservePort of a port in use by another service = %v, want %v", err, errPortTaken)
	}
	if _, err := ext.ReservePort(perf, []string{"tcp"}, "", port+1); !errors.Is(err, errNameTaken) {
		t.Errorf("ReservePort of a registered name = %v, want %v", err, errNameTaken)
	}
	if _, err := ext.ReservePort(web, []string{"tcp"}, "", 0); err == nil {
		t.Error("ReservePort without a port succeeded")
	}
	if len(ext.registrations) != 1 {
		t.Errorf("%d services registered, want 1", len(ext.registrations))
	}

	// No service is assigned a port that another one asked for,
	// even one that nobody listens on.
	ln.Close()
	free := port + 1
	for !portIsFree(free, true, false) {
		free++
	}
	ports := []uint16{port, free}
	tstest.Replace(t, &randomPort, func() uint16 {
		p := ports[0]
		ports = ports[1:]
		return p
	})
	if other := reserve(t, ext, web); other.Port() != free {
		t.Errorf("assigned port = %v, want %v", other.Port(), free)
	}

	r.Close()
	if allowed(ext, peerV4, r) {
		t.Error("packet accepted after the registration ended")
	}
	again, err := ext.ReservePort(perf, []string{"tcp"}, "", port)
	if err != nil {
		t.Fatalf("ReservePort after the registration ended: %v", err)
	}
	again.Close()
}

// TestActivate checks that a service is only reachable
// between the activation and the end of its registration.
func TestActivate(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, makePeer())

	r := reserve(t, ext, perf)
	if allowed(ext, peerV4, r) {
		t.Error("packet accepted before the activation")
	}
	if got := ext.servicesFor(peerV4, perf); got != nil {
		t.Errorf("servicesFor before the activation = %v, want none", got)
	}
	if err := ext.activate("no-such-id"); !errors.Is(err, errNoReservation) {
		t.Errorf("activate with an unknown ID = %v, want %v", err, errNoReservation)
	}
	if err := ext.activate(""); !errors.Is(err, errNoReservation) {
		t.Errorf("activate with no ID = %v, want %v", err, errNoReservation)
	}
	if allowed(ext, peerV4, r) {
		t.Error("packet accepted before the activation")
	}

	if err := ext.activate(r.id); err != nil {
		t.Fatal(err)
	}
	if !allowed(ext, peerV4, r) || !allowed(ext, peerV6, r) {
		t.Error("packet not accepted after the activation")
	}
	if err := r.Activate(); err != nil {
		t.Errorf("second Activate = %v, want no error", err)
	}

	r.Close()
	r.Close() // no-op
	if !isDone(r) {
		t.Error("Done not closed by Close")
	}
	if allowed(ext, peerV4, r) {
		t.Error("packet accepted after the registration ended")
	}
	if err := r.Activate(); !errors.Is(err, errNoReservation) {
		t.Errorf("Activate after Close = %v, want %v", err, errNoReservation)
	}
	if err := ext.activate(r.id); !errors.Is(err, errNoReservation) {
		t.Errorf("activate after Close = %v, want %v", err, errNoReservation)
	}
}

// TestActivateAddrs checks that a service is only reachable on,
// and comes with, the addresses of the node that it was activated with,
// for as long as those are addresses of the node.
func TestActivateAddrs(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, makePeer())
	r := reserve(t, ext, perf)
	// check verifies that the service is reachable on, and comes with,
	// the given addresses of the self node, and no others.
	check := func(when string, want ...netip.Addr) {
		t.Helper()
		for _, dst := range []netip.Addr{selfV4, selfV6} {
			src := peerV4
			if dst.Is6() {
				src = peerV6
			}
			got, _ := ext.ingressAllow(parsed(ipproto.TCP, src, dst, r.Port()))
			if want := slices.Contains(want, dst); got != want {
				t.Errorf("%s: packet to %v accepted = %v, want %v", when, dst, got, want)
			}
		}
		for what, services := range map[string][]apitype.LocalService{
			"to a peer":      ext.servicesFor(peerV4, perf),
			"to this device": ext.selfService(perf),
		} {
			if len(want) == 0 {
				if len(services) != 0 {
					t.Errorf("%s: services %s = %+v, want none", when, what, services)
				}
				continue
			}
			if len(services) != 2 {
				t.Errorf("%s: services %s = %+v, want the two listeners", when, what, services)
				continue
			}
			for _, s := range services {
				if !slices.Equal(s.Addrs, want) {
					t.Errorf("%s: addresses of %s %s = %v, want %v", when, s.Proto, what, s.Addrs, want)
				}
			}
		}
	}

	for _, addr := range []netip.Addr{peerV4, subnetV4, netip.MustParseAddr("100.64.0.99"), {}} {
		if err := r.Activate(selfV4, addr); !errors.Is(err, errNotSelfAddr) {
			t.Errorf("Activate(%v) = %v, want %v", addr, err, errNotSelfAddr)
		}
	}
	check("after failed activations")

	activate := func(addrs ...netip.Addr) {
		t.Helper()
		if err := r.Activate(addrs...); err != nil {
			t.Fatalf("Activate(%v): %v", addrs, err)
		}
	}
	activate(selfV4)
	check("with the IPv4 address", selfV4)
	activate(selfV6, selfV4, selfV6)
	check("with both addresses, one of them twice", selfV6, selfV4)
	activate()
	check("without addresses", selfV4, selfV6)

	// The node loses the only address that the service listens on,
	// and then gets it back.
	activate(selfV6)
	check("with the IPv6 address", selfV6)
	applyNetMap(t, b, makeNode(1, "self", selfV4), nil, makePeer())
	check("once the node lost the address")
	if isDone(r) {
		t.Error("the registration ended with the address")
	}
	applyNetMap(t, b, makeSelf(), nil, makePeer())
	check("once the node has the address again", selfV6)

	// The node loses one of the addresses that the service listens on.
	activate(selfV4, selfV6)
	applyNetMap(t, b, makeNode(1, "self", selfV4), nil, makePeer())
	check("once the node lost one of two addresses", selfV4)
}

// TestReservationExpiry checks that a registration ends
// if it is not activated within [reservationTimeout], and only then.
func TestReservationExpiry(t *testing.T) {
	// The backend runs goroutines of its own,
	// so only the registrations and their timers live in the bubble.
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, makePeer())

	synctest.Test(t, func(t *testing.T) {
		idle := reserve(t, ext, perf)
		activated := register(t, ext, web)

		time.Sleep(reservationTimeout - time.Nanosecond)
		synctest.Wait()
		if isDone(idle) {
			t.Fatal("reservation expired early")
		}
		late := reserve(t, ext, "example.com/late")
		if err := late.Activate(); err != nil {
			t.Fatalf("Activate just before the expiry: %v", err)
		}

		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if !isDone(idle) {
			t.Fatal("reservation that was not activated did not expire")
		}
		if err := idle.Activate(); !errors.Is(err, errNoReservation) {
			t.Errorf("Activate after the expiry = %v, want %v", err, errNoReservation)
		}
		// The name is free again.
		reserve(t, ext, perf).Close()

		time.Sleep(2 * reservationTimeout)
		synctest.Wait()
		for _, r := range []*Registration{activated, late} {
			if isDone(r) {
				t.Errorf("active registration of %s expired", r.name)
			}
			if !allowed(ext, peerV4, r) {
				t.Errorf("packet to the active service %s not accepted", r.name)
			}
		}
	})
}

// TestReserveProbesUnlocked checks that the extension is not locked
// while the port of a new registration is probed,
// that no other registration gets the port meanwhile,
// and that the registration fails if it is ended by then.
func TestReserveProbesUnlocked(t *testing.T) {
	polc := policytest.Config{}
	polc.Set(pkey.AllowLocalServices, true)
	b, ext := newTestBackend(t, &polc)
	applyNetMap(t, b, makeSelf(), nil, makePeer())
	active := register(t, ext, "example.com/active")

	const first, second = 50001, 50002
	// probing blocks the probe of the port first until release is closed,
	// and reports that the port is free.
	probing := func(t *testing.T) (started <-chan struct{}, release chan<- struct{}) {
		startedCh, releaseCh := make(chan struct{}), make(chan struct{})
		ports := []uint16{first, first, second}
		tstest.Replace(t, &randomPort, func() uint16 {
			port := ports[0]
			ports = ports[1:]
			return port
		})
		tstest.Replace(t, &probePort, func(port uint16, _, _ bool) bool {
			if port == first {
				close(startedCh)
				<-releaseCh
			}
			return true
		})
		return startedCh, releaseCh
	}
	type result struct {
		r   *Registration
		err error
	}
	reserveAsync := func(name string) <-chan result {
		ch := make(chan result, 1)
		go func() {
			r, err := ext.reserve(name, []string{"tcp"}, "", 0, false)
			ch <- result{r, err}
		}()
		return ch
	}

	t.Run("concurrent", func(t *testing.T) {
		started, release := probing(t)
		res := reserveAsync(perf)
		<-started

		// The hooks, which lock the extension, are not held up.
		b.ForTest().SetPrefs(&ipn.Prefs{Hostname: "foo"})
		ext.invalidateDecisions()
		if !allowed(ext, peerV4, active) {
			t.Error("packet to the active service not accepted")
		}
		// Neither the name nor the port is given to another.
		if _, err := ext.reserve(perf, []string{"tcp"}, "", 0, false); !errors.Is(err, errNameTaken) {
			t.Errorf("reserve of the name being registered = %v, want %v", err, errNameTaken)
		}
		if r := reserve(t, ext, web); r.Port() != second {
			t.Errorf("port = %v, want %v as %v is being probed", r.Port(), second, first)
		}

		close(release)
		got := <-res
		if got.err != nil {
			t.Fatal(got.err)
		}
		defer got.r.Close()
		if got.r.Port() != first {
			t.Errorf("port = %v, want %v", got.r.Port(), first)
		}
	})

	ended := []struct {
		name string
		end  func(t *testing.T)
		want error
	}{
		{"profile-switch", func(*testing.T) {
			ext.onProfileStateChange(ipn.LoginProfileView{}, b.Prefs(), false)
		}, errUnavailable},
		{"policy", func(t *testing.T) {
			polc.Set(pkey.AllowLocalServices, false)
			t.Cleanup(func() { polc.Set(pkey.AllowLocalServices, true) })
			ext.onPolicyChange(nil)
		}, errNotAllowed},
		// Last, as the extension is of no use afterwards.
		{"shutdown", func(t *testing.T) {
			if err := ext.Shutdown(); err != nil {
				t.Fatal(err)
			}
		}, errUnavailable},
	}
	for _, tt := range ended {
		t.Run(tt.name, func(t *testing.T) {
			started, release := probing(t)
			res := reserveAsync(perf)
			<-started
			tt.end(t)
			close(release)
			if got := <-res; !errors.Is(got.err, tt.want) {
				t.Errorf("reserve = %v, %v; want %v", got.r, got.err, tt.want)
			}
			ext.mu.Lock()
			defer ext.mu.Unlock()
			if len(ext.registrations) != 0 {
				t.Error("the service remains registered")
			}
		})
	}
}

func TestDuplicateName(t *testing.T) {
	_, ext := newTestBackend(t, nil)
	r := reserve(t, ext, perf)
	if _, err := ext.reserve(perf, []string{"udp"}, "", 0, false); !errors.Is(err, errNameTaken) {
		t.Errorf("reserve of a reserved name = %v, want %v", err, errNameTaken)
	}
	if err := r.Activate(); err != nil {
		t.Fatal(err)
	}
	if _, err := ext.Reserve(perf, []string{"tcp"}, ""); !errors.Is(err, errNameTaken) {
		t.Errorf("Reserve of an active name = %v, want %v", err, errNameTaken)
	}
	reserve(t, ext, web)
	r.Close()
	reserve(t, ext, perf)
}

func TestRegistrationEnded(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, makePeer())
	active, idle := register(t, ext, perf), reserve(t, ext, web)

	// A prefs change of the same node keeps the registrations.
	b.ForTest().SetPrefs(&ipn.Prefs{Hostname: "foo"})
	if isDone(active) || isDone(idle) {
		t.Fatal("registration ended on prefs change")
	}

	ext.onProfileStateChange(ipn.LoginProfileView{}, ipn.PrefsView{}, false)
	if !isDone(active) || !isDone(idle) {
		t.Fatal("registration not ended on profile change")
	}
	if ext.active.Load() != nil || len(ext.registrations) != 0 {
		t.Error("services remain registered")
	}
	active.Close() // no-op

	active, idle = register(t, ext, perf), reserve(t, ext, web)
	if err := ext.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if !isDone(active) || !isDone(idle) {
		t.Fatal("registration not ended on shutdown")
	}
	if _, err := ext.Reserve(perf, []string{"tcp"}, ""); !errors.Is(err, errUnavailable) {
		t.Errorf("Reserve after shutdown = %v, want %v", err, errUnavailable)
	}
}

// TestIngressAllowPackets checks which packets of a peer
// that may connect to a service the hook accepts.
func TestIngressAllowPackets(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, makePeer())

	if ok, _ := ext.ingressAllow(parsed(ipproto.TCP, peerV4, selfV4, 50000)); ok {
		t.Error("packet accepted with no registrations")
	}

	both := register(t, ext, perf)
	tcpOnly, err := ext.reserve(web, []string{"tcp"}, "", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpOnly.Close()
	if err := tcpOnly.Activate(); err != nil {
		t.Fatal(err)
	}
	otherPort := both.Port() ^ 1
	if otherPort == tcpOnly.Port() {
		otherPort = both.Port() ^ 2
	}

	tests := []struct {
		name string
		p    packet.Parsed
		want bool
	}{
		{"tcp-v4", parsed(ipproto.TCP, peerV4, selfV4, both.Port()), true},
		{"tcp-v6", parsed(ipproto.TCP, peerV6, selfV6, both.Port()), true},
		{"udp-v4", parsed(ipproto.UDP, peerV4, selfV4, both.Port()), true},
		{"udp-v6", parsed(ipproto.UDP, peerV6, selfV6, both.Port()), true},
		{"tcp-other-service", parsed(ipproto.TCP, peerV4, selfV4, tcpOnly.Port()), true},
		{"udp-not-registered", parsed(ipproto.UDP, peerV4, selfV4, tcpOnly.Port()), false},
		{"tcp-other-port", parsed(ipproto.TCP, peerV4, selfV4, otherPort), false},
		{"sctp", parsed(ipproto.SCTP, peerV4, selfV4, both.Port()), false},
		{"icmp", parsed(ipproto.ICMPv4, peerV4, selfV4, both.Port()), false},
		{"subnet-dst", parsed(ipproto.TCP, peerV4, subnetV4, both.Port()), false},
		{"peer-dst", parsed(ipproto.TCP, peerV4, peerV4, both.Port()), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, why := ext.ingressAllow(tt.p)
			if got != tt.want {
				t.Errorf("ingressAllow = %v, want %v", got, tt.want)
			}
			if got && why != "local-service" {
				t.Errorf("why = %q, want local-service", why)
			}
		})
	}

	// The addresses follow the self node.
	newV4 := netip.MustParseAddr("100.64.0.7")
	applyNetMap(t, b, makeNode(1, "self", newV4), nil, makePeer())
	if ok, _ := ext.ingressAllow(parsed(ipproto.TCP, peerV4, selfV4, both.Port())); ok {
		t.Error("packet to the node's previous address accepted")
	}
	if ok, _ := ext.ingressAllow(parsed(ipproto.TCP, peerV4, newV4, both.Port())); !ok {
		t.Error("packet to the node's new address not accepted")
	}
}

// TestAccess checks who may connect to an active service.
func TestAccess(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	r := register(t, ext, perf)

	routeSrc := netip.MustParseAddr("10.9.0.7")
	tagged := func(n *tailcfg.Node) { n.Tags = []string{"tag:lab"} }
	other := func(n *tailcfg.Node) { n.User = otherUser }
	none := func(*tailcfg.Node) {}
	tests := []struct {
		name  string
		self  func(*tailcfg.Node)
		peer  func(*tailcfg.Node)
		rules []tailcfg.FilterRule
		src   netip.Addr // or the zero value for the peer's address
		want  bool
	}{
		{name: "same-user", self: none, peer: none, want: true},
		{name: "same-user-ports-open-elsewhere", self: none, peer: none,
			rules: []tailcfg.FilterRule{{SrcIPs: []string{"*"}, DstPorts: []tailcfg.NetPortRange{{IP: "*", Ports: tailcfg.PortRange{First: 22, Last: 22}}}}},
			want:  true},
		{name: "tagged-self", self: tagged, peer: none},
		{name: "tagged-peer", self: none, peer: tagged},
		{name: "both-tagged", self: tagged, peer: tagged},
		{name: "shared-in-peer", self: none, peer: func(n *tailcfg.Node) { n.Sharer = otherUser }},
		{name: "shared-self", self: func(n *tailcfg.Node) { n.Sharer = otherUser }, peer: none},
		{name: "sharee-peer", self: none, peer: func(n *tailcfg.Node) {
			n.Hostinfo = (&tailcfg.Hostinfo{ShareeNode: true}).View()
		}},
		{name: "other-user", self: none, peer: other},
		{name: "other-user-with-cap", self: none, peer: other,
			rules: []tailcfg.FilterRule{grant("100.64.0.2", perf), grant("fd7a:115c:a1e0::2", perf)}, want: true},
		{name: "other-user-with-cap-among-others", self: none, peer: other,
			rules: []tailcfg.FilterRule{grant("*", web, perf, "tailscale.com/cap/drive")}, want: true},
		{name: "other-user-with-cap-for-another-name", self: none, peer: other,
			rules: []tailcfg.FilterRule{grant("*", web, perf+"2", "tailperf.io")}},
		{name: "other-user-cap-granted-to-another-peer", self: none, peer: other,
			rules: []tailcfg.FilterRule{grant("100.64.0.3", perf)}},
		{name: "tagged-with-cap", self: tagged, peer: tagged,
			rules: []tailcfg.FilterRule{grant("*", perf)}, want: true},
		{name: "unsigned-same-user", self: none, peer: func(n *tailcfg.Node) { n.UnsignedPeerAPIOnly = true }},
		{name: "unsigned-with-cap", self: none, peer: func(n *tailcfg.Node) { n.User = otherUser; n.UnsignedPeerAPIOnly = true },
			rules: []tailcfg.FilterRule{grant("*", perf)}},
		{name: "not-a-peer", self: none, peer: none, src: netip.MustParseAddr("100.64.0.99")},
		{name: "not-a-peer-with-cap", self: none, peer: none,
			rules: []tailcfg.FilterRule{grant("*", perf)}, src: netip.MustParseAddr("100.64.0.99")},
		{name: "route-of-peer", self: none, peer: none, src: routeSrc},
		{name: "self-address", self: none, peer: none, src: selfV4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			self, peer := makeSelf(), makePeer()
			peer.AllowedIPs = append(peer.AllowedIPs, netip.MustParsePrefix("10.9.0.0/24"))
			tt.self(self)
			tt.peer(peer)
			applyNetMap(t, b, self, tt.rules, peer)
			srcs := []netip.Addr{peerV4, peerV6}
			if tt.src.IsValid() {
				srcs = []netip.Addr{tt.src}
			}
			for _, src := range srcs {
				// The second answer comes from the cache.
				for range 2 {
					if got := allowed(ext, src, r); got != tt.want {
						t.Errorf("packet from %v accepted = %v, want %v", src, got, tt.want)
					}
				}
				visible := len(ext.servicesFor(src, perf)) != 0
				if visible != tt.want {
					t.Errorf("service visible to %v = %v, want %v", src, visible, tt.want)
				}
			}
		})
	}
}

// TestDecisionCache checks that the access decisions follow
// the changes of the nodes and of the packet filter at once,
// and that only a bounded number of them, for the addresses of nodes, is kept.
func TestDecisionCache(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	r := register(t, ext, perf)
	check := func(want bool, when string) {
		t.Helper()
		// The second answer comes from the cache.
		for range 2 {
			if got := allowed(ext, peerV4, r); got != want {
				t.Errorf("packet accepted = %v, want %v %s", got, want, when)
			}
		}
	}
	cached := func() int { return len(ext.active.Load().decisions.m.Load()) }
	stranger := makePeer()
	stranger.User = otherUser

	applyNetMap(t, b, makeSelf(), nil, makePeer())
	check(true, "from a peer of the same user")
	if got := cached(); got != 1 {
		t.Errorf("%d cached decisions, want 1", got)
	}
	applyNetMap(t, b, makeSelf(), nil, stranger)
	check(false, "once the peer belongs to another user")
	applyNetMap(t, b, makeSelf(), nil, makePeer())
	check(true, "once the peer belongs to the same user again")
	applyNetMap(t, b, makeSelf(), nil)
	check(false, "once the peer is gone")
	tagged := makeSelf()
	tagged.Tags = []string{"tag:lab"}
	applyNetMap(t, b, tagged, nil, makePeer())
	check(false, "once the self node is tagged")

	// A new packet filter comes without a peer or self change.
	setFilter := func(rules ...tailcfg.FilterRule) {
		t.Helper()
		b.UpdatePacketFilter(views.SliceOf(rules), mustMatches(t, rules))
	}
	applyNetMap(t, b, makeSelf(), nil, stranger)
	check(false, "without the capability")
	setFilter(grant("*", perf))
	check(true, "with the capability")
	setFilter(grant("*", web))
	check(false, "with another capability")
	setFilter(grant("100.64.0.2", perf))
	check(true, "with the capability again")
	setFilter()
	check(false, "without the capability again")

	// The decisions for sources that are not nodes are not kept:
	// a peer can send from any address it routes.
	router := makePeer()
	router.AllowedIPs = append(router.AllowedIPs, netip.MustParsePrefix("10.0.0.0/8"))
	applyNetMap(t, b, makeSelf(), nil, router)
	a := ext.active.Load()
	for i := range 3 * maxDecisions {
		src := netip.AddrFrom4([4]byte{10, 9, byte(i >> 8), byte(i)})
		if ext.mayConnect(a, src, a.services[0]) {
			t.Fatalf("mayConnect(%v) = true", src)
		}
	}
	if got := cached(); got != 0 {
		t.Errorf("%d cached decisions for sources that are not nodes, want 0", got)
	}

	// The cache is bounded, however many nodes there are.
	var peers []*tailcfg.Node
	var addrs []netip.Addr
	for i := range 3 * maxDecisions {
		addr := netip.AddrFrom4([4]byte{100, 100, byte(i >> 8), byte(i)})
		addrs = append(addrs, addr)
		peers = append(peers, makeNode(tailcfg.NodeID(100+i), fmt.Sprintf("peer%d", i), addr))
	}
	peers = append(peers, makePeer())
	applyNetMap(t, b, makeSelf(), nil, peers...)
	a = ext.active.Load()
	var most int
	for _, src := range addrs {
		if !ext.mayConnect(a, src, a.services[0]) {
			t.Fatalf("mayConnect(%v) = false", src)
		}
		most = max(most, cached())
	}
	if most != maxDecisions {
		t.Errorf("at most %d cached decisions, want %d", most, maxDecisions)
	}
	check(true, "after the cache overflowed")
}

// TestBlockIncoming checks that a node that blocks incoming connections
// neither accepts connections to the services nor tells peers about them.
func TestBlockIncoming(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, makePeer())
	r := register(t, ext, perf)
	visible := func() bool {
		w := httptest.NewRecorder()
		handlePeerAPILocalServices(peerAPIHandler{b: b, src: peerV4}, w, httptest.NewRequest("GET", peerAPIPath+"?name="+perf, nil))
		return strings.TrimSpace(w.Body.String()) != `{"Services":[]}`
	}
	if !allowed(ext, peerV4, r) || !visible() {
		t.Fatal("service not reachable or not visible")
	}

	setShieldsUp := func(v bool) {
		t.Helper()
		if _, err := b.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{ShieldsUp: v}, ShieldsUpSet: true}); err != nil {
			t.Fatal(err)
		}
	}
	setShieldsUp(true)
	if allowed(ext, peerV4, r) {
		t.Error("packet accepted while incoming connections are blocked")
	}
	if visible() {
		t.Error("service visible while incoming connections are blocked")
	}
	if got := ext.selfService(perf); len(got) != 2 {
		t.Errorf("selfService = %v, want the two listeners", got)
	}

	setShieldsUp(false)
	if !allowed(ext, peerV4, r) || !visible() {
		t.Error("service not reachable or not visible after unblocking incoming connections")
	}
}

// TestFilter checks that a packet filter with no rules
// accepts new connections to active services only.
func TestFilter(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	stranger := makeNode(3, "stranger", netip.MustParseAddr("100.64.0.3"))
	stranger.User = otherUser
	applyNetMap(t, b, makeSelf(), nil, makePeer(), stranger)

	var localNets netipx.IPSetBuilder
	localNets.AddPrefix(tsaddr.CGNATRange())
	localNets.AddPrefix(tsaddr.TailscaleULARange())
	localNets.AddPrefix(netip.MustParsePrefix("192.168.1.0/24"))
	local, err := localNets.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	filt := filter.New(nil, nil, local, new(netipx.IPSet), nil, t.Logf)
	filt.IngressAllowHooks = []filter.PacketMatch{ext.ingressAllow}

	check := func(p packet.Parsed, want filter.Response) {
		t.Helper()
		if got := filt.RunIn(&p, 0); got != want {
			t.Errorf("RunIn(%v) = %v, want %v", p.String(), got, want)
		}
	}
	r := reserve(t, ext, perf)
	port := r.Port()
	check(parsed(ipproto.TCP, peerV4, selfV4, port), filter.Drop)
	check(parsed(ipproto.UDP, peerV6, selfV6, port), filter.Drop)

	if err := r.Activate(); err != nil {
		t.Fatal(err)
	}
	check(parsed(ipproto.TCP, peerV4, selfV4, port), filter.Accept)
	check(parsed(ipproto.TCP, peerV6, selfV6, port), filter.Accept)
	check(parsed(ipproto.UDP, peerV4, selfV4, port), filter.Accept)
	check(parsed(ipproto.UDP, peerV6, selfV6, port), filter.Accept)
	check(parsed(ipproto.TCP, peerV4, selfV4, port^1), filter.Drop)
	check(parsed(ipproto.TCP, peerV4, subnetV4, port), filter.Drop)
	check(parsed(ipproto.TCP, netip.MustParseAddr("100.64.0.3"), selfV4, port), filter.Drop)

	// Incoming connections are blocked: the hooks are not consulted.
	shieldsUp := filter.NewShieldsUpFilter(local, new(netipx.IPSet), nil, t.Logf)
	p := parsed(ipproto.TCP, peerV4, selfV4, port)
	if got := shieldsUp.RunIn(&p, 0); got != filter.Drop {
		t.Errorf("shields up RunIn = %v, want Drop", got)
	}

	r.Close()
	check(parsed(ipproto.TCP, peerV4, selfV4, port), filter.Drop)
}

func TestPolicy(t *testing.T) {
	polc := policytest.Config{}
	b, ext := newTestBackend(t, &polc)
	applyNetMap(t, b, makeSelf(), nil, makePeer())

	active, idle := register(t, ext, perf), reserve(t, ext, web)
	polc.Set(pkey.AllowLocalServices, false)
	if !isDone(active) || !isDone(idle) {
		t.Fatal("registration not ended when policy forbids local services")
	}
	if allowed(ext, peerV4, active) {
		t.Error("packet accepted when policy forbids local services")
	}
	if _, err := ext.Reserve(perf, []string{"tcp"}, ""); err != errNotAllowed {
		t.Errorf("Reserve error = %v, want %v", err, errNotAllowed)
	}

	polc.Set(pkey.AllowLocalServices, true)
	register(t, ext, perf)
}

// peerAPIHandler is an [ipnlocal.PeerAPIHandler] for b
// and a peer that calls from src.
type peerAPIHandler struct {
	ipnlocal.PeerAPIHandler
	b   *ipnlocal.LocalBackend
	src netip.Addr
}

func (h peerAPIHandler) LocalBackend() *ipnlocal.LocalBackend { return h.b }
func (h peerAPIHandler) RemoteAddr() netip.AddrPort           { return netip.AddrPortFrom(h.src, 40000) }

// TestPeerAPI checks that a peer is only told of the services
// it may connect to.
func TestPeerAPI(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	var (
		strangerV4 = netip.MustParseAddr("100.64.0.3")
		grantedV4  = netip.MustParseAddr("100.64.0.4")
		unsignedV4 = netip.MustParseAddr("100.64.0.5")
	)
	stranger := makeNode(3, "stranger", strangerV4)
	stranger.User = otherUser
	granted := makeNode(4, "granted", grantedV4)
	granted.User = otherUser
	unsigned := makeNode(5, "unsigned", unsignedV4)
	unsigned.UnsignedPeerAPIOnly = true
	applyNetMap(t, b, makeSelf(), []tailcfg.FilterRule{grant(grantedV4.String(), web)},
		makePeer(), stranger, granted, unsigned)

	get := func(method string, src netip.Addr, name string) (int, string) {
		w := httptest.NewRecorder()
		target := peerAPIPath
		if name != "" {
			target += "?name=" + url.QueryEscape(name)
		}
		handlePeerAPILocalServices(peerAPIHandler{b: b, src: src}, w, httptest.NewRequest(method, target, nil))
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	const none = `{"Services":[]}`
	if code, body := get("GET", peerV4, perf); code != http.StatusOK || body != none {
		t.Errorf("GET with no registrations = %v %s", code, body)
	}

	rPerf, err := ext.reserve(perf, []string{"udp", "tcp"}, "tailperf 0.1.0", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer rPerf.Close()
	rWeb, err := ext.reserve(web, []string{"tcp"}, "", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer rWeb.Close()
	if code, body := get("GET", peerV4, ""); code != http.StatusOK || body != none {
		t.Errorf("GET before the activation = %v %s", code, body)
	}
	if err := errors.Join(rPerf.Activate(), rWeb.Activate()); err != nil {
		t.Fatal(err)
	}

	// The services come with the addresses they listen on:
	// all those of the node, and the one that the program named.
	if err := rWeb.Activate(selfV6); err != nil {
		t.Fatal(err)
	}
	perfJSON := fmt.Sprintf(`{"Name":"tailperf.io/tailperf","Proto":"tcp","Port":%[1]d,"Addrs":["100.64.0.1","fd7a:115c:a1e0::1"],"Description":"tailperf 0.1.0"},`+
		`{"Name":"tailperf.io/tailperf","Proto":"udp","Port":%[1]d,"Addrs":["100.64.0.1","fd7a:115c:a1e0::1"],"Description":"tailperf 0.1.0"}`, rPerf.Port())
	webJSON := fmt.Sprintf(`{"Name":"example.com/web","Proto":"tcp","Port":%d,"Addrs":["fd7a:115c:a1e0::1"]}`, rWeb.Port())
	tests := []struct {
		caller string
		src    netip.Addr
		name   string
		want   string // the elements of Services
	}{
		{"same-user", peerV4, perf, perfJSON},
		{"same-user", peerV6, web, webJSON},
		{"same-user", peerV4, "", webJSON + "," + perfJSON},
		{"same-user", peerV4, "example.com/other", ""},
		{"stranger", strangerV4, perf, ""},
		{"stranger", strangerV4, web, ""},
		{"stranger", strangerV4, "", ""},
		{"granted", grantedV4, perf, ""},
		{"granted", grantedV4, web, webJSON},
		{"granted", grantedV4, "", webJSON},
		{"unsigned", unsignedV4, perf, ""},
		{"unsigned", unsignedV4, "", ""},
		{"not-a-peer", netip.MustParseAddr("100.64.0.99"), perf, ""},
	}
	for _, tt := range tests {
		t.Run(tt.caller+"/"+tt.name, func(t *testing.T) {
			want := `{"Services":[` + tt.want + `]}`
			if code, body := get("GET", tt.src, tt.name); code != http.StatusOK || body != want {
				t.Errorf("GET = %v %s\nwant 200 %s", code, body, want)
			}
		})
	}
	if code, _ := get("POST", peerV4, perf); code != http.StatusMethodNotAllowed {
		t.Errorf("POST = %v, want %v", code, http.StatusMethodNotAllowed)
	}
}

// newLocalAPIServer serves the feature's LocalAPI endpoints of b
// to callers with the given permissions.
func newLocalAPIServer(t *testing.T, b *ipnlocal.LocalBackend, permitRead, permitWrite bool) *httptest.Server {
	t.Helper()
	// An administrator: on Windows, write access alone
	// does not let a client register a service.
	return newLocalAPIServerFor(t, b, &ipnauth.TestActor{LocalAdmin: true}, permitRead, permitWrite)
}

// newLocalAPIServerFor is like [newLocalAPIServer],
// for callers that are the given actor.
func newLocalAPIServerFor(t *testing.T, b *ipnlocal.LocalBackend, actor ipnauth.Actor, permitRead, permitWrite bool) *httptest.Server {
	t.Helper()
	h := localapi.NewHandler(localapi.HandlerConfig{
		Backend:  b,
		Logf:     t.Logf,
		EventBus: b.Sys().Bus.Get(),
		Actor:    actor,
	})
	h.PermitRead, h.PermitWrite = permitRead, permitWrite
	mux := http.NewServeMux()
	for path, fn := range map[string]localapi.LocalAPIHandler{
		"register": serveRegister,
		"activate": serveActivate,
		"release":  serveRelease,
		"resolve":  serveResolve,
		"peers":    servePeers,
	} {
		mux.HandleFunc("/localapi/v0/local-services/"+path, func(w http.ResponseWriter, r *http.Request) {
			fn(h, w, r)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// do sends a request to a LocalAPI endpoint of the feature
// and returns the status and the body of the response.
func do(t *testing.T, srv *httptest.Server, method, pathAndQuery, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+"/localapi/v0/local-services/"+pathAndQuery, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	got, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, strings.TrimSpace(string(got))
}

func TestServeRegisterErrors(t *testing.T) {
	polc := policytest.Config{}
	b, ext := newTestBackend(t, &polc)
	const okBody = `{"Name":"tailperf.io/tailperf","Protos":["tcp","udp"],"Description":"tailperf 0.1.0"}`

	tests := []struct {
		name        string
		permitWrite bool
		forbidden   bool // by policy
		method      string
		body        string
		want        int
	}{
		{"read-only", false, false, "POST", okBody, http.StatusForbidden},
		{"policy", true, true, "POST", okBody, http.StatusForbidden},
		{"get", true, false, "GET", "", http.StatusMethodNotAllowed},
		{"bad-json", true, false, "POST", `{"Name":`, http.StatusBadRequest},
		{"empty", true, false, "POST", `{}`, http.StatusBadRequest},
		{"no-protos", true, false, "POST", `{"Name":"tailperf.io/tailperf"}`, http.StatusBadRequest},
		{"bad-name", true, false, "POST", `{"Name":"tailperf","Protos":["tcp"]}`, http.StatusBadRequest},
		{"tailscale-name", true, false, "POST", `{"Name":"tailscale.com/cap/drive","Protos":["tcp"]}`, http.StatusBadRequest},
		{"bad-proto", true, false, "POST", `{"Name":"tailperf.io/tailperf","Protos":["icmp"]}`, http.StatusBadRequest},
		{"long-description", true, false, "POST",
			`{"Name":"tailperf.io/tailperf","Protos":["tcp"],"Description":"` + strings.Repeat("d", 256) + `"}`, http.StatusBadRequest},
		{"bad-port", true, false, "POST", `{"Name":"tailperf.io/tailperf","Protos":["tcp"],"Port":65536}`, http.StatusBadRequest},
		{"negative-port", true, false, "POST", `{"Name":"tailperf.io/tailperf","Protos":["tcp"],"Port":-1}`, http.StatusBadRequest},
		{"read-only-port", false, false, "POST", `{"Name":"tailperf.io/tailperf","Protos":["tcp"],"Port":5210}`, http.StatusForbidden},
		{"policy-port", true, true, "POST", `{"Name":"tailperf.io/tailperf","Protos":["tcp"],"Port":5210}`, http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			polc.Set(pkey.AllowLocalServices, !tt.forbidden)
			srv := newLocalAPIServer(t, b, true, tt.permitWrite)
			if got, body := do(t, srv, tt.method, "register", tt.body); got != tt.want {
				t.Errorf("status = %v (%s), want %v", got, body, tt.want)
			}
			if len(ext.registrations) != 0 {
				t.Error("service registered")
			}
		})
	}

	t.Run("no-free-port", func(t *testing.T) {
		polc.Set(pkey.AllowLocalServices, true)
		tstest.Replace(t, &randomPort, func() uint16 { return 0 })
		srv := newLocalAPIServer(t, b, true, true)
		if got, body := do(t, srv, "POST", "register", okBody); got != http.StatusServiceUnavailable {
			t.Errorf("status = %v (%s), want %v", got, body, http.StatusServiceUnavailable)
		}
	})
}

// postRegister posts a register request for the TCP and UDP service
// of the given name to srv, and returns the first line of the response
// and the response, which is still open.
func postRegister(t *testing.T, ctx context.Context, srv *httptest.Server, name string) (apitype.LocalServiceRegistered, *http.Response) {
	t.Helper()
	got, res := postRegisterPort(t, ctx, srv, name, 0)
	if got.Port < firstPort {
		t.Fatalf("registered = %+v, want a port in %v-%v", got, firstPort, lastPort)
	}
	return got, res
}

// postRegisterPort is like [postRegister], for a service on the given port,
// or on one that tailscaled assigns if port is zero.
func postRegisterPort(t *testing.T, ctx context.Context, srv *httptest.Server, name string, port uint16) (apitype.LocalServiceRegistered, *http.Response) {
	t.Helper()
	body, err := json.Marshal(apitype.LocalServiceRegisterRequest{Name: name, Protos: []string{"tcp", "udp"}, Port: port})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, "POST", srv.URL+"/localapi/v0/local-services/register", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %v, want 200", res.Status)
	}
	line, err := bufio.NewReader(res.Body).ReadBytes('\n')
	if err != nil {
		t.Fatalf("reading the first response line: %v", err)
	}
	// Exactly the fields of the wire contract.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(line, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 2 || fields["ID"] == nil || fields["Port"] == nil {
		t.Errorf("first response line = %s, want an ID and a Port", line)
	}
	var got apitype.LocalServiceRegistered
	if err := json.Unmarshal(line, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID == "" || got.Port == 0 || (port != 0 && got.Port != port) {
		t.Fatalf("registered = %+v, want an ID and the port %v, if not zero", got, port)
	}
	return got, res
}

const (
	// testProcessUID is the user that tailscaled runs as in tests.
	testProcessUID ipn.WindowsUserID = "S-1-5-21-1-2-3-1001"
	// testOtherUID is another user of the device.
	testOtherUID ipn.WindowsUserID = "S-1-5-21-1-2-3-1002"
)

// replaceProcessUserID makes [processUserID] return uid and err
// for the duration of the test.
func replaceProcessUserID(t *testing.T, uid ipn.WindowsUserID, err error) {
	t.Helper()
	tstest.Replace(t, &processUserID, func() (ipn.WindowsUserID, error) {
		return uid, err
	})
}

// TestAdministersDevice checks which LocalAPI clients with write access
// count as administering the device.
func TestAdministersDevice(t *testing.T) {
	tests := []struct {
		name string
		// privileged is whether write access is only had
		// by those who administer the device, as it is except on Windows.
		privileged bool
		// processUID and processErr are what is known
		// of the user that tailscaled runs as.
		processUID ipn.WindowsUserID
		processErr error
		actor      ipnauth.Actor
		want       bool
	}{
		{"write-access", true, "", nil, &ipnauth.TestActor{}, true},
		{"write-access-other-user", true, testProcessUID, nil, &ipnauth.TestActor{UID: testOtherUID}, true},
		{"write-access-unknown", true, "", nil, nil, true},
		{"system", false, testProcessUID, nil, &ipnauth.TestActor{LocalSystem: true}, true},
		{"admin", false, testProcessUID, nil, &ipnauth.TestActor{LocalAdmin: true, UID: testOtherUID}, true},
		{"admin-process-user-unknown", false, "", errors.New("no token"), &ipnauth.TestActor{LocalAdmin: true}, true},
		{"same-user", false, testProcessUID, nil, &ipnauth.TestActor{UID: testProcessUID}, true},
		{"other-user", false, testProcessUID, nil, &ipnauth.TestActor{UID: testOtherUID}, false},
		{"user-without-id", false, testProcessUID, nil, &ipnauth.TestActor{}, false},
		// An unknown user of tailscaled matches no client,
		// not even one whose user is not known either.
		{"process-user-empty", false, "", nil, &ipnauth.TestActor{}, false},
		{"process-user-unknown", false, testProcessUID, errors.New("no token"), &ipnauth.TestActor{UID: testProcessUID}, false},
		{"unknown", false, testProcessUID, nil, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tstest.Replace(t, &writeAccessIsPrivileged, tt.privileged)
			replaceProcessUserID(t, tt.processUID, tt.processErr)
			if got := administersDevice(tt.actor); got != tt.want {
				t.Errorf("administersDevice = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestServeRegisterPort checks who may register a service,
// on a port of their choosing or on one that is assigned,
// and that a port that was asked for is then the service's.
func TestServeRegisterPort(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, makePeer())
	const port = 5210
	body := fmt.Sprintf(`{"Name":%q,"Protos":["tcp"],"Port":%d}`, perf, port)
	reachable := func(port uint16) bool {
		ok, _ := ext.ingressAllow(parsed(ipproto.TCP, peerV4, selfV4, port))
		return ok
	}
	activate := func(srv *httptest.Server, id string) {
		t.Helper()
		body, _ := json.Marshal(apitype.LocalServiceActivateRequest{ID: id})
		if code, msg := do(t, srv, "POST", "activate", string(body)); code != http.StatusOK {
			t.Fatalf("activate = %v %s, want 200", code, msg)
		}
	}
	release := func(srv *httptest.Server, id string) {
		t.Helper()
		body, _ := json.Marshal(apitype.LocalServiceReleaseRequest{ID: id})
		if code, msg := do(t, srv, "POST", "release", string(body)); code != http.StatusOK {
			t.Fatalf("release = %v %s, want 200", code, msg)
		}
	}

	tests := []struct {
		name string
		// privileged is whether write access is only had
		// by those who administer the device, as it is except on Windows.
		privileged bool
		actor      ipnauth.Actor
		want       int
	}{
		{"write-access", true, &ipnauth.TestActor{UID: testOtherUID}, http.StatusOK},
		{"windows-admin", false, &ipnauth.TestActor{LocalAdmin: true}, http.StatusOK},
		{"windows-system", false, &ipnauth.TestActor{LocalSystem: true}, http.StatusOK},
		{"windows-same-user", false, &ipnauth.TestActor{UID: testProcessUID}, http.StatusOK},
		{"windows-other-user", false, &ipnauth.TestActor{UID: testOtherUID}, http.StatusForbidden},
		{"windows-unknown", false, nil, http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tstest.Replace(t, &writeAccessIsPrivileged, tt.privileged)
			replaceProcessUserID(t, testProcessUID, nil)
			// Nobody is asked whether the port is free.
			tstest.Replace(t, &probePort, func(uint16, bool, bool) bool {
				t.Error("the port was probed")
				return false
			})
			srv := newLocalAPIServerFor(t, b, tt.actor, true, true)
			if tt.want != http.StatusOK {
				code, msg := do(t, srv, "POST", "register", body)
				if code != tt.want || !strings.Contains(msg, "access denied") {
					t.Errorf("register = %v %s, want %v and access denied", code, msg, tt.want)
				}
				if len(ext.registrations) != 0 {
					t.Error("service registered")
				}
				return
			}
			reg, _ := postRegisterPort(t, t.Context(), srv, perf, port)
			if reachable(port) {
				t.Error("packet accepted before the activation")
			}
			activate(srv, reg.ID)
			if !reachable(port) {
				t.Error("packet to the active service not accepted")
			}
			release(srv, reg.ID)
			if reachable(port) {
				t.Error("packet accepted after the release")
			}
		})
	}

	// A caller that may not choose the port may not register a service at all.
	t.Run("assigned", func(t *testing.T) {
		tstest.Replace(t, &writeAccessIsPrivileged, false)
		replaceProcessUserID(t, testProcessUID, nil)
		for _, tt := range []struct {
			name  string
			actor ipnauth.Actor
			want  int
		}{
			{"same-user", &ipnauth.TestActor{UID: testProcessUID}, http.StatusOK},
			{"other-user", &ipnauth.TestActor{UID: testOtherUID}, http.StatusForbidden},
			{"unknown", nil, http.StatusForbidden},
		} {
			t.Run(tt.name, func(t *testing.T) {
				srv := newLocalAPIServerFor(t, b, tt.actor, true, true)
				if tt.want == http.StatusOK {
					reg, _ := postRegister(t, t.Context(), srv, perf)
					release(srv, reg.ID)
					return
				}
				code, msg := do(t, srv, "POST", "register", fmt.Sprintf(`{"Name":%q,"Protos":["tcp"]}`, perf))
				if code != tt.want || !strings.Contains(msg, "access denied") {
					t.Errorf("register = %v %s, want %v and access denied", code, msg, tt.want)
				}
				if len(ext.registrations) != 0 {
					t.Error("service registered")
				}
			})
		}
	})

	t.Run("conflict", func(t *testing.T) {
		srv := newLocalAPIServer(t, b, true, true)
		reg, _ := postRegisterPort(t, t.Context(), srv, perf, port)
		for _, tt := range []struct{ name, body string }{
			{"name", fmt.Sprintf(`{"Name":%q,"Protos":["tcp"],"Port":%d}`, perf, port+1)},
			{"port", fmt.Sprintf(`{"Name":%q,"Protos":["udp"],"Port":%d}`, web, port)},
		} {
			if code, msg := do(t, srv, "POST", "register", tt.body); code != http.StatusConflict {
				t.Errorf("register with the same %s = %v %s, want %v", tt.name, code, msg, http.StatusConflict)
			}
		}
		// An assigned port is held like one that was asked for.
		assigned, _ := postRegister(t, t.Context(), srv, web)
		release(srv, reg.ID)
		if code, msg := do(t, srv, "POST", "register",
			fmt.Sprintf(`{"Name":%q,"Protos":["tcp"],"Port":%d}`, perf, assigned.Port)); code != http.StatusConflict {
			t.Errorf("register on an assigned port = %v %s, want %v", code, msg, http.StatusConflict)
		}
		release(srv, assigned.ID)
		// Both are free again.
		reg, _ = postRegisterPort(t, t.Context(), srv, perf, assigned.Port)
		release(srv, reg.ID)
	})
}

func TestServeRegister(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, makePeer())
	srv := newLocalAPIServer(t, b, true, true)
	reachable := func(port uint16) bool {
		ok, _ := ext.ingressAllow(parsed(ipproto.TCP, peerV4, selfV4, port))
		return ok
	}
	waitUnregistered := func() {
		t.Helper()
		if err := tstest.WaitFor(10*time.Second, func() error {
			ext.mu.Lock()
			defer ext.mu.Unlock()
			if len(ext.registrations) != 0 {
				return errors.New("the service remains registered")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if ext.active.Load() != nil {
			t.Error("the service remains active")
		}
	}
	activate := func(id string) (int, string) {
		t.Helper()
		body, _ := json.Marshal(apitype.LocalServiceActivateRequest{ID: id})
		return do(t, srv, "POST", "activate", string(body))
	}

	t.Run("client-closes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		reg, _ := postRegister(t, ctx, srv, perf)
		if reachable(reg.Port) {
			t.Error("packet accepted before the activation")
		}
		if code, _ := do(t, srv, "POST", "register", `{"Name":"tailperf.io/tailperf","Protos":["tcp"]}`); code != http.StatusConflict {
			t.Errorf("status of a second registration of the name = %v, want %v", code, http.StatusConflict)
		}
		if code, _ := activate("0123456789abcdef"); code != http.StatusNotFound {
			t.Errorf("status of activate with an unknown ID = %v, want %v", code, http.StatusNotFound)
		}
		for range 2 {
			if code, body := activate(reg.ID); code != http.StatusOK || body != "{}" {
				t.Errorf("activate = %v %s, want 200 {}", code, body)
			}
		}
		if !reachable(reg.Port) {
			t.Error("packet to the active service not accepted")
		}

		other, _ := postRegister(t, ctx, srv, web)
		if other.Port == reg.Port || other.ID == reg.ID {
			t.Errorf("registrations %+v and %+v share a port or an ID", reg, other)
		}

		cancel()
		waitUnregistered()
		if code, _ := activate(reg.ID); code != http.StatusNotFound {
			t.Errorf("status of activate after the registration ended = %v, want %v", code, http.StatusNotFound)
		}
	})

	t.Run("addrs", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		reg, _ := postRegister(t, ctx, srv, perf)
		activateAddrs := func(addrs ...netip.Addr) int {
			t.Helper()
			body, _ := json.Marshal(apitype.LocalServiceActivateRequest{ID: reg.ID, Addrs: addrs})
			code, _ := do(t, srv, "POST", "activate", string(body))
			return code
		}
		reachableV6 := func() bool {
			ok, _ := ext.ingressAllow(parsed(ipproto.TCP, peerV6, selfV6, reg.Port))
			return ok
		}
		for _, addr := range []netip.Addr{peerV4, subnetV4, netip.MustParseAddr("127.0.0.1")} {
			if code := activateAddrs(selfV4, addr); code != http.StatusBadRequest {
				t.Errorf("status of activate with %v = %v, want %v", addr, code, http.StatusBadRequest)
			}
		}
		if reachable(reg.Port) || reachableV6() {
			t.Error("packet accepted after failed activations")
		}
		if code := activateAddrs(selfV6); code != http.StatusOK {
			t.Fatalf("activate = %v, want 200", code)
		}
		if reachable(reg.Port) || !reachableV6() {
			t.Error("the service is not reachable on the address it listens on only")
		}
		// Another activation replaces the addresses.
		if code := activateAddrs(); code != http.StatusOK {
			t.Fatalf("activate = %v, want 200", code)
		}
		if !reachable(reg.Port) || !reachableV6() {
			t.Error("the service is not reachable on all addresses")
		}
		cancel()
		waitUnregistered()
	})

	t.Run("release", func(t *testing.T) {
		release := func(id string) (int, string) {
			t.Helper()
			body, _ := json.Marshal(apitype.LocalServiceReleaseRequest{ID: id})
			return do(t, srv, "POST", "release", string(body))
		}
		reg, res := postRegister(t, t.Context(), srv, perf)
		if code, _ := activate(reg.ID); code != http.StatusOK {
			t.Fatalf("activate = %v, want 200", code)
		}
		for _, id := range []string{"", "0123456789abcdef"} {
			if code, _ := release(id); code != http.StatusNotFound {
				t.Errorf("status of release with the ID %q = %v, want %v", id, code, http.StatusNotFound)
			}
		}
		if !reachable(reg.Port) {
			t.Error("the service is not reachable after the release of others")
		}
		if code, _ := do(t, srv, "GET", "release", ""); code != http.StatusMethodNotAllowed {
			t.Errorf("status of a GET = %v, want %v", code, http.StatusMethodNotAllowed)
		}
		if code, _ := do(t, newLocalAPIServer(t, b, true, false), "POST", "release", `{"ID":"`+reg.ID+`"}`); code != http.StatusForbidden {
			t.Errorf("status without write access = %v, want %v", code, http.StatusForbidden)
		}

		if code, body := release(reg.ID); code != http.StatusOK || body != "{}" {
			t.Fatalf("release = %v %s, want 200 {}", code, body)
		}
		// The registration is gone by now, with nothing to wait for,
		// though the register request is still open on the client's side.
		if reachable(reg.Port) {
			t.Error("packet accepted after the release")
		}
		again, _ := postRegister(t, t.Context(), srv, perf)
		if again.ID == reg.ID {
			t.Errorf("the new registration has the ID of the released one")
		}
		// The response to the first request ends without the client closing it.
		if _, err := io.Copy(io.Discard, res.Body); err != nil {
			t.Errorf("reading the rest of the response: %v", err)
		}
		if code, _ := release(reg.ID); code != http.StatusNotFound {
			t.Errorf("status of a second release = %v, want %v", code, http.StatusNotFound)
		}
		if code, _ := activate(reg.ID); code != http.StatusNotFound {
			t.Errorf("status of activate after the release = %v, want %v", code, http.StatusNotFound)
		}
		// Releasing one registration leaves the other of the name alone.
		if code, _ := activate(again.ID); code != http.StatusOK || !reachable(again.Port) {
			t.Errorf("the new registration is not reachable; activate = %v", code)
		}
		if code, _ := release(again.ID); code != http.StatusOK {
			t.Errorf("release = %v, want 200", code)
		}
		waitUnregistered()
	})

	t.Run("extension-ends", func(t *testing.T) {
		reg, res := postRegister(t, t.Context(), srv, perf)
		if code, _ := activate(reg.ID); code != http.StatusOK {
			t.Fatalf("activate = %v, want 200", code)
		}
		ext.onProfileStateChange(ipn.LoginProfileView{}, ipn.PrefsView{}, false)
		// The response ends without the client closing it.
		if _, err := io.Copy(io.Discard, res.Body); err != nil {
			t.Errorf("reading the rest of the response: %v", err)
		}
		waitUnregistered()
	})

}

// TestServeRegisterExpiry checks that a register request ends
// when its registration is not activated within [reservationTimeout],
// and not before.
func TestServeRegisterExpiry(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, makePeer())
	h := localapi.NewHandler(localapi.HandlerConfig{
		Backend:  b,
		Logf:     t.Logf,
		EventBus: b.Sys().Bus.Get(),
		Actor:    &ipnauth.TestActor{LocalAdmin: true},
	})
	h.PermitRead, h.PermitWrite = true, true

	// The handlers are called without a server in between,
	// as the fake clock of the bubble only moves once nothing in it
	// is running or waiting for the network.
	synctest.Test(t, func(t *testing.T) {
		const body = `{"Name":"tailperf.io/tailperf","Protos":["tcp"]}`
		w := httptest.NewRecorder()
		returned := make(chan struct{})
		go func() {
			defer close(returned)
			serveRegister(h, w, httptest.NewRequestWithContext(t.Context(), "POST", "/localapi/v0/local-services/register", strings.NewReader(body)))
		}()
		open := func() bool {
			synctest.Wait()
			select {
			case <-returned:
				return false
			default:
				return true
			}
		}

		time.Sleep(reservationTimeout - time.Nanosecond)
		if !open() {
			t.Fatalf("the request ended early: %v %s", w.Code, w.Body)
		}
		// The handler has flushed the first line, and writes nothing more.
		var reg apitype.LocalServiceRegistered
		if err := json.Unmarshal(w.Body.Bytes(), &reg); err != nil || reg.ID == "" {
			t.Fatalf("first response line = %q (%v), want an ID and a Port", w.Body, err)
		}

		time.Sleep(time.Nanosecond)
		if open() {
			t.Fatal("the request did not end with the registration that was not activated")
		}
		if len(ext.registrations) != 0 {
			t.Error("the service remains registered")
		}
		activated := httptest.NewRecorder()
		serveActivate(h, activated, httptest.NewRequestWithContext(t.Context(), "POST", "/localapi/v0/local-services/activate", strings.NewReader(`{"ID":"`+reg.ID+`"}`)))
		if activated.Code != http.StatusNotFound {
			t.Errorf("status of activate after the expiry = %v, want %v", activated.Code, http.StatusNotFound)
		}
	})
}

func TestServeActivateErrors(t *testing.T) {
	b, _ := newTestBackend(t, nil)
	tests := []struct {
		name        string
		permitWrite bool
		method      string
		body        string
		want        int
	}{
		{"read-only", false, "POST", `{"ID":"x"}`, http.StatusForbidden},
		{"get", true, "GET", "", http.StatusMethodNotAllowed},
		{"bad-json", true, "POST", `{"ID":`, http.StatusBadRequest},
		{"no-id", true, "POST", `{}`, http.StatusNotFound},
		{"unknown-id", true, "POST", `{"ID":"x"}`, http.StatusNotFound},
		{"unknown-id-with-addrs", true, "POST", `{"ID":"x","Addrs":["100.64.0.1"]}`, http.StatusNotFound},
		{"bad-addr", true, "POST", `{"ID":"x","Addrs":["tailscale"]}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newLocalAPIServer(t, b, true, tt.permitWrite)
			if got, body := do(t, srv, tt.method, "activate", tt.body); got != tt.want {
				t.Errorf("status = %v (%s), want %v", got, body, tt.want)
			}
		})
	}
}

// fakePeerAPI is the PeerAPI server of a peer.
type fakePeerAPI struct {
	status   int    // or 0 for 200
	services string // the JSON elements of Services
	requests atomic.Int32
	names    chan string // the names asked for
	// hang is the number of requests yet to be left without a response
	// until their clients give up.
	hang atomic.Int32
	// gate, if not nil, holds up the responses until it is closed.
	gate chan struct{}
}

func (f *fakePeerAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	if r.URL.Path != peerAPIPath || r.Method != "GET" {
		http.Error(w, "unexpected request", http.StatusTeapot)
		return
	}
	select {
	case f.names <- r.FormValue("name"):
	default:
	}
	if f.hang.Add(-1) >= 0 {
		<-r.Context().Done()
		return
	}
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-r.Context().Done():
			return
		}
	}
	if f.status != 0 {
		http.Error(w, "nope", f.status)
		return
	}
	io.WriteString(w, `{"Services":[`+f.services+`]}`)
}

// peerAPIPort is the PeerAPI port of the fake peers.
const peerAPIPort = 1234

// withPeerAPI gives n a PeerAPI and marks it as online.
func withPeerAPI(n *tailcfg.Node) *tailcfg.Node {
	n.Hostinfo = (&tailcfg.Hostinfo{Services: []tailcfg.Service{
		{Proto: tailcfg.PeerAPI4, Port: peerAPIPort},
	}}).View()
	n.Online = new(true)
	return n
}

// servePeerAPIs makes the PeerAPI client of b reach the given
// fake servers at the addresses of their peers.
// Connections to other peers fail.
func servePeerAPIs(t *testing.T, b *ipnlocal.LocalBackend, fakes map[netip.Addr]*fakePeerAPI) {
	t.Helper()
	servers := make(map[netip.AddrPort]string)
	for addr, f := range fakes {
		f.names = make(chan string, 16)
		srv := httptest.NewServer(f)
		t.Cleanup(srv.Close)
		servers[netip.AddrPortFrom(addr, peerAPIPort)] = srv.Listener.Addr().String()
	}
	d := b.Sys().Dialer.Get()
	d.UseNetstackForIP = func(netip.Addr) bool { return true }
	d.NetstackDialTCP = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		addr, ok := servers[dst]
		if !ok {
			return nil, fmt.Errorf("no route to %v", dst)
		}
		var nd net.Dialer
		return nd.DialContext(ctx, "tcp", addr)
	}
}

func TestServePeersAndResolve(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	clock := tstest.NewClock(tstest.ClockOpts{Start: time.Unix(1700000000, 0)})
	b.ForTest().SetClock(clock)

	addr := func(i byte) netip.Addr { return netip.AddrFrom4([4]byte{100, 64, 0, i}) }
	offering := withPeerAPI(makePeer())
	idle := withPeerAPI(makeNode(3, "idle", addr(3)))
	stranger := withPeerAPI(makeNode(4, "stranger", addr(4)))
	stranger.User = otherUser
	offline := withPeerAPI(makeNode(5, "offline", addr(5)))
	offline.Online = new(false)
	tagged := withPeerAPI(makeNode(6, "tagged", addr(6)))
	tagged.Tags = []string{"tag:lab"}
	unreachable := withPeerAPI(makeNode(7, "unreachable", addr(7)))
	old := withPeerAPI(makeNode(8, "old", addr(8)))
	broken := withPeerAPI(makeNode(9, "broken", addr(9)))
	noPeerAPI := makeNode(10, "nopeerapi", addr(10))
	noPeerAPI.Online = new(true)
	liar := withPeerAPI(makeNode(11, "liar", addr(11)))
	applyNetMap(t, b, makeSelf(), nil, offering, idle, stranger, offline, tagged, unreachable, old, broken, noPeerAPI, liar)

	const (
		// The peer only listens on one of its addresses.
		// The other address it names is not its own.
		perfTCP = `{"Name":"tailperf.io/tailperf","Proto":"tcp","Port":50001,"Addrs":["100.64.0.99","100.64.0.2"],"Description":"tailperf 0.1.0"}`
		perfUDP = `{"Name":"tailperf.io/tailperf","Proto":"udp","Port":50001}`
	)
	fakes := map[netip.Addr]*fakePeerAPI{
		// Only the answers to the question are kept.
		peerV4: {services: perfTCP + `,{"Name":"example.com/web","Proto":"tcp","Port":50002},` + perfUDP + "," + perfTCP +
			`,{"Name":"tailperf.io/tailperf","Proto":"sctp","Port":50001},{"Name":"tailperf.io/tailperf","Proto":"tcp","Port":0}`},
		addr(3): {},
		addr(4): {services: `{"Name":"tailperf.io/tailperf","Proto":"tcp","Port":50004}`},
		addr(5): {services: perfTCP},
		addr(6): {services: `{"Name":"tailperf.io/tailperf","Proto":"udp","Port":50006}`},
		addr(8): {status: http.StatusNotFound},
		addr(9): {status: http.StatusInternalServerError},
		// The service is said to listen on the address of another node.
		addr(11): {services: `{"Name":"tailperf.io/tailperf","Proto":"tcp","Port":50011,"Addrs":["100.64.0.2"]}`},
	}
	servePeerAPIs(t, b, fakes)

	r, err := ext.reserve(perf, []string{"tcp"}, "self", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	offeringPeer := apitype.LocalServicePeer{
		StableID: "npeer",
		Name:     "peer.example.ts.net.",
		Addrs:    []netip.Addr{peerV4, peerV6},
		Online:   true,
		Services: []apitype.LocalService{
			{Name: perf, Proto: "tcp", Port: 50001, Addrs: []netip.Addr{peerV4}, Description: "tailperf 0.1.0"},
			{Name: perf, Proto: "udp", Port: 50001},
		},
	}
	selfPeer := apitype.LocalServicePeer{
		StableID: "nself",
		Name:     "self.example.ts.net.",
		Addrs:    []netip.Addr{selfV4, selfV6},
		Online:   true,
		IsSelf:   true,
		Services: []apitype.LocalService{{Name: perf, Proto: "tcp", Port: r.Port(), Addrs: []netip.Addr{selfV4}, Description: "self"}},
	}
	strangerPeer := apitype.LocalServicePeer{
		StableID: "nstranger",
		Name:     "stranger.example.ts.net.",
		Addrs:    []netip.Addr{addr(4)},
		Online:   true,
		Services: []apitype.LocalService{{Name: perf, Proto: "tcp", Port: 50004}},
	}
	taggedPeer := apitype.LocalServicePeer{
		StableID: "ntagged",
		Name:     "tagged.example.ts.net.",
		Addrs:    []netip.Addr{addr(6)},
		Online:   true,
		Services: []apitype.LocalService{{Name: perf, Proto: "udp", Port: 50006}},
	}
	// without returns p as resolved for a service it does not offer.
	without := func(p apitype.LocalServicePeer) apitype.LocalServicePeer {
		p.Services = []apitype.LocalService{}
		return p
	}
	idlePeer := without(apitype.LocalServicePeer{
		StableID: "nidle",
		Name:     "idle.example.ts.net.",
		Addrs:    []netip.Addr{addr(3)},
		Online:   true,
	})
	oldPeer := without(apitype.LocalServicePeer{
		StableID: "nold",
		Name:     "old.example.ts.net.",
		Addrs:    []netip.Addr{addr(8)},
		Online:   true,
	})
	liarPeer := without(apitype.LocalServicePeer{
		StableID: "nliar",
		Name:     "liar.example.ts.net.",
		Addrs:    []netip.Addr{addr(11)},
		Online:   true,
	})
	cmpAddrs := cmp.Comparer(func(a, b netip.Addr) bool { return a == b })

	srv := newLocalAPIServer(t, b, true, false)
	peers := func(name string) []apitype.LocalServicePeer {
		t.Helper()
		code, body := do(t, srv, "GET", "peers?name="+url.QueryEscape(name), "")
		if code != http.StatusOK {
			t.Fatalf("peers status = %v (%s), want 200", code, body)
		}
		var got apitype.LocalServicePeers
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatal(err)
		}
		if got.Peers == nil {
			t.Error("Peers is null, want an array")
		}
		return got.Peers
	}

	t.Run("peers", func(t *testing.T) {
		// Self is not listed before its registration is active.
		if diff := cmp.Diff([]apitype.LocalServicePeer{offeringPeer}, peers(perf), cmpAddrs); diff != "" {
			t.Errorf("peers mismatch (-want +got):\n%s", diff)
		}
		// The peers are asked for all their services,
		// whichever is looked for.
		if got := <-fakes[peerV4].names; got != "" {
			t.Errorf("peer asked for %q, want no name", got)
		}
		if err := r.Activate(selfV4); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff([]apitype.LocalServicePeer{offeringPeer, selfPeer}, peers(perf), cmpAddrs); diff != "" {
			t.Errorf("peers mismatch (-want +got):\n%s", diff)
		}
		// The answers, and the lack of one, are reused.
		for a, want := range map[netip.Addr]int32{peerV4: 1, addr(3): 1, addr(8): 1, addr(9): 1} {
			if got := fakes[a].requests.Load(); got != want {
				t.Errorf("%v was asked %d times, want %d", a, got, want)
			}
		}
		// Only the online nodes of the same user are asked.
		for _, a := range []netip.Addr{addr(4), addr(5), addr(6)} {
			if got := fakes[a].requests.Load(); got != 0 {
				t.Errorf("%v was asked %d times, want 0", a, got)
			}
		}

		const other = "example.com/other"
		if got := peers(other); len(got) != 0 {
			t.Errorf("peers(%q) = %+v, want none", other, got)
		}
		if got := peers(web); len(got) != 1 || got[0].StableID != "npeer" || len(got[0].Services) != 1 || got[0].Services[0].Port != 50002 {
			t.Errorf("peers(%q) = %+v, want the offering peer with its service on port 50002", web, got)
		}
		if got := fakes[peerV4].requests.Load(); got != 1 {
			t.Errorf("the offering peer was asked %d times, want 1: its answer has all its services", got)
		}

		clock.Advance(defaultPeerCacheTTL)
		peers(perf)
		if got := fakes[peerV4].requests.Load(); got != 2 {
			t.Errorf("the offering peer was asked %d times, want 2 after the cache TTL", got)
		}
	})

	t.Run("resolve", func(t *testing.T) {
		tests := []struct {
			name string
			peer string
			svc  string
			code int
			want apitype.LocalServicePeer // if code is 200
		}{
			{"same-user-by-ip", "100.64.0.2", perf, 200, offeringPeer},
			{"same-user-by-ipv6", "fd7a:115c:a1e0::2", perf, 200, offeringPeer},
			{"same-user-by-id", "npeer", perf, 200, offeringPeer},
			{"other-user", "100.64.0.4", perf, 200, strangerPeer},
			{"tagged", "ntagged", perf, 200, taggedPeer},
			{"self-by-ip", "100.64.0.1", perf, 200, selfPeer},
			{"self-by-id", "nself", perf, 200, selfPeer},
			{"self-other-service", "nself", web, 200, without(selfPeer)},
			{"other-service", "npeer", "example.com/other", 200, without(offeringPeer)},
			{"offers-nothing", "nidle", perf, 200, idlePeer},
			{"without-the-feature", "nold", perf, 200, oldPeer},
			{"not-on-its-addresses", "nliar", perf, 200, liarPeer},
			{"unknown-ip", "100.64.0.99", perf, 400, apitype.LocalServicePeer{}},
			{"unknown-id", "nnobody", perf, 400, apitype.LocalServicePeer{}},
			{"no-peerapi", "nnopeerapi", perf, 502, apitype.LocalServicePeer{}},
			{"failing", "nbroken", perf, 502, apitype.LocalServicePeer{}},
			{"no-name", "npeer", "", 400, apitype.LocalServicePeer{}},
			{"bad-name", "npeer", "tailperf", 400, apitype.LocalServicePeer{}},
			{"no-peer", "", perf, 400, apitype.LocalServicePeer{}},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				q := url.Values{}
				if tt.svc != "" {
					q.Set("name", tt.svc)
				}
				if tt.peer != "" {
					q.Set("peer", tt.peer)
				}
				code, body := do(t, srv, "GET", "resolve?"+q.Encode(), "")
				if code != tt.code {
					t.Fatalf("status = %v (%s), want %v", code, body, tt.code)
				}
				if code != http.StatusOK {
					return
				}
				var got apitype.LocalServiceResolved
				if err := json.Unmarshal([]byte(body), &got); err != nil {
					t.Fatal(err)
				}
				// Distinguishes a null Services from an empty array,
				// which is what a peer that offers nothing comes with.
				if diff := cmp.Diff(tt.want, got.Peer, cmpAddrs); diff != "" {
					t.Errorf("peer mismatch (-want +got):\n%s", diff)
				}
			})
		}
		t.Run("unreachable", func(t *testing.T) {
			// The peer is asked again for as long as there is time,
			// and never responds, however long that is.
			tstest.Replace(t, &resolveTimeout, 50*time.Millisecond)
			if code, body := do(t, srv, "GET", "resolve?peer=nunreachable&name="+url.QueryEscape(perf), ""); code != http.StatusBadGateway {
				t.Errorf("status = %v (%s), want %v", code, body, http.StatusBadGateway)
			}
		})
		// A peer named by the caller is asked even if control says
		// that it is offline, which control may be late to notice.
		if code, body := do(t, srv, "GET", "resolve?peer=noffline&name="+url.QueryEscape(perf), ""); code != http.StatusOK {
			t.Errorf("resolving a peer that control says is offline = %d (%s), want 200", code, body)
		}
	})

	t.Run("errors", func(t *testing.T) {
		for _, path := range []string{"peers", "resolve?peer=npeer"} {
			if code, _ := do(t, srv, "GET", path, ""); code != http.StatusBadRequest {
				t.Errorf("GET %s without a name = %v, want 400", path, code)
			}
		}
		if code, _ := do(t, srv, "GET", "peers?name=tailperf", ""); code != http.StatusBadRequest {
			t.Errorf("GET peers with an invalid name = %v, want 400", code)
		}
		for _, path := range []string{"peers?name=" + perf, "resolve?peer=npeer&name=" + perf} {
			if code, _ := do(t, srv, "POST", path, ""); code != http.StatusMethodNotAllowed {
				t.Errorf("POST %s = %v, want 405", path, code)
			}
			noAccess := newLocalAPIServer(t, b, false, false)
			if code, _ := do(t, noAccess, "GET", path, ""); code != http.StatusForbidden {
				t.Errorf("GET %s without read access = %v, want 403", path, code)
			}
		}
	})

	t.Run("profile-change", func(t *testing.T) {
		before := fakes[peerV4].requests.Load()
		ext.onProfileStateChange(ipn.LoginProfileView{}, b.Prefs(), false)
		peers(perf)
		if got := fakes[peerV4].requests.Load(); got != before+1 {
			t.Errorf("the offering peer was asked %d times after a profile change, want 1", got-before)
		}
	})
}

// TestResolveRetries checks that resolve asks a peer that does not respond
// again, as the first contact with a peer can take a while,
// and that peers does not wait for such a peer.
func TestResolveRetries(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, withPeerAPI(makePeer()))
	fake := &fakePeerAPI{services: `{"Name":"tailperf.io/tailperf","Proto":"tcp","Port":50001}`}
	servePeerAPIs(t, b, map[netip.Addr]*fakePeerAPI{peerV4: fake})
	// The attempts that are cut short by a busy machine are made up for
	// by the later ones, which are given more and more time.
	tstest.Replace(t, &peerQueryTimeout, 20*time.Millisecond)

	fake.hang.Store(1)
	if got := ext.peers(t.Context(), perf); len(got) != 0 {
		t.Errorf("peers = %+v, want none as the peer did not respond", got)
	}
	if got := fake.requests.Load(); got > 1 {
		t.Errorf("peers asked the peer %d times, want it asked once", got)
	}

	fake.hang.Store(2)
	before := fake.requests.Load()
	got, err := ext.resolve(t.Context(), perf, "npeer")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if len(got.Services) != 1 || got.Services[0].Port != 50001 {
		t.Errorf("resolved %+v, want the service on port 50001", got)
	}
	if n := fake.requests.Load() - before; n < 3 {
		t.Errorf("resolve asked the peer %d times, want at least 3", n)
	}

	// A response is final, whatever it is.
	fake.status = http.StatusInternalServerError
	before = fake.requests.Load()
	if _, err := ext.resolve(t.Context(), perf, "npeer"); !errors.Is(err, errPeerUnreachable) {
		t.Errorf("resolve of a failing peer = %v, want %v", err, errPeerUnreachable)
	}
	if n := fake.requests.Load() - before; n != 1 {
		t.Errorf("resolve asked the failing peer %d times, want 1", n)
	}

	// The caller going away ends the attempts.
	fake.hang.Store(1 << 20)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ext.resolve(ctx, perf, "npeer"); !errors.Is(err, errPeerUnreachable) {
		t.Errorf("resolve for a caller that is gone = %v, want %v", err, errPeerUnreachable)
	}
}

// TestPeersRounds checks that concurrent callers of peers
// share one round of questions to the peers,
// and that neither the questions nor the answers kept
// grow with the names asked for.
func TestPeersRounds(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	addr := func(i byte) netip.Addr { return netip.AddrFrom4([4]byte{100, 64, 0, i}) }
	offering := withPeerAPI(makePeer())
	idle := withPeerAPI(makeNode(3, "idle", addr(3)))
	applyNetMap(t, b, makeSelf(), nil, offering, idle)
	gate := make(chan struct{})
	fakes := map[netip.Addr]*fakePeerAPI{
		peerV4:  {gate: gate, services: `{"Name":"tailperf.io/tailperf","Proto":"tcp","Port":50001},{"Name":"example.com/web","Proto":"udp","Port":50002}`},
		addr(3): {gate: gate},
	}
	servePeerAPIs(t, b, fakes)
	requests := func() (n int32) {
		for _, f := range fakes {
			n += f.requests.Load()
		}
		return n
	}

	// The callers either find the round of the first one in progress,
	// or its answers once it is over.
	const callers = 20
	got := make(chan []apitype.LocalServicePeer, callers)
	for i := range callers {
		go func() {
			// Half of them look for another service.
			got <- ext.peers(t.Context(), []string{perf, web}[i%2])
		}()
	}
	<-fakes[peerV4].names
	<-fakes[addr(3)].names
	for range 100 {
		runtime.Gosched()
	}
	close(gate)
	for range callers {
		if peers := <-got; len(peers) != 1 || peers[0].StableID != "npeer" || len(peers[0].Services) != 1 {
			t.Errorf("peers = %+v, want the offering peer with one service", peers)
		}
	}
	if got := requests(); got != 2 {
		t.Errorf("the peers were asked %d times, want 2: each of them once", got)
	}

	// Names that no peer has a service of cost no questions
	// and leave nothing behind.
	for i := range 500 {
		name := fmt.Sprintf("example.com/svc-%d", i)
		if got := ext.peers(t.Context(), name); len(got) != 0 {
			t.Fatalf("peers(%q) = %+v, want none", name, got)
		}
	}
	if got := requests(); got != 2 {
		t.Errorf("the peers were asked %d times after asking for other names, want 2", got)
	}
	if c := ext.peerCache.Load(); c == nil || len(c.byPeer) != 2 {
		t.Errorf("cached answers = %+v, want one for each of the 2 peers", c)
	}

	// The answer of a peer that is no longer asked is not kept.
	applyNetMap(t, b, makeSelf(), nil, offering)
	b.ForTest().SetClock(tstest.NewClock(tstest.ClockOpts{Start: time.Now().Add(defaultPeerCacheTTL)}))
	ext.peers(t.Context(), perf)
	if c := ext.peerCache.Load(); c == nil || len(c.byPeer) != 1 {
		t.Errorf("cached answers = %+v, want one for the remaining peer", c)
	}
}

// TestPeersAbandonedRound checks that a caller of peers that joins
// a round of questions which its other callers have all left,
// and which was so cut short, asks the peers again
// rather than make do with what that round got.
func TestPeersAbandonedRound(t *testing.T) {
	b, ext := newTestBackend(t, nil)
	applyNetMap(t, b, makeSelf(), nil, withPeerAPI(makePeer()))
	fake := &fakePeerAPI{services: `{"Name":"tailperf.io/tailperf","Proto":"tcp","Port":50001}`}
	servePeerAPIs(t, b, map[netip.Addr]*fakePeerAPI{peerV4: fake})
	const self = tailcfg.StableNodeID("nself")

	// A round whose only caller leaves is cancelled,
	// but lasts until its function returns.
	// This one is held up to let another caller join it by then.
	ctx, cancel := context.WithCancel(t.Context())
	cancelled, finish := make(chan struct{}), make(chan struct{})
	rounds := 0
	first := ext.peerRounds.DoChanContext(ctx, self, func(ctx context.Context) (peerRound, error) {
		rounds++
		<-ctx.Done()
		close(cancelled)
		<-finish
		return peerRound{abandoned: true}, nil
	})
	cancel()
	<-cancelled

	got := make(chan []apitype.LocalServicePeer, 1)
	go func() { got <- ext.peers(t.Context(), perf) }()
	// There is no telling when the caller has joined the round.
	// If it has not by the time the round is over,
	// it starts one of its own, and the test passes without testing much.
	time.Sleep(100 * time.Millisecond)
	select {
	case peers := <-got:
		t.Fatalf("peers = %+v before the round in progress was over", peers)
	default:
	}
	if n := fake.requests.Load(); n != 0 {
		t.Errorf("the peer was asked %d times during the round in progress, want 0", n)
	}
	close(finish)

	if peers := <-got; len(peers) != 1 || peers[0].StableID != "npeer" || len(peers[0].Services) != 1 {
		t.Errorf("peers = %+v, want the offering peer with one service", peers)
	}
	if n := fake.requests.Load(); n != 1 {
		t.Errorf("the peer was asked %d times, want 1", n)
	}
	if res := <-first; res.Err == nil {
		t.Errorf("the caller that left got %+v, want an error", res.Val)
	}
	if rounds != 1 {
		t.Errorf("the abandoned round ran %d times, want 1", rounds)
	}

	// A caller that has left as well does not ask again.
	b.ForTest().SetClock(tstest.NewClock(tstest.ClockOpts{Start: time.Now().Add(defaultPeerCacheTTL)}))
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	if peers := ext.peers(ctx, perf); len(peers) != 0 {
		t.Errorf("peers with a cancelled context = %+v, want none", peers)
	}
}
