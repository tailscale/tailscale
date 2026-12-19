// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
)

type fakeAuth struct {
	id       tailcfg.NodeID
	caps     tailcfg.PeerCapMap
	untagged bool
}

func (f fakeAuth) Peer() tailcfg.NodeView       { return (&tailcfg.Node{ID: f.id}).View() }
func (f fakeAuth) PeerCaps() tailcfg.PeerCapMap { return f.caps }
func (f fakeAuth) IsSelfUntagged() bool         { return f.untagged }

func TestServePeer(t *testing.T) {
	q := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, true)
	body := func(items ...packetItem) string {
		b, err := json.Marshal(batchMsg{Packets: items})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	good := body(packetItem{Data: q, Orig: canonHash(q)})
	grant := tailcfg.PeerCapMap{peercap.MDNSRelay: nil}

	tests := []struct {
		name        string
		relayOn     bool
		auth        fakeAuth
		method      string
		body        string
		wantCode    int
		wantInjects int
	}{
		{"same-user", true, fakeAuth{id: 2, untagged: true}, "POST", good, http.StatusNoContent, 1},
		{"granted-by-acl", true, fakeAuth{id: 2, caps: grant}, "POST", good, http.StatusNoContent, 1},
		{"other-user-no-grant", true, fakeAuth{id: 2}, "POST", good, http.StatusForbidden, 0},
		{"unrelated-cap", true, fakeAuth{id: 2, caps: tailcfg.PeerCapMap{"tailscale.com/cap/other": nil}}, "POST", good, http.StatusForbidden, 0},
		{"relay-disabled", false, fakeAuth{id: 2, untagged: true}, "POST", good, http.StatusNotFound, 0},
		{"wrong-method", true, fakeAuth{id: 2, untagged: true}, "GET", "", http.StatusMethodNotAllowed, 0},
		{"bad-json", true, fakeAuth{id: 2, untagged: true}, "POST", "{", http.StatusBadRequest, 0},
		{"too-many-packets", true, fakeAuth{id: 2, untagged: true}, "POST",
			body(make([]packetItem, maxRequestPackets+1)...), http.StatusBadRequest, 0},
		{"too-big", true, fakeAuth{id: 2, untagged: true}, "POST",
			`{"packets":[{"data":"` + strings.Repeat("A", maxRequestBytes) + `"}]}`, http.StatusBadRequest, 0},
		{"junk-packet-accepted-but-dropped", true, fakeAuth{id: 2, untagged: true}, "POST",
			body(packetItem{Data: []byte("junk")}), http.StatusNoContent, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tn := newTnet(t)
			lan := tn.segment("lan")
			n := tn.node("A", lan, "192.168.1.5", "100.64.0.1")
			tn.start()

			e := &extension{logf: t.Logf}
			if tt.relayOn {
				e.r = n.r
			}
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tt.method, "/v0/mdns", strings.NewReader(tt.body))
			e.servePeer(tt.auth, rec, req)
			if rec.Code != tt.wantCode {
				t.Errorf("status = %d (%s); want %d", rec.Code, strings.TrimSpace(rec.Body.String()), tt.wantCode)
			}
			if got := len(lan.injected()); got != tt.wantInjects {
				t.Errorf("injected %d packets; want %d", got, tt.wantInjects)
			}
		})
	}
}

// TestSendBatchAgainstServePeer runs the real HTTP client against the real
// handler, as the two ends of the PeerAPI exchange.
func TestSendBatchAgainstServePeer(t *testing.T) {
	tn := newTnet(t)
	lan := tn.segment("lan")
	n := tn.node("B", lan, "192.168.2.5", "100.64.0.2")
	tn.start()
	e := &extension{logf: t.Logf, r: n.r}

	var auth fakeAuth = fakeAuth{id: 1, untagged: true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != peerAPIPath {
			http.NotFound(w, r)
			return
		}
		e.servePeer(auth, w, r)
	}))
	defer srv.Close()
	peer := peerInfo{ID: 2, Name: "B", Base: srv.URL}

	q := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, true)
	items := []packetItem{{Data: q, Orig: canonHash(q)}}
	if err := sendBatch(context.Background(), srv.Client(), peer, items); err != nil {
		t.Fatalf("sendBatch: %v", err)
	}
	if got := len(lan.injected()); got != 1 {
		t.Errorf("injected %d packets; want 1", got)
	}

	// Refusals are reported as such, so the sender backs off for a long time.
	auth = fakeAuth{id: 1}
	if err := sendBatch(context.Background(), srv.Client(), peer, items); !isRefused(err) {
		t.Errorf("forbidden: err = %v; want errPeerRefused", err)
	}
	e.r = nil
	auth = fakeAuth{id: 1, untagged: true}
	if err := sendBatch(context.Background(), srv.Client(), peer, items); !isRefused(err) {
		t.Errorf("relay off: err = %v; want errPeerRefused", err)
	}
	// An older node without the endpoint answers 404 too.
	nf := httptest.NewServer(http.NotFoundHandler())
	defer nf.Close()
	if err := sendBatch(context.Background(), nf.Client(), peerInfo{Base: nf.URL}, items); !isRefused(err) {
		t.Errorf("no endpoint: err = %v; want errPeerRefused", err)
	}
	// A server error is a transient failure, not a refusal.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer bad.Close()
	if err := sendBatch(context.Background(), bad.Client(), peerInfo{Base: bad.URL}, items); err == nil || isRefused(err) {
		t.Errorf("500: err = %v; want a transient error", err)
	}
	// An unreachable peer is a transient failure too.
	srv.Close()
	if err := sendBatch(context.Background(), srv.Client(), peer, items); err == nil || isRefused(err) {
		t.Errorf("closed server: err = %v; want a transient error", err)
	}
}

func isRefused(err error) bool {
	return err != nil && strings.Contains(err.Error(), errPeerRefused.Error())
}

func TestComputeSelf(t *testing.T) {
	ts4 := ip("100.64.0.7")
	ts6 := ip("fd7a:115c:a1e0::7")
	si := computeSelf(ts4, ts6)
	if si.ts4 != ts4 || si.ts6 != ts6 {
		t.Errorf("tailscale addrs = %v, %v", si.ts4, si.ts6)
	}
	for a := range si.local {
		if a.IsLoopback() || a.IsUnspecified() {
			t.Errorf("local contains %v", a)
		}
		if si.isOurTailscaleAddr(a) {
			t.Errorf("local contains a Tailscale address: %v", a)
		}
	}
}

// customCapName is a capability a tailnet owner might grant in an ACL where
// the control plane rejects the built-in one.
const customCapName peercap.Cap = "example.com/cap/mdns-relay"

func TestRelayCaps(t *testing.T) {
	builtin := []peercap.Cap{peercap.MDNSRelay}
	tests := []struct {
		name string
		env  string
		want []peercap.Cap
	}{
		{"unset", "", builtin},
		{"blank", " \t\n", builtin},
		{"custom", string(customCapName), []peercap.Cap{peercap.MDNSRelay, customCapName}},
		{"custom-trimmed", " " + string(customCapName) + "\n", []peercap.Cap{peercap.MDNSRelay, customCapName}},
		{"same-as-builtin", string(peercap.MDNSRelay), builtin},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_MDNS_RELAY_CAP", tt.env)
			if got := relayCaps(); !slices.Equal(got, tt.want) {
				t.Errorf("relayCaps() = %q; want %q", got, tt.want)
			}
		})
	}
}

// TestServePeerCustomCap checks, on the receiving side, that a capability
// named by TS_MDNS_RELAY_CAP authorizes a tagged peer, that the built-in one
// still does, that nothing else does, and that the named one does nothing
// on a node that was not told about it.
func TestServePeerCustomCap(t *testing.T) {
	q := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, true)
	b, err := json.Marshal(batchMsg{Packets: []packetItem{{Data: q, Orig: canonHash(q)}}})
	if err != nil {
		t.Fatal(err)
	}
	custom := tailcfg.PeerCapMap{customCapName: nil}
	builtin := tailcfg.PeerCapMap{peercap.MDNSRelay: nil}
	other := tailcfg.PeerCapMap{"example.com/cap/other": nil}

	tests := []struct {
		name     string
		env      string
		caps     tailcfg.PeerCapMap
		wantCode int
	}{
		{"custom-granted-and-configured", string(customCapName), custom, http.StatusNoContent},
		{"builtin-still-works-when-configured", string(customCapName), builtin, http.StatusNoContent},
		{"other-cap-when-configured", string(customCapName), other, http.StatusForbidden},
		{"no-caps-when-configured", string(customCapName), nil, http.StatusForbidden},
		{"custom-granted-but-not-configured", "", custom, http.StatusForbidden},
		{"builtin-when-not-configured", "", builtin, http.StatusNoContent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_MDNS_RELAY_CAP", tt.env)
			tn := newTnet(t)
			lan := tn.segment("lan")
			n := tn.node("A", lan, "192.168.1.5", "100.64.0.1")
			tn.start()
			e := &extension{logf: t.Logf, r: n.r}

			rec := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/v0/mdns", strings.NewReader(string(b)))
			e.servePeer(fakeAuth{id: 2, caps: tt.caps}, rec, req) // a tagged node: not untagged
			if rec.Code != tt.wantCode {
				t.Errorf("status = %d (%s); want %d", rec.Code, strings.TrimSpace(rec.Body.String()), tt.wantCode)
			}
			wantInjects := 0
			if tt.wantCode == http.StatusNoContent {
				wantInjects = 1
			}
			if got := len(lan.injected()); got != wantInjects {
				t.Errorf("injected %d packets; want %d", got, wantInjects)
			}
		})
	}
}

type fakeHost struct {
	ipnext.Host
	nb ipnext.NodeBackend
}

func (h fakeHost) NodeBackend() ipnext.NodeBackend { return h.nb }

// fakeNodeBackend is the part of [ipnext.NodeBackend] that computePeers uses.
type fakeNodeBackend struct {
	ipnext.NodeBackend
	self  tailcfg.NodeView
	peers []tailcfg.NodeView
	caps  map[tailcfg.NodeID]tailcfg.PeerCapMap // what each peer holds, by node
}

func (f fakeNodeBackend) Self() tailcfg.NodeView { return f.self }
func (f fakeNodeBackend) AppendMatchingPeers(base []tailcfg.NodeView, pred func(tailcfg.NodeView) bool) []tailcfg.NodeView {
	for _, p := range f.peers {
		if pred(p) {
			base = append(base, p)
		}
	}
	return base
}
func (f fakeNodeBackend) PeerHasCap(p tailcfg.NodeView, c peercap.Cap) bool {
	return f.caps[p.ID()].HasCapability(c)
}
func (f fakeNodeBackend) PeerAPIBase(p tailcfg.NodeView) string {
	return "http://peer" + strconv.Itoa(int(p.ID()))
}

// TestComputePeersEndpoints checks that what a peer says about where it can be
// reached reaches the relay, with an IPv4 address that came as an IPv6 one
// given back its own form, so that it can be compared with the networks of our
// interfaces (see mayBeOnOurLAN).
func TestComputePeersEndpoints(t *testing.T) {
	self := (&tailcfg.Node{ID: 1, User: 1, Hostinfo: (&tailcfg.Hostinfo{OS: "linux"}).View()}).View()
	peer := (&tailcfg.Node{
		ID: 2, User: 1, Hostinfo: (&tailcfg.Hostinfo{OS: "linux"}).View(),
		Addresses: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")},
		Endpoints: []netip.AddrPort{
			netip.MustParseAddrPort("192.168.1.85:41641"),
			netip.MustParseAddrPort("[2001:db8::85]:41641"),
			netip.MustParseAddrPort("[::ffff:10.0.0.7]:41641"),
		},
	}).View()
	noEndpoints := (&tailcfg.Node{ID: 3, User: 1, Hostinfo: (&tailcfg.Hostinfo{OS: "linux"}).View()}).View()
	e := &extension{logf: t.Logf, host: fakeHost{nb: fakeNodeBackend{self: self, peers: []tailcfg.NodeView{peer, noEndpoints}}}}
	got := map[tailcfg.NodeID][]netip.Addr{}
	for _, p := range e.computePeers() {
		got[p.ID] = p.Endpoints
	}
	want := []netip.Addr{netip.MustParseAddr("192.168.1.85"), netip.MustParseAddr("2001:db8::85"), netip.MustParseAddr("10.0.0.7")}
	if !slices.Equal(got[2], want) {
		t.Errorf("endpoints of the peer = %v; want %v", got[2], want)
	}
	if eps, ok := got[3]; !ok || len(eps) != 0 {
		t.Errorf("endpoints of a peer that has none = %v (listed: %v); want none, and listed", eps, ok)
	}
}

// TestComputePeersCustomCap checks, on the sending side, which peers a tagged
// node relays to when the ACL grants a capability of the tailnet's own name.
func TestComputePeersCustomCap(t *testing.T) {
	node := func(id tailcfg.NodeID, user tailcfg.UserID, os string, tags ...string) tailcfg.NodeView {
		return (&tailcfg.Node{ID: id, User: user, Tags: tags, Hostinfo: (&tailcfg.Hostinfo{OS: os}).View()}).View()
	}
	self := node(1, 1, "linux", "tag:a")
	peers := []tailcfg.NodeView{
		node(10, 1, "linux", "tag:b"),   // granted the built-in name
		node(11, 1, "linux", "tag:b"),   // granted the custom name
		node(12, 1, "linux", "tag:b"),   // granted nothing
		node(13, 1, "linux", "tag:b"),   // granted something unrelated
		node(14, 1, "iOS", "tag:b"),     // granted the custom name, but can't take part
		node(15, 2, "linux"),            // another user, untagged, granted the custom name
		node(16, 1, "linux"),            // the same user, untagged, granted nothing: not a shortcut, as self is tagged
		node(17, 1, "linux", "tag:b"),   // granted both
		node(18, 1, "android", "tag:b"), // granted the built-in name, but can't take part
	}
	caps := map[tailcfg.NodeID]tailcfg.PeerCapMap{
		10: {peercap.MDNSRelay: nil},
		11: {customCapName: nil},
		13: {"example.com/cap/other": nil},
		14: {customCapName: nil},
		15: {customCapName: nil},
		17: {peercap.MDNSRelay: nil, customCapName: nil},
		18: {peercap.MDNSRelay: nil},
	}
	tests := []struct {
		name string
		env  string
		want []tailcfg.NodeID
	}{
		{"not-configured", "", []tailcfg.NodeID{10, 17}},
		{"configured", string(customCapName), []tailcfg.NodeID{10, 11, 15, 17}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			envknob.SetenvForTest(t, "TS_MDNS_RELAY_CAP", tt.env)
			e := &extension{logf: t.Logf, host: fakeHost{nb: fakeNodeBackend{self: self, peers: peers, caps: caps}}}
			var got []tailcfg.NodeID
			for _, p := range e.computePeers() {
				got = append(got, p.ID)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("relays to %v; want %v", got, tt.want)
			}
		})
	}

	// An untagged node still relays to the same user's untagged nodes with
	// no grant at all, whatever the variable says.
	t.Run("same-user-shortcut-unaffected", func(t *testing.T) {
		envknob.SetenvForTest(t, "TS_MDNS_RELAY_CAP", string(customCapName))
		me := node(1, 1, "linux")
		e := &extension{logf: t.Logf, host: fakeHost{nb: fakeNodeBackend{self: me, peers: []tailcfg.NodeView{
			node(20, 1, "linux"), node(21, 2, "linux"), node(22, 1, "linux", "tag:b"),
		}}}}
		var got []tailcfg.NodeID
		for _, p := range e.computePeers() {
			got = append(got, p.ID)
		}
		if want := []tailcfg.NodeID{20}; !slices.Equal(got, want) {
			t.Errorf("relays to %v; want %v", got, want)
		}
	})
}
