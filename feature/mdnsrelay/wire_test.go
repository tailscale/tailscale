// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"bytes"
	"math/rand"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func mustName(t testing.TB, s string) dnsmessage.Name {
	t.Helper()
	n, err := dnsmessage.NewName(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// buildQuery returns an mDNS query for name with the QU bit set per qu.
func buildQuery(t testing.TB, name string, typ dnsmessage.Type, qu bool) []byte {
	t.Helper()
	class := dnsmessage.ClassINET
	if qu {
		class |= 1 << 15
	}
	m := dnsmessage.Message{
		Questions: []dnsmessage.Question{{Name: mustName(t, name), Type: typ, Class: class}},
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// buildResponse returns an mDNS response with a PTR record, an SRV record
// pointing at host, and an A or AAAA record for each of addrs.
func buildResponse(t testing.TB, host string, addrs ...netip.Addr) []byte {
	t.Helper()
	hdr := func(name string, typ dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{
			Name:  mustName(t, name),
			Type:  typ,
			Class: dnsmessage.ClassINET | 1<<15, // cache flush
			TTL:   120,
		}
	}
	m := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true, Authoritative: true},
		Answers: []dnsmessage.Resource{
			{
				Header: hdr("_ipp._tcp.local.", dnsmessage.TypePTR),
				Body:   &dnsmessage.PTRResource{PTR: mustName(t, "Printer._ipp._tcp.local.")},
			},
			{
				Header: hdr("Printer._ipp._tcp.local.", dnsmessage.TypeSRV),
				Body:   &dnsmessage.SRVResource{Port: 631, Target: mustName(t, host)},
			},
		},
	}
	for _, a := range addrs {
		var body dnsmessage.ResourceBody
		var typ dnsmessage.Type
		if a.Is4() {
			typ, body = dnsmessage.TypeA, &dnsmessage.AResource{A: a.As4()}
		} else {
			typ, body = dnsmessage.TypeAAAA, &dnsmessage.AAAAResource{AAAA: a.As16()}
		}
		m.Additionals = append(m.Additionals, dnsmessage.Resource{Header: hdr(host, typ), Body: body})
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// addrsOf returns the A and AAAA addresses in pkt, in order, as parsed by an
// independent implementation.
func addrsOf(t testing.TB, pkt []byte) []netip.Addr {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(pkt); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	var ret []netip.Addr
	for _, rs := range [][]dnsmessage.Resource{m.Answers, m.Authorities, m.Additionals} {
		for _, r := range rs {
			switch b := r.Body.(type) {
			case *dnsmessage.AResource:
				ret = append(ret, netip.AddrFrom4(b.A))
			case *dnsmessage.AAAAResource:
				ret = append(ret, netip.AddrFrom16(b.AAAA))
			}
		}
	}
	return ret
}

func questionClasses(t testing.TB, pkt []byte) []dnsmessage.Class {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(pkt); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	var ret []dnsmessage.Class
	for _, q := range m.Questions {
		ret = append(ret, q.Class)
	}
	return ret
}

func TestClearUnicastBit(t *testing.T) {
	const qu = dnsmessage.ClassINET | 1<<15

	// Several questions, some with names that exercise compression.
	m := dnsmessage.Message{Questions: []dnsmessage.Question{
		{Name: mustName(t, "_ipp._tcp.local."), Type: dnsmessage.TypePTR, Class: qu},
		{Name: mustName(t, "_ipp._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET},
		{Name: mustName(t, "printer.local."), Type: dnsmessage.TypeA, Class: qu},
	}}
	pkt, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	changed, err := clearUnicastBit(pkt)
	if err != nil || !changed {
		t.Fatalf("clearUnicastBit = %v, %v; want true, nil", changed, err)
	}
	for i, c := range questionClasses(t, pkt) {
		if c != dnsmessage.ClassINET {
			t.Errorf("question %d class = %#x; want %#x", i, c, dnsmessage.ClassINET)
		}
	}
	// Doing it again is a no-op.
	if changed, err := clearUnicastBit(pkt); err != nil || changed {
		t.Errorf("second clearUnicastBit = %v, %v; want false, nil", changed, err)
	}

	// Responses are unaffected, including their cache-flush bits.
	resp := buildResponse(t, "host.local.", netip.MustParseAddr("192.168.1.5"))
	orig := bytes.Clone(resp)
	if changed, err := clearUnicastBit(resp); err != nil || changed {
		t.Errorf("clearUnicastBit(response) = %v, %v; want false, nil", changed, err)
	}
	if !bytes.Equal(resp, orig) {
		t.Error("response was modified")
	}
}

func TestRewriteAddrs(t *testing.T) {
	var (
		lan4   = netip.MustParseAddr("192.168.1.5")
		other4 = netip.MustParseAddr("192.168.1.99") // some other LAN host
		lan6   = netip.MustParseAddr("fe80::1234")
		ts4    = netip.MustParseAddr("100.64.0.7")
		ts6    = netip.MustParseAddr("fd7a:115c:a1e0::7")
	)
	self := &selfInfo{
		local: map[netip.Addr]bool{lan4: true, lan6: true},
		ts4:   ts4, ts6: ts6,
	}
	pkt := buildResponse(t, "host.local.", lan4, other4, lan6)
	n, err := rewriteAddrs(pkt, self.rewrite)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("rewrote %d records; want 2", n)
	}
	got := addrsOf(t, pkt)
	want := []netip.Addr{ts4, other4, ts6}
	if len(got) != len(want) {
		t.Fatalf("got %v; want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("addr %d = %v; want %v", i, got[i], want[i])
		}
	}

	// The rest of the message must survive untouched.
	var m dnsmessage.Message
	if err := m.Unpack(pkt); err != nil {
		t.Fatal(err)
	}
	if len(m.Answers) != 2 || len(m.Additionals) != 3 {
		t.Errorf("record counts changed: %d answers, %d additionals", len(m.Answers), len(m.Additionals))
	}
	if srv := m.Answers[1].Body.(*dnsmessage.SRVResource); srv.Port != 631 {
		t.Errorf("SRV port = %d; want 631", srv.Port)
	}

	// A node without a Tailscale address of a family can't rewrite it.
	self4only := &selfInfo{local: self.local, ts4: ts4}
	pkt = buildResponse(t, "host.local.", lan4, lan6)
	if n, _ := rewriteAddrs(pkt, self4only.rewrite); n != 1 {
		t.Errorf("rewrote %d records without a Tailscale IPv6 address; want 1", n)
	}

	// A nil selfInfo rewrites nothing.
	var nilSelf *selfInfo
	pkt = buildResponse(t, "host.local.", lan4)
	if n, _ := rewriteAddrs(pkt, nilSelf.rewrite); n != 0 {
		t.Errorf("rewrote %d records with nil selfInfo; want 0", n)
	}
}

func TestContainsAddr(t *testing.T) {
	ts4 := netip.MustParseAddr("100.64.0.7")
	self := &selfInfo{ts4: ts4}
	if ok, err := containsAddr(buildResponse(t, "h.local.", netip.MustParseAddr("192.168.1.2")), self.isOurTailscaleAddr); err != nil || ok {
		t.Errorf("without our address: %v, %v; want false, nil", ok, err)
	}
	if ok, err := containsAddr(buildResponse(t, "h.local.", netip.MustParseAddr("192.168.1.2"), ts4), self.isOurTailscaleAddr); err != nil || !ok {
		t.Errorf("with our address: %v, %v; want true, nil", ok, err)
	}
	var nilSelf *selfInfo
	if ok, _ := containsAddr(buildResponse(t, "h.local.", ts4), nilSelf.isOurTailscaleAddr); ok {
		t.Error("nil selfInfo claims an address")
	}
}

func TestValidMDNS(t *testing.T) {
	q := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, false)
	if !validMDNS(q) {
		t.Error("valid query rejected")
	}
	if validMDNS(q[:5]) {
		t.Error("short packet accepted")
	}
	if validMDNS(nil) {
		t.Error("nil packet accepted")
	}

	// Opcode 1 (inverse query) and 2 (status), and a non-zero rcode.
	for _, tc := range []struct {
		name   string
		mutate func(p []byte)
	}{
		{"opcode", func(p []byte) { p[2] |= 1 << 3 }},
		{"rcode", func(p []byte) { p[3] |= 3 }},
	} {
		p := bytes.Clone(q)
		tc.mutate(p)
		if validMDNS(p) {
			t.Errorf("%s: invalid packet accepted", tc.name)
		}
	}

	if validMDNS(make([]byte, maxPacket+1)) {
		t.Error("oversized packet accepted")
	}
	if !validMDNS(append(bytes.Clone(q), make([]byte, maxPacket-len(q))...)) {
		t.Error("maximum size packet rejected")
	}
}

func TestCanonHash(t *testing.T) {
	withQU := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, true)
	noQU := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, false)
	if bytes.Equal(withQU, noQU) {
		t.Fatal("test setup: packets are equal")
	}
	if canonHash(withQU) != canonHash(noQU) {
		t.Error("canonHash differs only by the QU bit")
	}
	if hashPacket(withQU) == hashPacket(noQU) {
		t.Error("hashPacket ignores the QU bit; test is not discriminating")
	}
	other := buildQuery(t, "_airplay._tcp.local.", dnsmessage.TypePTR, true)
	if canonHash(other) == canonHash(withQU) {
		t.Error("different queries share a hash")
	}
	// canonHash must not modify its argument.
	if !bytes.Equal(withQU, buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, true)) {
		t.Error("canonHash modified its input")
	}
}

// TestMalformed checks that truncated and corrupted packets produce errors,
// never panics or out-of-range writes.
func TestMalformed(t *testing.T) {
	base := [][]byte{
		buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, true),
		buildResponse(t, "host.local.", netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("fe80::1")),
	}
	self := &selfInfo{
		local: map[netip.Addr]bool{netip.MustParseAddr("192.168.1.5"): true},
		ts4:   netip.MustParseAddr("100.64.0.1"),
	}
	exercise := func(p []byte) {
		q := bytes.Clone(p)
		clearUnicastBit(q)
		rewriteAddrs(q, self.rewrite)
		containsAddr(q, self.isOurTailscaleAddr)
		canonHash(q)
		validMDNS(q)
	}
	for _, b := range base {
		for i := 0; i <= len(b); i++ {
			exercise(b[:i]) // every truncation
		}
	}
	rng := rand.New(rand.NewSource(1))
	for range 20000 {
		b := bytes.Clone(base[rng.Intn(len(base))])
		for range 1 + rng.Intn(4) {
			b[rng.Intn(len(b))] = byte(rng.Intn(256))
		}
		exercise(b[:rng.Intn(len(b)+1)])
	}

	// Truncation must be reported as an error where records are missing.
	r := base[1]
	if err := walk(r[:len(r)-3], nil, nil); err == nil {
		t.Error("walk accepted a truncated record")
	}
	// A pointer loop must not hang skipName: a compression pointer ends the
	// name, so it is not followed at all.
	loop := append(bytes.Clone(base[0][:dnsHeaderLen]), 0xC0, dnsHeaderLen, 0, 12, 0, 1)
	loop[5] = 1 // one question
	if err := walk(loop, nil, nil); err != nil {
		t.Errorf("walk on pointer name: %v", err)
	}
}

func FuzzWalk(f *testing.F) {
	f.Add(buildQuery(f, "_ipp._tcp.local.", dnsmessage.TypePTR, true))
	f.Add(buildResponse(f, "host.local.", netip.MustParseAddr("192.168.1.5")))
	self := &selfInfo{
		local: map[netip.Addr]bool{netip.MustParseAddr("192.168.1.5"): true},
		ts4:   netip.MustParseAddr("100.64.0.1"),
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		q := bytes.Clone(b)
		clearUnicastBit(q)
		rewriteAddrs(q, self.rewrite)
		containsAddr(q, self.isOurTailscaleAddr)
		if len(q) != len(b) {
			t.Fatal("length changed")
		}
	})
}
