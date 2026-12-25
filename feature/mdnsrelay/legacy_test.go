// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func lname(s string) dnsmessage.Name { return dnsmessage.MustNewName(s) }

func rrHdr(name string, typ dnsmessage.Type, ttl uint32, flush bool) dnsmessage.ResourceHeader {
	class := dnsmessage.ClassINET
	if flush {
		class |= cacheFlushBit
	}
	return dnsmessage.ResourceHeader{Name: lname(name), Type: typ, Class: class, TTL: ttl}
}

// serviceResponse is what a printer announces for _ipp._tcp: the PTR that
// answers the browse, and the SRV, TXT and address that go with it.
func serviceResponse(t testing.TB, extra ...dnsmessage.Resource) []byte {
	t.Helper()
	inst := "Office Printer._ipp._tcp.local."
	m := dnsmessage.Message{
		Header: dnsmessage.Header{Response: true, Authoritative: true},
		Answers: []dnsmessage.Resource{{
			Header: rrHdr("_ipp._tcp.local.", dnsmessage.TypePTR, 4500, false),
			Body:   &dnsmessage.PTRResource{PTR: lname(inst)},
		}},
		Additionals: []dnsmessage.Resource{
			{Header: rrHdr(inst, dnsmessage.TypeSRV, 120, true), Body: &dnsmessage.SRVResource{Port: 631, Target: lname("printer.local.")}},
			{Header: rrHdr(inst, dnsmessage.TypeTXT, 4500, true), Body: &dnsmessage.TXTResource{TXT: []string{"rp=ipp/print", "ty=Office"}}},
			{Header: rrHdr("printer.local.", dnsmessage.TypeA, 120, true), Body: &dnsmessage.AResource{A: [4]byte{192, 168, 1, 77}}},
			// A type we can't copy safely: its data may hold compressed names.
			{Header: rrHdr(inst, 47, 120, true), Body: &dnsmessage.UnknownResource{Type: 47, Data: []byte{0, 0, 1, 0x40}}},
		},
	}
	m.Additionals = append(m.Additionals, extra...)
	out, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func browseQuestion(typ dnsmessage.Type) []dnsmessage.Question {
	return []dnsmessage.Question{{Name: lname("_ipp._tcp.local."), Type: typ, Class: dnsmessage.ClassINET}}
}

func TestBuildLegacyReply(t *testing.T) {
	qs := browseQuestion(dnsmessage.TypePTR)
	out, ok := buildLegacyReply(0xbeef, qs, serviceResponse(t))
	if !ok {
		t.Fatal("no reply")
	}
	var m dnsmessage.Message
	if err := m.Unpack(out); err != nil {
		t.Fatal(err)
	}
	h := m.Header
	if h.ID != 0xbeef || !h.Response || !h.Authoritative || h.Truncated || h.RCode != 0 {
		t.Errorf("header = %+v; want the asker's ID and an authoritative response", h)
	}
	if len(m.Questions) != 1 || m.Questions[0] != qs[0] {
		t.Errorf("questions = %v; want the question repeated", m.Questions)
	}
	if len(m.Answers) != 1 || m.Answers[0].Header.Type != dnsmessage.TypePTR {
		t.Fatalf("answers = %v; want the PTR", m.Answers)
	}
	var types []dnsmessage.Type
	for _, r := range append(m.Answers, m.Additionals...) {
		if r.Header.Class&cacheFlushBit != 0 {
			t.Errorf("%v record has the cache-flush bit set", r.Header.Type)
		}
		if r.Header.TTL > legacyMaxTTL {
			t.Errorf("%v record TTL = %d; want at most %d", r.Header.Type, r.Header.TTL, legacyMaxTTL)
		}
		types = append(types, r.Header.Type)
	}
	want := []dnsmessage.Type{dnsmessage.TypePTR, dnsmessage.TypeSRV, dnsmessage.TypeTXT, dnsmessage.TypeA}
	if len(types) != len(want) {
		t.Fatalf("record types = %v; want %v (and not the NSEC)", types, want)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("record types = %v; want %v", types, want)
		}
	}
	if a, _ := m.Additionals[2].Body.(*dnsmessage.AResource); a == nil || netip.AddrFrom4(a.A) != ip("192.168.1.77") {
		t.Errorf("address record = %v", m.Additionals[2].Body)
	}
}

func TestBuildLegacyReplyMatching(t *testing.T) {
	resp := serviceResponse(t)
	for _, tc := range []struct {
		name string
		qs   []dnsmessage.Question
		want bool
	}{
		{"ptr", browseQuestion(dnsmessage.TypePTR), true},
		{"any", browseQuestion(dnsmessage.TypeALL), true},
		{"other type", browseQuestion(dnsmessage.TypeA), false},
		{"other name", []dnsmessage.Question{{Name: lname("_smb._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}}, false},
		{"case insensitive", []dnsmessage.Question{{Name: lname("_IPP._TCP.Local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}}, true},
		{"QU bit in question", []dnsmessage.Question{{Name: lname("_ipp._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET | cacheFlushBit}}, true},
		{"class ANY", []dnsmessage.Question{{Name: lname("_ipp._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassANY}}, true},
		{"class CH", []dnsmessage.Question{{Name: lname("_ipp._tcp.local."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassCHAOS}}, false},
		{"second question matches", append(browseQuestion(dnsmessage.TypeA), browseQuestion(dnsmessage.TypePTR)...), true},
		// An answer is what answers; an additional record does not.
		{"only in additionals", []dnsmessage.Question{{Name: lname("printer.local."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := buildLegacyReply(1, tc.qs, resp); ok != tc.want {
				t.Errorf("reply made = %v; want %v", ok, tc.want)
			}
		})
	}
	if _, ok := buildLegacyReply(1, browseQuestion(dnsmessage.TypePTR), buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, false)); ok {
		t.Error("made a reply from a query")
	}
	if _, ok := buildLegacyReply(1, browseQuestion(dnsmessage.TypePTR), []byte("junk")); ok {
		t.Error("made a reply from junk")
	}
}

func TestBuildLegacyReplyFits(t *testing.T) {
	// Many instances: the reply has to fit the classic size, and say if it
	// had to leave something out.
	var m dnsmessage.Message
	m.Header = dnsmessage.Header{Response: true, Authoritative: true}
	for i := range 40 {
		inst := strings.Repeat("x", 20) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "._ipp._tcp.local."
		m.Answers = append(m.Answers, dnsmessage.Resource{
			Header: rrHdr("_ipp._tcp.local.", dnsmessage.TypePTR, 4500, false),
			Body:   &dnsmessage.PTRResource{PTR: lname(inst)},
		})
	}
	resp, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	out, ok := buildLegacyReply(7, browseQuestion(dnsmessage.TypePTR), resp)
	if !ok {
		t.Fatal("no reply")
	}
	if len(out) > legacyMaxSize {
		t.Errorf("reply is %d bytes; want at most %d", len(out), legacyMaxSize)
	}
	var got dnsmessage.Message
	if err := got.Unpack(out); err != nil {
		t.Fatal(err)
	}
	if !got.Header.Truncated || len(got.Answers) == 0 || len(got.Answers) >= 40 {
		t.Errorf("truncated = %v with %d answers; want some, marked truncated", got.Header.Truncated, len(got.Answers))
	}
}

func TestParseLegacyQuery(t *testing.T) {
	q := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, false)
	q[0], q[1] = 0x12, 0x34
	id, qs, ok := parseLegacyQuery(q)
	if !ok || id != 0x1234 || len(qs) != 1 || qs[0].Name.String() != "_ipp._tcp.local." {
		t.Errorf("parseLegacyQuery = %#x, %v, %v", id, qs, ok)
	}
	if _, _, ok := parseLegacyQuery(serviceResponse(t)); ok {
		t.Error("accepted a response")
	}
	if _, _, ok := parseLegacyQuery([]byte("junk")); ok {
		t.Error("accepted junk")
	}
	empty := append([]byte(nil), q[:dnsHeaderLen]...)
	empty[4], empty[5] = 0, 0
	if _, _, ok := parseLegacyQuery(empty); ok {
		t.Error("accepted a query without questions")
	}
	bad := append([]byte(nil), q...)
	bad[2] |= 4 << 3
	if _, _, ok := parseLegacyQuery(bad); ok {
		t.Error("accepted a non-standard opcode")
	}
}
