// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// legacyQuery is a query as a resolver that isn't a full mDNS implementation
// sends it: with an ID, from an ephemeral port.
func legacyQuery(t testing.TB, id uint16, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	q := buildQuery(t, name, typ, false)
	binary.BigEndian.PutUint16(q, id)
	return q
}

func unpack(t testing.TB, pkt []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(pkt); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	return m
}

// TestRelayLegacyQuery is the whole path of a legacy unicast query: a resolver
// on LAN 1 asks, the question is repeated on LAN 2 as a multicast query,
// a device there answers, and the resolver gets the unicast answer it was
// waiting for.
func TestRelayLegacyQuery(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	b := tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	asker := ap("192.168.1.50:49152")
	lan1.say(asker, legacyQuery(t, 0x4242, "_ipp._tcp.local.", dnsmessage.TypePTR))
	tn.settle()

	inj := lan2.injected()
	if len(inj) != 1 {
		t.Fatalf("lan2 saw %d injected packets; want the question, once", len(inj))
	}
	if inj[0].src != ap(b.hostPort()) {
		t.Errorf("question injected from %v; want the mDNS port, %v", inj[0].src, b.hostPort())
	}
	if m := unpack(t, inj[0].data); m.Header.ID != 0 || m.Header.Response || len(m.Questions) != 1 {
		t.Errorf("injected %+v; want an ordinary multicast query, ID 0", m.Header)
	}
	if n := len(lan1.unicasts()); n != 0 {
		t.Fatalf("answered before there was an answer: %d replies", n)
	}

	// A device on LAN 2 answers, with its own address and a neighbor's.
	lan2.say(ap(b.hostPort()), buildResponse(t, "b.local.", ip("192.168.2.5"), ip("192.168.2.77")))
	tn.settle()

	got := lan1.unicasts()
	if len(got) != 1 {
		t.Fatalf("asker got %d unicast replies; want 1", len(got))
	}
	if got[0].dst != asker || got[0].src != ap(a.hostPort()) {
		t.Errorf("reply %v -> %v; want %v -> %v (from the mDNS port, to the asker)", got[0].src, got[0].dst, a.hostPort(), asker)
	}
	m := unpack(t, got[0].data)
	if m.Header.ID != 0x4242 || !m.Header.Response {
		t.Errorf("reply header = %+v; want a response with the asker's ID", m.Header)
	}
	if len(m.Questions) != 1 || m.Questions[0].Name.String() != "_ipp._tcp.local." {
		t.Errorf("reply questions = %v; want the question repeated", m.Questions)
	}
	if len(m.Answers) == 0 || m.Answers[0].Header.Type != dnsmessage.TypePTR {
		t.Errorf("reply answers = %v; want the PTR", m.Answers)
	}
	var addrs []netip.Addr
	for _, r := range append(m.Answers, m.Additionals...) {
		if r.Header.TTL > legacyMaxTTL || r.Header.Class&cacheFlushBit != 0 {
			t.Errorf("record %v: TTL %d, class %#x; want a legacy-format record", r.Header.Type, r.Header.TTL, r.Header.Class)
		}
		if x, ok := r.Body.(*dnsmessage.AResource); ok {
			addrs = append(addrs, netip.AddrFrom4(x.A))
		}
	}
	if len(addrs) != 2 || addrs[0] != ip("100.64.0.2") || addrs[1] != ip("192.168.2.77") {
		t.Errorf("reply addresses = %v; want B's own address rewritten and the neighbor's kept", addrs)
	}
	// The answer is also announced on the LAN, as before.
	if n := len(lan1.injected()); n != 1 {
		t.Errorf("lan1 saw %d injected packets; want the multicast copy of the response", n)
	}
	if got := a.stat("legacy_replies"); got != 1 {
		t.Errorf("legacy_replies = %d; want 1", got)
	}
}

func TestRelayLegacyQueryLimits(t *testing.T) {
	setup := func(t *testing.T) (tn *tnet, lan1, lan2 *segment, a *tnode) {
		tn = newTnet(t)
		lan1, lan2 = tn.segment("lan1"), tn.segment("lan2")
		a = tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
		tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
		tn.mesh()
		tn.start()
		return
	}
	answer := func(tn *tnet, lan2 *segment) {
		lan2.say(ap("192.168.2.5:5353"), buildResponse(t, "b.local.", ip("192.168.2.5")))
		tn.settle()
	}

	t.Run("unrelated-answer", func(t *testing.T) {
		tn, lan1, lan2, a := setup(t)
		lan1.say(ap("192.168.1.50:49152"), legacyQuery(t, 1, "_smb._tcp.local.", dnsmessage.TypePTR))
		tn.settle()
		answer(tn, lan2) // about _ipp, not _smb
		if n := len(lan1.unicasts()); n != 0 {
			t.Errorf("%d replies to a question the response doesn't answer", n)
		}
		if a.stat("legacy_replies") != 0 {
			t.Error("counted a reply")
		}
	})

	t.Run("expired", func(t *testing.T) {
		tn, lan1, lan2, _ := setup(t)
		lan1.say(ap("192.168.1.50:49152"), legacyQuery(t, 1, "_ipp._tcp.local.", dnsmessage.TypePTR))
		tn.settle()
		tn.clk.Advance(legacyTTL + time.Second)
		answer(tn, lan2)
		if n := len(lan1.unicasts()); n != 0 {
			t.Errorf("%d replies after the asker gave up", n)
		}
	})

	t.Run("retry-is-one-query", func(t *testing.T) {
		tn, lan1, lan2, _ := setup(t)
		for range 3 {
			lan1.say(ap("192.168.1.50:49152"), legacyQuery(t, 7, "_ipp._tcp.local.", dnsmessage.TypePTR))
			tn.clk.Advance(2500 * time.Millisecond) // past the dedup windows
			tn.settle()
		}
		answer(tn, lan2)
		if n := len(lan1.unicasts()); n != 1 {
			t.Errorf("%d replies to a retried query; want 1", n)
		}
	})

	t.Run("per-asker-cap", func(t *testing.T) {
		tn, lan1, _, a := setup(t)
		for id := uint16(1); id <= maxLegacyPerSource+3; id++ {
			lan1.say(ap("192.168.1.50:49152"), legacyQuery(t, id, "_ipp._tcp.local.", dnsmessage.TypePTR))
		}
		tn.settle()
		// Other questions of other IDs from the same host are the point: a
		// host can't make us remember an unbounded number of them.
		if got := a.stat("legacy_dropped"); got != 3 {
			t.Errorf("legacy_dropped = %d; want 3", got)
		}
	})

	t.Run("reply-cap", func(t *testing.T) {
		tn, lan1, lan2, _ := setup(t)
		lan1.say(ap("192.168.1.50:49152"), legacyQuery(t, 1, "_ipp._tcp.local.", dnsmessage.TypePTR))
		tn.settle()
		for i := range 2 * maxLegacyReplies {
			// Distinct responses, or the relay drops them as duplicates.
			lan2.say(ap("192.168.2.5:5353"), buildResponse(t, "b.local.", ip("192.168.2.5"), ip(fmt.Sprintf("192.168.2.%d", 100+i))))
			tn.clk.Advance(10 * time.Millisecond)
			tn.settle()
		}
		if n := len(lan1.unicasts()); n != maxLegacyReplies {
			t.Errorf("%d replies to one query; want %d", n, maxLegacyReplies)
		}
	})

	t.Run("asker-off-the-lan", func(t *testing.T) {
		tn, lan1, lan2, a := setup(t)
		// A spoofed source must not make us send to somewhere else.
		lan1.say(ap("10.9.9.9:49152"), legacyQuery(t, 1, "_ipp._tcp.local.", dnsmessage.TypePTR))
		tn.settle()
		answer(tn, lan2)
		if n := len(lan1.unicasts()); n != 0 {
			t.Errorf("%d replies sent to a host that is not on the LAN", n)
		}
		if a.stat("legacy_errors") != 1 {
			t.Errorf("legacy_errors = %d; want 1", a.stat("legacy_errors"))
		}
	})

	t.Run("asker-has-our-tailscale-address", func(t *testing.T) {
		tn, lan1, lan2, _ := setup(t)
		// A datagram that carries our own Tailscale address is one of ours that
		// came back: neither forwarded nor answered.
		lan1.say(netip.AddrPortFrom(ip("100.64.0.1"), 49152), legacyQuery(t, 1, "_ipp._tcp.local.", dnsmessage.TypePTR))
		tn.settle()
		if n := len(lan2.injected()); n != 0 {
			t.Errorf("forwarded %d packets for a query from our own address", n)
		}
		answer(tn, lan2)
		if n := len(lan1.unicasts()); n != 0 {
			t.Errorf("%d replies to our own address", n)
		}
	})
}

// TestRelayLegacyQueryNoLoop checks that the question a legacy query turns into
// doesn't come back: with two relays on LAN 2, each hears the other's
// injection and must not forward it again.
func TestRelayLegacyQueryNoLoop(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.node("C", lan2, "192.168.2.6", "100.64.0.3")
	tn.mesh()
	tn.start()

	lan1.say(ap("192.168.1.50:49152"), legacyQuery(t, 0x1111, "_ipp._tcp.local.", dnsmessage.TypePTR))
	tn.settle()
	// Of the two relays on LAN 2, the one that hears the other's copy before
	// it has heard of the legacy query forwards it back, and it is repeated
	// once on the asker's LAN. That is the most there is, and nothing repeats
	// it: see onLANPacket.
	if n := len(lan1.injected()); n > 1 {
		t.Errorf("lan1 saw %d injected packets; the question must come back at most once", n)
	}
	if n := len(lan2.injected()); n < 1 || n > 2 {
		t.Errorf("lan2 saw %d injected copies; want 1 or 2", n)
	}
}

// TestRelayLegacyQueryAskedAgain: a resolver that asks while another has just
// been answered, or that asks again in a way that looks like a duplicate, must
// still get its answer. A legacy asker isn't listening for multicast, so the
// duplicate-suppression that is right for the multicast copies is not right
// for it.
func TestRelayLegacyQueryAskedAgain(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	const question = "_ipp._tcp.local."
	device := ap("192.168.2.77:5353")
	resp := buildResponse(t, "dev.local.", ip("192.168.2.77"))
	first, second := ap("192.168.1.50:49152"), ap("192.168.1.51:49153")

	lan1.say(first, legacyQuery(t, 1, question, dnsmessage.TypePTR))
	tn.settle()
	lan2.say(device, resp)
	tn.settle()
	if n := len(lan1.unicasts()); n != 1 {
		t.Fatalf("the first asker got %d replies; want 1", n)
	}

	// Well inside every dedup window.
	tn.clk.Advance(500 * time.Millisecond)
	lan1.say(second, legacyQuery(t, 2, question, dnsmessage.TypePTR))
	tn.settle()
	if n := len(lan2.injected()); n != 2 {
		t.Fatalf("lan2 saw %d injected questions; want the second asker's too", n)
	}

	// The same answer again, byte for byte, as a device gives it.
	lan2.say(device, resp)
	tn.settle()
	got := lan1.unicasts()
	if len(got) != 2 {
		t.Fatalf("the askers got %d replies in all; want 2", len(got))
	}
	if got[1].dst != second {
		t.Errorf("second reply went to %v; want %v", got[1].dst, second)
	}
	if m := unpack(t, got[1].data); m.Header.ID != 2 {
		t.Errorf("second reply has ID %d; want the second asker's, 2", m.Header.ID)
	}
	// The multicast copy of the repeated answer is still suppressed.
	if n := len(lan1.injected()); n != 1 {
		t.Errorf("lan1 saw %d injected copies of the answer; want 1", n)
	}
}

// TestRelayLegacyQueryAfterIdenticalMulticast: an identical question that
// someone else multicast a moment ago on either LAN is no reason to forget a
// legacy asker.
func TestRelayLegacyQueryAfterIdenticalMulticast(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	const question = "_ipp._tcp.local."
	// A device on LAN 2 asks, and the question is repeated on LAN 1.
	lan2.say(ap("192.168.2.50:5353"), buildQuery(t, question, dnsmessage.TypePTR, false))
	tn.settle()
	if n := len(lan1.injected()); n != 1 {
		t.Fatalf("lan1 saw %d injected questions; want the multicast one", n)
	}
	tn.clk.Advance(500 * time.Millisecond)

	// Now a resolver on LAN 1 asks the same question, as a legacy one.
	asker := ap("192.168.1.50:49152")
	lan1.say(asker, legacyQuery(t, 9, question, dnsmessage.TypePTR))
	tn.settle()
	if n := len(lan2.injected()); n != 1 {
		t.Fatalf("lan2 saw %d injected questions; want the legacy asker's", n)
	}
	lan2.say(ap("192.168.2.77:5353"), buildResponse(t, "dev.local.", ip("192.168.2.77")))
	tn.settle()
	if got := lan1.unicasts(); len(got) != 1 || got[0].dst != asker {
		t.Errorf("replies = %v; want one, to the asker", got)
	}
}

// TestRelayLegacyQuerySharedLAN: two relays on one LAN both hear the asker,
// and neither repeats the other's forwarded copy on their own LAN; the far LAN
// hears the question once.
func TestRelayLegacyQuerySharedLAN(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("A2", lan1, "192.168.1.6", "100.64.0.3")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	// Both relays hear the asker before either has anything from the other:
	// otherwise the one that does may repeat the question on the LAN it came
	// from, once (TestRelayLegacyBounceIsOnce).
	release := tn.hold()
	lan1.say(ap("192.168.1.50:49152"), legacyQuery(t, 3, "_ipp._tcp.local.", dnsmessage.TypePTR))
	tn.settle()
	release()
	tn.settle()
	if n := len(lan1.injected()); n != 0 {
		t.Errorf("lan1 saw %d injected packets; the relays on it must not repeat each other's", n)
	}
	if n := len(lan2.injected()); n != 1 {
		t.Errorf("lan2 saw %d injected questions; want 1", n)
	}
	lan2.say(ap("192.168.2.77:5353"), buildResponse(t, "dev.local.", ip("192.168.2.77")))
	tn.settle()
	if n := len(lan1.unicasts()); n < 1 || n > 2 {
		t.Errorf("the asker got %d replies; want 1 (or 2, one from each relay)", n)
	}
}

// TestRelayLegacyFlagOnlyForQuestions: the flag exempts a question from
// duplicate suppression, and nothing else. A peer, whatever it claims, can't
// make a node repeat a response any number of times.
func TestRelayLegacyFlagOnlyForQuestions(t *testing.T) {
	tn := newTnet(t)
	tn.segment("lan1")
	lan2 := tn.segment("lan2")
	a := tn.node("A", tn.segs[0], "192.168.1.5", "100.64.0.1")
	b := tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	it := packetItem{
		Data:   buildResponse(t, "dev.local.", ip("192.168.1.77")),
		Orig:   42,
		Legacy: true,
	}
	// Apart by more than a legacy question is collapsed for, and by less than
	// anything else is suppressed for: only the response being exempt would
	// show.
	for range 3 {
		b.r.fromPeer(a.id, []packetItem{it})
		tn.clk.Advance(legacyDupTTL + time.Millisecond)
	}
	tn.settle()
	if n := len(lan2.injected()); n != 1 {
		t.Errorf("a response marked legacy was injected %d times; want 1", n)
	}

	// The same goes for a question, within one asker's collapse window.
	q := packetItem{Data: buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, false), Orig: 43, Legacy: true}
	before := len(lan2.injected())
	for range 3 {
		b.r.fromPeer(a.id, []packetItem{q})
	}
	tn.settle()
	if n := len(lan2.injected()) - before; n != 1 {
		t.Errorf("a legacy question arriving 3 times at once was injected %d times; want 1", n)
	}
	// And is let through again after it.
	tn.clk.Advance(legacyDupTTL + time.Millisecond)
	b.r.fromPeer(a.id, []packetItem{q})
	tn.settle()
	if n := len(lan2.injected()) - before; n != 2 {
		t.Errorf("after the window, the question was injected %d times in all; want 2", n)
	}
}

// TestPacketItemLegacyWire: the flag is an addition to the PeerAPI format, and
// has to be one that nodes that predate it and nodes that know it can both
// live with.
func TestPacketItemLegacyWire(t *testing.T) {
	plain, err := json.Marshal(packetItem{Data: []byte{1}, Orig: 7})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(plain), "legacy") {
		t.Errorf("an ordinary item carries the flag: %s", plain)
	}

	var old packetItem
	if err := json.Unmarshal([]byte(`{"data":"AQ==","orig":7,"v6":true}`), &old); err != nil {
		t.Fatal(err)
	}
	if old.Legacy || !old.V6 || old.Orig != 7 {
		t.Errorf("an item from a node that predates the flag decoded as %+v", old)
	}

	in := packetItem{Data: []byte{1, 2}, Orig: 9, V6: true, Legacy: true}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out packetItem
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if !out.Legacy || out.Orig != 9 || !out.V6 || string(out.Data) != string(in.Data) {
		t.Errorf("round trip: got %+v from %s", out, b)
	}

	// A node that predates the flag reads the same bytes as an item without
	// it, and so does what it always did with a multicast question.
	var asOld struct {
		Data []byte `json:"data"`
		Orig uint64 `json:"orig"`
		V6   bool   `json:"v6,omitzero"`
	}
	if err := json.Unmarshal(b, &asOld); err != nil {
		t.Fatalf("a node that predates the flag can't read %s: %v", b, err)
	}
	if asOld.Orig != 9 || !asOld.V6 {
		t.Errorf("a node that predates the flag read %+v", asOld)
	}
}

// TestRelayMulticastQuestionAfterLegacy is the converse of
// TestRelayLegacyQueryAfterIdenticalMulticast. The devices on a legacy asker's
// LAN answered it by unicast, so another LAN hasn't heard them; a client there
// who asks the same question afterwards, by multicast, must have it repeated
// on the asker's LAN, however long after: it is not taken for a copy of the
// legacy query, which was remembered as something else.
func TestRelayMulticastQuestionAfterLegacy(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	const question = "_ipp._tcp.local."
	lan1.say(ap("192.168.1.50:49152"), legacyQuery(t, 7, question, dnsmessage.TypePTR))
	tn.settle()
	if n := len(lan2.injected()); n != 1 {
		t.Fatalf("lan2 saw %d injected questions; want the legacy asker's", n)
	}

	// Beyond the window in which B takes the same text for its own echo, and
	// each beyond the one in which A takes it for the copy of the one before
	// (identical multicast questions are one): at 2s, 4.5s and 7s, all while A
	// still remembers the legacy query, which it does for 8s.
	for _, wait := range []time.Duration{injectedTTL + time.Millisecond, injectedTTL + 500*time.Millisecond, injectedTTL + 500*time.Millisecond} {
		tn.clk.Advance(wait)
		before := len(lan1.injected())
		lan2.say(ap("192.168.2.50:5353"), buildQuery(t, question, dnsmessage.TypePTR, false))
		tn.settle()
		if n := len(lan1.injected()) - before; n != 1 {
			t.Errorf("%v on: lan1 saw %d copies of the multicast question; want 1", wait, n)
		}
	}
}

// TestRelayMulticastQuestionRightAfterLegacy: a client on the LAN the legacy
// question was multicast on asks the same thing in the same words. For a
// moment its question can't be told from our own injection coming back to our
// sockets, but only for a moment: its next retransmission (RFC 6762 section
// 5.2 has it wait a second, then two) is the one that counts, and must not be
// taken for it as well.
func TestRelayMulticastQuestionRightAfterLegacy(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	const question = "_ipp._tcp.local."
	lan1.say(ap("192.168.1.50:49152"), legacyQuery(t, 7, question, dnsmessage.TypePTR))
	tn.settle()
	tn.clk.Advance(100 * time.Millisecond)

	// The client's question, and its retransmission a second after.
	asked := 0
	for _, wait := range []time.Duration{0, time.Second, 2 * time.Second} {
		tn.clk.Advance(wait)
		lan2.say(ap("192.168.2.50:5353"), buildQuery(t, question, dnsmessage.TypePTR, false))
		tn.settle()
		asked++
		if len(lan1.injected()) > 0 {
			break
		}
	}
	if n := len(lan1.injected()); n != 1 {
		t.Errorf("lan1 saw %d copies of the question after %d tries; want it to get through, once", n, asked)
	}
	if asked > 2 {
		t.Errorf("the question got through at try %d; want the retransmission a second after the first, at the latest", asked)
	}
}

// TestRelayPeerQuestionAfterLegacyInjection: the mirror image. A multicast
// question that a peer forwards, in the same words as the legacy one we
// multicast a moment ago, is a copy of it while that is still the moment, and
// is not once it has passed: the client that asked it is owed it.
func TestRelayPeerQuestionAfterLegacyInjection(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	const question = "_ipp._tcp.local."
	lan1.say(ap("192.168.1.50:49152"), legacyQuery(t, 7, question, dnsmessage.TypePTR))
	tn.settle()
	if n := len(lan2.injected()); n != 1 {
		t.Fatalf("lan2 saw %d injected questions; want the legacy asker's", n)
	}

	// At once: the same question twice over, and lan2 has had it.
	tn.clk.Advance(100 * time.Millisecond)
	lan1.say(ap("192.168.1.60:5353"), buildQuery(t, question, dnsmessage.TypePTR, false))
	tn.settle()
	if n := len(lan2.injected()); n != 1 {
		t.Errorf("right after: lan2 saw %d injected questions in all; want it to stay at 1", n)
	}

	// A second on, it is a question of its own.
	tn.clk.Advance(time.Second)
	lan1.say(ap("192.168.1.60:5353"), buildQuery(t, question, dnsmessage.TypePTR, false))
	tn.settle()
	if n := len(lan2.injected()); n != 2 {
		t.Errorf("a second later: lan2 saw %d injected questions in all; want 2", n)
	}
}

// TestRelayLegacyBounceIsOnce: the question that comes back, when a relay
// hears another's copy of it first, is repeated on the asker's LAN once, and
// the copies that follow it are the duplicates they are.
func TestRelayLegacyBounceIsOnce(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	b := tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	q := buildQuery(t, "_ipp._tcp.local.", dnsmessage.TypePTR, false)
	bounce := packetItem{Data: q, Orig: canonHash(q)}
	for range 4 {
		a.r.fromPeer(b.id, []packetItem{bounce})
	}
	tn.settle()
	if n := len(lan1.injected()); n != 1 {
		t.Errorf("lan1 saw %d copies of the question; want 1", n)
	}
	// And a later one is a new question.
	tn.clk.Advance(injectedTTL + time.Second)
	a.r.fromPeer(b.id, []packetItem{bounce})
	tn.settle()
	if n := len(lan1.injected()); n != 2 {
		t.Errorf("after the window, lan1 saw %d copies in all; want 2", n)
	}
}

// TestRelayLegacyQueryManyLookups: a host that looks up name after name, as a
// script or an application does, is answered every time. Queries that have
// been answered must not go on counting against the host for the whole
// time a slow one is waited for.
func TestRelayLegacyQueryManyLookups(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	const lookups = 3 * maxLegacyPerSource / 2 // more than the host may have pending
	// The same device, giving the same answer every time it is asked.
	resp := buildResponse(t, "dev.local.", ip("192.168.2.77"))
	for i := range lookups {
		port := 49152 + i
		lan1.say(ap(fmt.Sprintf("192.168.1.50:%d", port)), legacyQuery(t, uint16(100+i), "_ipp._tcp.local.", dnsmessage.TypePTR))
		tn.settle()
		lan2.say(ap("192.168.2.77:5353"), resp)
		tn.settle()
		tn.clk.Advance(50 * time.Millisecond)

		var got int
		for _, u := range lan1.unicasts() {
			if u.dst.Port() == uint16(port) {
				got++
			}
		}
		if got != 1 {
			t.Fatalf("lookup %d of %d (port %d) got %d replies; want 1 (legacy_dropped=%d)", i+1, lookups, port, got, a.stat("legacy_dropped"))
		}
	}
	if n := a.stat("legacy_dropped"); n != 0 {
		t.Errorf("legacy_dropped = %d; want 0", n)
	}
}

// TestRelayLegacyQueryRetriedAfterReply: an asker that asks again, from the
// same port with the same ID, didn't get what it was sent, and is answered
// again, though the answer is the same one.
func TestRelayLegacyQueryRetriedAfterReply(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	asker := ap("192.168.1.50:49152")
	q := legacyQuery(t, 5, "_ipp._tcp.local.", dnsmessage.TypePTR)
	resp := buildResponse(t, "dev.local.", ip("192.168.2.77"))

	lan1.say(asker, q)
	tn.settle()
	lan2.say(ap("192.168.2.77:5353"), resp)
	tn.settle()
	if n := len(lan1.unicasts()); n != 1 {
		t.Fatalf("first reply: %d replies; want 1", n)
	}

	// The reply was lost, say. The resolver asks again a little later, and the
	// device, asked again, gives the same answer.
	tn.clk.Advance(400 * time.Millisecond)
	lan1.say(asker, q)
	tn.settle()
	tn.clk.Advance(100 * time.Millisecond)
	lan2.say(ap("192.168.2.77:5353"), resp)
	tn.settle()
	got := lan1.unicasts()
	if len(got) != 2 {
		t.Fatalf("after the retry: %d replies in all; want 2", len(got))
	}
	if got[1].dst != asker {
		t.Errorf("the second reply went to %v; want %v", got[1].dst, asker)
	}
}

// TestRelayLegacyRateLimitedReplyIsStillOwed: when more askers are waiting
// than we may send answers to at once, the ones that were left without are
// sent theirs when the device repeats itself, which they do.
func TestRelayLegacyRateLimitedReplyIsStillOwed(t *testing.T) {
	tn := newTnet(t)
	lan1, lan2 := tn.segment("lan1"), tn.segment("lan2")
	a := tn.node("A", lan1, "192.168.1.5", "100.64.0.1")
	tn.node("B", lan2, "192.168.2.5", "100.64.0.2")
	tn.mesh()
	tn.start()

	const hosts, each = 5, maxLegacyPerSource - 2
	for h := range hosts {
		for i := range each {
			lan1.say(ap(fmt.Sprintf("192.168.1.%d:%d", 50+h, 40000+i)), legacyQuery(t, uint16(i+1), "_ipp._tcp.local.", dnsmessage.TypePTR))
		}
	}
	tn.settle()

	resp := buildResponse(t, "dev.local.", ip("192.168.2.77"))
	lan2.say(ap("192.168.2.77:5353"), resp)
	tn.settle()
	first := len(lan1.unicasts())
	if first == 0 || first >= hosts*each {
		t.Fatalf("%d of %d askers answered at once; the test wants the limit to bite, somewhere in between", first, hosts*each)
	}

	// The limiter has filled up again by now, and the device says it again.
	tn.clk.Advance(2 * time.Second)
	lan2.say(ap("192.168.2.77:5353"), resp)
	tn.settle()
	if got := len(lan1.unicasts()); got != hosts*each {
		t.Errorf("%d askers answered in the end; want all %d (legacy_dropped=%d)", got, hosts*each, a.stat("legacy_dropped"))
	}
}
