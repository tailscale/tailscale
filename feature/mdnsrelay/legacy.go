// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Legacy unicast queries (RFC 6762 section 6.7).
//
// A resolver that isn't a full mDNS implementation (dig, host, some embedded
// stacks) multicasts its query from an ephemeral port and waits for a direct
// unicast answer to that port, in the shape of an ordinary DNS answer: its own
// query ID, its question repeated, a short TTL, no cache-flush bits.
//
// The relay serves these without anything special on the wire. The node that
// heard the query remembers the asker briefly and forwards the question as
// the ordinary multicast query it stands for. When a peer's answer arrives
// and is injected on the LAN, the node also sends the asker the unicast answer
// it was waiting for, made from the records that answer its question.

const (
	// legacyTTL is how long a node waits for answers to a legacy query. It is
	// at least the time a resolver gives its first attempt, and covers a
	// path to a peer that has to be brought up first.
	legacyTTL = 5 * time.Second

	// legacyDupTTL is how close together two copies of one legacy question
	// can arrive and be taken for one question that reached us by two paths
	// (from two relays sharing the asker's LAN). Further apart than that, they
	// are two askers, or one asking again, and each is owed an answer.
	legacyDupTTL = 500 * time.Millisecond

	// legacyEchoTTL is how long a legacy question that we multicast onto a
	// LAN is taken, when it comes back to our own sockets, for our own
	// injection. It takes a datagram milliseconds to loop back. The
	// multicast question of a client on that LAN that is asking the same thing
	// is no echo, but looks like one, and is dropped for as long as this
	// lasts; it must be short enough for that client's retransmission (RFC
	// 6762 section 5.2: after a second) to be unharmed. For other
	// injections, injectedTTL, which is longer, is harmless: the same
	// question multicast again that soon says nothing new.
	legacyEchoTTL = 500 * time.Millisecond

	// legacyAnsweredTTL is how much longer a query is remembered once its
	// asker has been sent an answer: just long enough for the answers that
	// others give a moment later. A resolver takes the first answer and goes,
	// and a host that makes lookup after lookup must not have the ones it has
	// finished with count against it for the time a lookup that gets no
	// answer is waited for.
	legacyAnsweredTTL = time.Second

	// What may be remembered. A host can have this many lookups waiting at
	// once, which is more than an application or a script makes; none is
	// kept for long. The numbers bound what a host on the LAN can make us
	// hold, which is a few kilobytes, and not how fast we answer: that is
	// limited separately.
	maxLegacyPending   = 256 // remembered queries, in all
	maxLegacyPerSource = 32  // remembered queries per asker
	maxLegacyReplies   = 8   // answers sent for one query
	maxLegacyQuestions = 4

	// legacyMaxTTL is the longest TTL RFC 6762 section 6.7 lets a legacy
	// answer carry.
	legacyMaxTTL = 10

	// legacyMaxSize is the largest reply sent: the classic DNS message size
	// that a resolver that doesn't use EDNS0 can take.
	legacyMaxSize = 512

	cacheFlushBit = 1 << 15
)

// legacyEntry is a legacy query a node heard and has forwarded.
type legacyEntry struct {
	conn    lanConn        // the LAN the asker is on
	src     netip.AddrPort // the asker
	id      uint16
	qs      []dnsmessage.Question
	expires time.Time
	replies int
	sent    []uint64 // hashes of the replies sent, so none is sent twice
}

func (e *legacyEntry) same(conn lanConn, src netip.AddrPort, id uint16, qs []dnsmessage.Question) bool {
	if e.conn != conn || e.src != src || e.id != id || len(e.qs) != len(qs) {
		return false
	}
	for i := range qs {
		if e.qs[i] != qs[i] {
			return false
		}
	}
	return true
}

// parseLegacyQuery parses pkt as a query a node could answer by unicast: a
// standard query with a few questions.
func parseLegacyQuery(pkt []byte) (id uint16, qs []dnsmessage.Question, ok bool) {
	var p dnsmessage.Parser
	h, err := p.Start(pkt)
	if err != nil || h.Response || h.OpCode != 0 {
		return 0, nil, false
	}
	qs, err = p.AllQuestions()
	if err != nil || len(qs) == 0 || len(qs) > maxLegacyQuestions {
		return 0, nil, false
	}
	return h.ID, qs, true
}

// copyable reports whether a record is of a type we can carry into a new
// message. Types we don't know may hold domain names that are compressed
// against the message they came from.
func copyable(r dnsmessage.Resource) bool {
	switch r.Body.(type) {
	case *dnsmessage.AResource, *dnsmessage.AAAAResource, *dnsmessage.PTRResource,
		*dnsmessage.SRVResource, *dnsmessage.TXTResource, *dnsmessage.CNAMEResource:
		return true
	}
	return false
}

// answersQuestion reports whether record r is an answer to question q.
func answersQuestion(q dnsmessage.Question, r dnsmessage.Resource) bool {
	qc, rc := q.Class&^cacheFlushBit, r.Header.Class&^cacheFlushBit
	if rc != dnsmessage.ClassINET || (qc != dnsmessage.ClassINET && qc != dnsmessage.ClassANY) {
		return false
	}
	if q.Type != dnsmessage.TypeALL && q.Type != r.Header.Type {
		return false
	}
	return strings.EqualFold(q.Name.String(), r.Header.Name.String())
}

// legacyFormat makes a record fit for a legacy answer.
func legacyFormat(r dnsmessage.Resource) dnsmessage.Resource {
	r.Header.Class &^= cacheFlushBit
	r.Header.TTL = min(r.Header.TTL, legacyMaxTTL)
	return r
}

// buildLegacyReply makes the unicast answer to the legacy query (id, qs) from
// resp, an mDNS response. It reports false if resp has no answer to the
// questions. The records of resp that go with its answers (the addresses and
// text of a service, say) are included if they fit.
func buildLegacyReply(id uint16, qs []dnsmessage.Question, resp []byte) ([]byte, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil || !h.Response {
		return nil, false
	}
	if p.SkipAllQuestions() != nil {
		return nil, false
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return nil, false
	}
	if p.SkipAllAuthorities() != nil {
		return nil, false
	}
	additionals, err := p.AllAdditionals()
	if err != nil {
		return nil, false
	}

	var msg dnsmessage.Message
	msg.Header = dnsmessage.Header{ID: id, Response: true, Authoritative: true}
	msg.Questions = qs
	for _, a := range answers {
		if !copyable(a) {
			continue
		}
		for _, q := range qs {
			if answersQuestion(q, a) {
				msg.Answers = append(msg.Answers, legacyFormat(a))
				break
			}
		}
	}
	if len(msg.Answers) == 0 {
		return nil, false
	}
	// The rest of the response goes with the answers: that is what saves the
	// asker a second query for the address of the service it just found.
	for _, r := range slices.Concat(answers, additionals) {
		if copyable(r) && !containsRR(msg.Answers, r) {
			msg.Additionals = append(msg.Additionals, legacyFormat(r))
		}
	}

	for {
		if out, err := msg.Pack(); err == nil && len(out) <= legacyMaxSize {
			return out, true
		}
		switch {
		case len(msg.Additionals) > 0:
			msg.Additionals = nil
		case len(msg.Answers) > 1:
			// Keep what fits, and say that there was more.
			msg.Answers = msg.Answers[:len(msg.Answers)-1]
			msg.Header.Truncated = true
		default:
			return nil, false
		}
	}
}

// containsRR reports whether rrs holds a record for the same name, type and
// data as r.
func containsRR(rrs []dnsmessage.Resource, r dnsmessage.Resource) bool {
	for _, o := range rrs {
		if o.Header.Type == r.Header.Type && o.Header.Name == r.Header.Name && sameBody(o.Body, r.Body) {
			return true
		}
	}
	return false
}

func sameBody(a, b dnsmessage.ResourceBody) bool {
	switch a := a.(type) {
	case *dnsmessage.AResource:
		b, ok := b.(*dnsmessage.AResource)
		return ok && a.A == b.A
	case *dnsmessage.AAAAResource:
		b, ok := b.(*dnsmessage.AAAAResource)
		return ok && a.AAAA == b.AAAA
	case *dnsmessage.PTRResource:
		b, ok := b.(*dnsmessage.PTRResource)
		return ok && a.PTR == b.PTR
	case *dnsmessage.CNAMEResource:
		b, ok := b.(*dnsmessage.CNAMEResource)
		return ok && a.CNAME == b.CNAME
	case *dnsmessage.SRVResource:
		b, ok := b.(*dnsmessage.SRVResource)
		return ok && *a == *b
	case *dnsmessage.TXTResource:
		b, ok := b.(*dnsmessage.TXTResource)
		return ok && strings.Join(a.TXT, "\x00") == strings.Join(b.TXT, "\x00")
	}
	return false
}
