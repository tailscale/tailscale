// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"encoding/binary"
	"errors"
	"hash/fnv"
	"net/netip"
	"slices"
)

const (
	// mdnsPort is the well-known mDNS UDP port (RFC 6762).
	mdnsPort = 5353

	// maxPacket is the largest mDNS message we will capture, relay or
	// inject. RFC 6762 section 17 allows messages up to the 9000 byte
	// jumbo frame size.
	maxPacket = 9000

	dnsHeaderLen = 12

	// flagResponse is the QR bit of a DNS header's flags.
	flagResponse = 1 << 15

	typeA    = 1
	typeAAAA = 28
)

var errMalformed = errors.New("malformed DNS message")

// dnsHeader is the fixed 12 byte header of a DNS message.
type dnsHeader struct {
	id, flags      uint16
	qd, an, ns, ar uint16
}

func parseHeader(pkt []byte) (h dnsHeader, ok bool) {
	if len(pkt) < dnsHeaderLen {
		return h, false
	}
	return dnsHeader{
		id:    binary.BigEndian.Uint16(pkt[0:]),
		flags: binary.BigEndian.Uint16(pkt[2:]),
		qd:    binary.BigEndian.Uint16(pkt[4:]),
		an:    binary.BigEndian.Uint16(pkt[6:]),
		ns:    binary.BigEndian.Uint16(pkt[8:]),
		ar:    binary.BigEndian.Uint16(pkt[10:]),
	}, true
}

func (h dnsHeader) opcode() uint16 { return (h.flags >> 11) & 0xf }
func (h dnsHeader) rcode() uint16  { return h.flags & 0xf }

// validMDNS reports whether pkt is an mDNS message that is acceptable to
// relay or inject: a well-formed header, within the size limit, with the
// standard query opcode and a zero response code. RFC 6762 section 18.3 and
// 18.11 require everything else to be silently ignored.
//
// It does not fully parse the message; use walk for that.
func validMDNS(pkt []byte) bool {
	if len(pkt) > maxPacket {
		return false
	}
	h, ok := parseHeader(pkt)
	return ok && h.opcode() == 0 && h.rcode() == 0
}

// hashPacket returns a stable (across processes and machines) 64-bit hash of
// pkt. Nodes exchange these hashes to detect that they share a LAN, so it must
// not be randomly seeded.
func hashPacket(pkt []byte) uint64 {
	h := fnv.New64a()
	h.Write(pkt)
	return h.Sum64()
}

// canonHash is the hash of pkt with its QU bits and its message ID cleared.
//
// Relays clear the QU bit of queries they inject, so the same query looks
// different (by that one bit) on the LAN it came from and on the LAN it was
// injected into. The same goes for the ID of a legacy unicast query, which
// they replace with the zero that multicast queries carry. Comparing packets
// by this hash instead lets a relay recognize a datagram however many relays
// it has passed through.
func canonHash(pkt []byte) uint64 {
	c := slices.Clone(pkt)
	if len(c) >= 2 {
		c[0], c[1] = 0, 0
	}
	if _, err := clearUnicastBit(c); err != nil {
		return hashPacket(pkt)
	}
	return hashPacket(c)
}

// legacyHash is h, the canonical hash of a legacy unicast query, made a
// different identity from that of the multicast question it is turned into
// (and which a device on the same LAN may well have asked, too): the two are
// not the same thing to the relays that remember what they heard, because
// only the one question has an asker that is waiting for a unicast answer.
func legacyHash(h uint64) uint64 { return h ^ 0x6c65_6761_6379_7131 }

// skipName returns the offset just past the (possibly compressed) domain name
// that begins at off.
func skipName(pkt []byte, off int) (int, error) {
	for {
		if off >= len(pkt) {
			return 0, errMalformed
		}
		labelLen := int(pkt[off])
		switch labelLen & 0xC0 {
		case 0x00:
			if labelLen == 0 {
				return off + 1, nil
			}
			off += 1 + labelLen
		case 0xC0:
			// A compression pointer always terminates a name.
			if off+2 > len(pkt) {
				return 0, errMalformed
			}
			return off + 2, nil
		default:
			return 0, errMalformed
		}
	}
}

// rrInfo describes one resource record found by walk.
type rrInfo struct {
	typ, class uint16
	rdOff      int // offset of the record data within the packet
	rdLen      int
}

// walk iterates over the questions and resource records of pkt. For each
// question it calls question with the offset of that question's QCLASS field;
// for each resource record it calls rr. Either callback may be nil.
//
// walk never allocates and never modifies pkt; callers may modify pkt from
// within the callbacks as long as they do not change its length.
func walk(pkt []byte, question func(qclassOff int), rr func(rrInfo)) error {
	h, ok := parseHeader(pkt)
	if !ok {
		return errMalformed
	}
	off := dnsHeaderLen
	var err error
	for i := 0; i < int(h.qd); i++ {
		if off, err = skipName(pkt, off); err != nil {
			return err
		}
		if off+4 > len(pkt) {
			return errMalformed
		}
		if question != nil {
			question(off + 2)
		}
		off += 4
	}
	for i, n := 0, int(h.an)+int(h.ns)+int(h.ar); i < n; i++ {
		if off, err = skipName(pkt, off); err != nil {
			return err
		}
		if off+10 > len(pkt) {
			return errMalformed
		}
		info := rrInfo{
			typ:   binary.BigEndian.Uint16(pkt[off:]),
			class: binary.BigEndian.Uint16(pkt[off+2:]),
			rdLen: int(binary.BigEndian.Uint16(pkt[off+8:])),
			rdOff: off + 10,
		}
		if info.rdOff+info.rdLen > len(pkt) {
			return errMalformed
		}
		if rr != nil {
			rr(info)
		}
		off = info.rdOff + info.rdLen
	}
	return nil
}

// clearUnicastBit clears the "unicast response requested" (QU) bit in the
// class of every question in pkt, in place. It reports whether it changed
// anything.
//
// We relay queries from a different link, so a unicast reply would go to the
// relay's own address instead of the original asker. Clearing the bit makes the
// responder answer on multicast, which the relay can capture and forward. This
// is permitted: RFC 6762 section 5.4 says the QU bit is only a hint.
func clearUnicastBit(pkt []byte) (changed bool, err error) {
	err = walk(pkt, func(qclassOff int) {
		if pkt[qclassOff]&0x80 != 0 {
			pkt[qclassOff] &^= 0x80
			changed = true
		}
	}, nil)
	return changed, err
}

// rrAddr returns the IP address held by an A or AAAA record, if r is one.
func rrAddr(pkt []byte, r rrInfo) (netip.Addr, bool) {
	switch {
	case r.typ == typeA && r.rdLen == 4:
		return netip.AddrFrom4([4]byte(pkt[r.rdOff:])), true
	case r.typ == typeAAAA && r.rdLen == 16:
		return netip.AddrFrom16([16]byte(pkt[r.rdOff:])).Unmap(), true
	}
	return netip.Addr{}, false
}

// rewriteAddrs calls fn for the address in every A and AAAA record of pkt. If
// fn returns ok, the record is replaced, in place, by repl, which must be of
// the same address family. It returns how many records were replaced.
func rewriteAddrs(pkt []byte, fn func(netip.Addr) (repl netip.Addr, ok bool)) (n int, err error) {
	err = walk(pkt, nil, func(r rrInfo) {
		a, ok := rrAddr(pkt, r)
		if !ok {
			return
		}
		repl, ok := fn(a)
		if !ok {
			return
		}
		switch {
		case r.typ == typeA && repl.Is4():
			b := repl.As4()
			copy(pkt[r.rdOff:], b[:])
			n++
		case r.typ == typeAAAA && repl.Is6() && !repl.Is4In6():
			b := repl.As16()
			copy(pkt[r.rdOff:], b[:])
			n++
		}
	})
	return n, err
}

// containsAddr reports whether any A or AAAA record in pkt satisfies pred.
func containsAddr(pkt []byte, pred func(netip.Addr) bool) (bool, error) {
	var found bool
	err := walk(pkt, nil, func(r rrInfo) {
		if a, ok := rrAddr(pkt, r); ok && pred(a) {
			found = true
		}
	})
	return found, err
}
