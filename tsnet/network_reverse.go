// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"encoding/hex"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/util/dnsname"
)

// dnsOwner gives address-bound reverse queries the same identity as literal IP
// traffic. Explicit reverse split zones still apply when no member owns the IP.
func (n *Network) dnsOwner(name dnsname.FQDN, qtype dnsmessage.Type) (int, error) {
	return n.dnsOwnerWithPolicies(name, qtype, nil)
}

// A supplied view keeps owner selection and a caller's subsequent policy
// decision on the same metadata. PTR routing can still select an address owner
// without compiling DNS policies when the caller does not need them.
func (n *Network) dnsOwnerWithPolicies(name dnsname.FQDN, qtype dnsmessage.Type, policies []networkPolicy) (int, error) {
	if qtype == dnsmessage.TypePTR {
		if ip := networkReverseIP(name); ip.IsValid() {
			for _, pending := range n.pending {
				for _, prefix := range pending.claim.Routes {
					if prefix.Contains(ip) {
						return 0, errPendingDNSOwner
					}
				}
			}
			if route := n.IPRoute(ip); len(route.Candidates) != 0 {
				return route.Selected.Member, nil
			}
		}
	}
	if policies == nil {
		policies = n.dnsPolicies()
	}
	if !primaryDNSAuthority(policies[0], name) {
		if m := n.dnsAuthority(); m.dnsUnknown {
			if snapshot := m.snapshot(); snapshot != nil && snapshot.NetMap == nil && snapshot.DNSAccepted && snapshot.WantRunning {
				return 0, errUnknownDNSOwner
			}
		}
		for _, pending := range n.pending {
			if pending.unknown {
				return 0, errUnknownDNSOwner
			}
		}
	}
	owner, err := networkDNSOwner(name, policies)
	if err != nil {
		return 0, err
	}
	if owner >= len(n.members) {
		return 0, errPendingDNSOwner
	}
	return owner, nil
}

// networkReverseIP accepts only complete, canonical address names, not reverse
// zones or DNS-SD labels. Malformed names retain normal DNS suffix routing.
func networkReverseIP(name dnsname.FQDN) netip.Addr {
	s := name.WithTrailingDot()
	if suffix := ".in-addr.arpa."; strings.HasSuffix(s, suffix) {
		ip, err := netip.ParseAddr(strings.TrimSuffix(s, suffix))
		if err == nil && ip.Is4() {
			b := ip.As4()
			return netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]})
		}
	}
	if suffix := ".ip6.arpa."; strings.HasSuffix(s, suffix) {
		s = strings.TrimSuffix(s, suffix)
		if len(s) != 63 {
			return netip.Addr{}
		}
		var digits [32]byte
		for i := range digits {
			digits[31-i] = s[2*i]
			if i < 31 && s[2*i+1] != '.' {
				return netip.Addr{}
			}
		}
		var b [16]byte
		if _, err := hex.Decode(b[:], digits[:]); err == nil {
			return netip.AddrFrom16(b).Unmap()
		}
	}
	return netip.Addr{}
}
