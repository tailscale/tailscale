// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"fmt"
	"net/netip"

	"go4.org/netipx"

	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/tsconst"
)

// underlayReplyFirewall preserves the origin of TCP connections accepted from
// the underlay, just as identityFirewall preserves connections from profile TUNs.
// In particular, an unknown saved claim must not prevent a fresh LAN management
// connection from replying. Unmarked application egress stays fail-closed.
func (h *hostNetwork) underlayReplyFirewall(claims []netip.Prefix) error {
	const chain = "tsmp-underlay"
	const tag = "tailscale-multi-profile-underlay"
	const mask = "0xff0000"
	bypass := fmt.Sprintf("%#x/%s", tsconst.LinuxBypassMarkNum, mask)
	zeroIdentity := fmt.Sprintf("0/%#x", hostIdentityMask)
	tunName := h.opts.TunName
	if tunName == "" {
		tunName = "tailscale0"
	}
	for _, bin := range h.firewallBinaries() {
		specs := [][]string{
			{"-i", "lo", "-j", "RETURN"},
			{"-i", tunName, "-j", "RETURN"},
			{"-i", "tsmp+", "-j", "RETURN"},
			{"-m", "addrtype", "!", "--dst-type", "LOCAL", "-j", "RETURN"},
			{"-m", "connmark", "!", "--mark", zeroIdentity, "-j", "RETURN"},
			{"-m", "mark", "!", "--mark", "0/" + mask, "-j", "RETURN"},
			// Replies to explicitly marked outbound transport must retain its
			// route for reverse-path validation. An unsolicited ORIGINAL UDP
			// packet, including one with an old connmark, cannot acquire this.
			{"-m", "conntrack", "--ctdir", "REPLY", "--ctstate", "ESTABLISHED", "-m", "connmark", "--mark", bypass, "-j", "CONNMARK", "--restore-mark", "--nfmask", mask, "--ctmask", mask},
			{"!", "-p", "tcp", "-j", "RETURN"},
		}
		// A LAN SYN must not acquire provenance for a source claimed by a
		// tailnet. Explicitly marked transport replies above are already proven
		// by their outgoing packet and remain valid even inside these prefixes.
		for _, prefix := range claims {
			if prefix.Addr().Is6() == (bin == "ip6tables") {
				specs = append(specs, []string{"-s", prefix.String(), "-j", "RETURN"})
			}
		}
		specs = append(specs, [][]string{
			// Only an initial inbound TCP SYN may establish underlay provenance.
			// An unsolicited UDP datagram must not turn a later application send
			// to that tuple into a bypass of a profile's accepted subnet route.
			{"-p", "tcp", "--syn", "-m", "conntrack", "--ctstate", "NEW", "-j", "CONNMARK", "--set-xmark", bypass},
			{"-m", "connmark", "--mark", bypass, "-j", "CONNMARK", "--restore-mark", "--nfmask", mask, "--ctmask", mask},
		}...)
		if err := h.reconcileOwnedChain(bin, "mangle", chain, specs, tag); err != nil {
			return err
		}
		for _, args := range [][]string{
			// Only an explicitly marked ORIGINAL-direction transport send can
			// save bypass provenance. Preserve every profile identity bit.
			{"OUTPUT", "-m", "mark", "--mark", bypass, "-m", "mark", "--mark", zeroIdentity, "-m", "connmark", "--mark", zeroIdentity, "-m", "conntrack", "--ctdir", "ORIGINAL", "-j", "CONNMARK", "--save-mark", "--nfmask", mask, "--ctmask", mask},
			{"PREROUTING", "-j", chain},
			{"OUTPUT", "-p", "tcp", "-m", "connmark", "--mark", bypass, "-j", "CONNMARK", "--restore-mark", "--nfmask", mask, "--ctmask", mask},
		} {
			args = append(args, "-m", "comment", "--comment", tag)
			if err := h.installOwnedFirewallRule(hostFirewallRule{bin: bin, table: "mangle", args: args}); err != nil {
				return err
			}
		}
	}
	return nil
}

// underlaySourceClaims covers both the next ownership snapshot and installed
// routes. Retaining the latter until withdrawal completes closes the transition
// window between a firewall update and removal of an old route. An unknown /0
// guard is not proof that a specific source belongs to a tailnet.
func (h *hostNetwork) underlaySourceClaims(n *Network, snapshots []*ipnlocal.NetworkSnapshot) []netip.Prefix {
	var claimed netipx.IPSetBuilder
	add := func(prefix netip.Prefix) {
		if prefix.IsValid() && prefix.Bits() != 0 {
			claimed.AddPrefix(prefix)
		}
	}
	for _, snapshot := range snapshots {
		if snapshot != nil {
			for _, prefix := range snapshot.Routes {
				add(prefix)
			}
		}
	}
	for _, pending := range n.pending {
		for _, prefix := range pending.claim.Routes {
			add(prefix)
		}
	}
	for _, route := range h.routes {
		if route.Dst != nil {
			if prefix, ok := netipx.FromStdIPNet(route.Dst); ok {
				add(prefix)
			}
		}
	}
	set, _ := claimed.IPSet() // all added prefixes were valid
	return set.Prefixes()
}
