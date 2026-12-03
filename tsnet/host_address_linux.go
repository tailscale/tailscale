// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"net"
	"net/netip"
	"slices"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"

	"tailscale.com/ipn"
)

// hostIPMatchesOwner checks the kernel's local-table precedence as well as
// coordinated routes. An address assigned to another identity cannot safely be
// returned even if the preferred profile's route would otherwise claim it.
func (h *hostNetwork) hostIPMatchesOwner(n *Network, ip netip.Addr, owner int) bool {
	state := h.routing.Load()
	if !h.dnsRoutingStateValid(state, n, ip, owner) || n.IPRoute(ip).Selected.Member != owner {
		return false
	}
	name, err := n.members[owner].server.Tun.Name()
	if err != nil {
		return false
	}
	for other, addresses := range state.addresses {
		if other == name {
			continue
		}
		for prefix := range addresses {
			if prefix.Addr() == ip {
				return false
			}
		}
	}
	// Check the actual kernel decision too: Ethernet/loopback addresses and
	// administrator policy rules can override our table just like another TUN.
	routes, err := netlink.RouteGet(net.IP(ip.AsSlice()))
	if err != nil || len(routes) == 0 {
		return false
	}
	ownLocal := false
	for p := range state.addresses[name] {
		ownLocal = ownLocal || p.Addr() == ip
	}
	claimed := n.IPRoute(ip).Selected.Prefix.IsValid()
	for _, route := range routes {
		// A partial pass may install a new member's route before publishing
		// its link. No unclaimed primary answer may enter a coordinated table,
		// even when neither the previous nor current map names that link.
		coordinated := route.Table == hostRouteTable || route.Table > hostIdentityTableBase && route.Table <= hostIdentityTableBase+hostIdentitySlots
		if !claimed && coordinated {
			return false
		}
		if route.Type == unix.RTN_LOCAL {
			// During a partial composition change, local addresses on a new
			// TUN may also be absent from the published address inventory.
			if !ownLocal && (owner != 0 || claimed || !h.routingStable(state, n)) {
				return false
			}
		} else {
			if claimed && route.LinkIndex != state.links[name] {
				return false
			}
			// A withdrawn secondary route can still exist until the worker removes
			// it. Unclaimed primary answers must not enter that stale interface.
			for other, index := range state.links {
				if other != name && index == route.LinkIndex {
					return false
				}
			}
		}
	}
	return h.dnsRoutingStateValid(state, n, ip, owner)
}

// hostLocalAddressConflicts reports route claims colliding with assigned local
// addresses. It supplements route overlaps: preference cannot override Linux's
// local table. Caller holds routeMu.
func (h *hostNetwork) hostLocalAddressConflicts(n *Network) ([]ProfileNetworkLocalAddressConflict, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	addresses, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	linkNames := map[int]string{}
	for _, link := range links {
		linkNames[link.Attrs().Index] = link.Attrs().Name
	}
	profileLinks := map[int]ipn.ProfileID{}
	for _, m := range n.members {
		name, err := m.server.Tun.Name()
		if err == nil {
			profileLinks[h.addressLinks[name]] = m.server.lb.CurrentProfile().ID()
		}
	}
	conflicts := map[netip.Addr]*ProfileNetworkLocalAddressConflict{}
	for _, addr := range addresses {
		ip, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		route := n.IPRoute(ip)
		localProfile := profileLinks[addr.LinkIndex]
		conflict := len(route.Candidates) > 1 || (len(route.Candidates) != 0 && route.Selected.ProfileID != localProfile)
		if !conflict {
			continue
		}
		entry := conflicts[ip]
		if entry == nil {
			entry = &ProfileNetworkLocalAddressConflict{Address: ip, RouteProfile: route.Selected.ProfileID}
			conflicts[ip] = entry
		}
		if localProfile != "" && !slices.Contains(entry.LocalProfiles, localProfile) {
			entry.LocalProfiles = append(entry.LocalProfiles, localProfile)
		}
		entry.LocalInterfaces = append(entry.LocalInterfaces, linkNames[addr.LinkIndex])
	}
	var result []ProfileNetworkLocalAddressConflict
	for _, entry := range conflicts {
		result = append(result, *entry)
	}
	slices.SortFunc(result, func(a, b ProfileNetworkLocalAddressConflict) int { return a.Address.Compare(b.Address) })
	return result, nil
}
