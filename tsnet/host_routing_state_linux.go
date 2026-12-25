// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
)

type hostRouteInput struct {
	network   *Network
	snapshots []*ipnlocal.NetworkSnapshot
	states    []ipn.State
	preferred *Server
}

func (a hostRouteInput) equal(b hostRouteInput) bool {
	return a.network == b.network && a.preferred == b.preferred && slices.Equal(a.snapshots, b.snapshots) && slices.Equal(a.states, b.states)
}

// Published only after a complete kernel/DNS pass. Maps are immutable; DNS
// never waits on routeMu or a firewall subprocess to inspect local ownership.
type hostRoutingState struct {
	epoch     uint64
	input     hostRouteInput
	addresses map[string]map[netip.Prefix]bool
	links     map[string]int
	errors    map[ipn.ProfileID]string
}
type hostRouteCompletion struct{ done chan struct{} }

func (h *hostNetwork) beginRoutingUpdate(input hostRouteInput) func(bool) {
	previous := h.routing.Load()
	changed := !h.routingStable(previous, input.network) || !previous.input.equal(input)
	if changed {
		h.routeEpoch.Add(1)
	} // odd while ownership is being changed
	return func(success bool) {
		epoch := h.routeEpoch.Load()
		if changed {
			epoch = h.routeEpoch.Add(1)
		}
		if !success {
			return
		} // a partial pass cannot validate new DNS answers
		state := &hostRoutingState{epoch: epoch, input: input, addresses: map[string]map[netip.Prefix]bool{}, links: maps.Clone(h.addressLinks), errors: maps.Clone(h.hostErrors)}
		for name, addresses := range h.addresses {
			state.addresses[name] = maps.Clone(addresses)
		}
		// A detached runtime may still be closing its TUN. Keep its local-IP
		// exclusions until that exact interface is gone, even after membership
		// and the active route ledger have already withdrawn it.
		if previous != nil {
			for name, index := range previous.links {
				if _, current := state.links[name]; current {
					continue
				}
				link, err := netlink.LinkByName(name)
				var absent netlink.LinkNotFoundError
				if errors.As(err, &absent) || err == nil && link.Attrs().Index != index {
					continue
				}
				state.links[name] = index
				state.addresses[name] = previous.addresses[name]
			}
		}
		h.routing.Store(state)
	}
}
func (h *hostNetwork) completeRouteAttempt() {
	old := h.routeCompletion.Swap(&hostRouteCompletion{done: make(chan struct{})})
	if old != nil {
		close(old.done)
	}
}
func (h *hostNetwork) routingStable(state *hostRoutingState, n *Network) bool {
	return state != nil && state.input.network == n && state.epoch == h.routeEpoch.Load()
}

// dnsRoutingStateValid permits unaffected primary answers after a failed
// ownership update. They must be outside both the installed and current claims;
// claimed destinations still require a completely installed generation.
func (h *hostNetwork) dnsRoutingStateValid(state *hostRoutingState, n *Network, ip netip.Addr, owner int) bool {
	if h.routingStable(state, n) {
		return true
	}
	if state == nil || state.input.network == nil || len(state.input.network.members) == 0 || len(n.members) == 0 ||
		state.input.network.anchor().server != n.anchor().server || owner != 0 || h.routeEpoch.Load()%2 != 0 || n.IPRoute(ip).Selected.Prefix.IsValid() {
		return false
	}
	// Composition pointers change on attach/detach. The held primary remains
	// the same identity, but neither old nor new pending claims may borrow
	// this exception, including unknown ownership during restoration.
	for _, network := range []*Network{state.input.network, n} {
		for _, pending := range network.pending {
			if pending.unknown {
				return false
			}
			for _, prefix := range pending.claim.Routes {
				if prefix.Contains(ip) {
					return false
				}
			}
		}
	}
	for _, snapshot := range state.input.snapshots {
		if snapshot == nil {
			continue
		}
		for _, prefix := range snapshot.Routes {
			if prefix.Contains(ip) {
				return false
			}
		}
	}
	return true
}

type hostRouteRepairRequest struct {
	input     hostRouteInput
	installed *hostRoutingState
}

func (h *hostNetwork) requestDNSRouting(n *Network) {
	request := &hostRouteRepairRequest{installed: h.routing.Load(), input: hostRouteInput{network: n, preferred: n.preferred.Load()}}
	for _, m := range n.members {
		request.input.snapshots = append(request.input.snapshots, m.snapshot())
		request.input.states = append(request.input.states, m.server.lb.State())
	}
	for {
		old := h.routeRequested.Load()
		if old != nil && old.installed == request.installed && old.input.equal(request.input) {
			return
		}
		if h.routeRequested.CompareAndSwap(old, request) {
			break
		}
	}
	h.forceKernelRepair.Store(true)
	select {
	case h.routeWake <- struct{}{}:
	default:
	}
}

// waitDNSRouting coalesces a missing installed generation into the background
// worker. It never runs reconciliation in a DNS goroutine and respects deadlines.
// Intentional preference conflicts, local collisions and blocked members are
// filtered immediately instead of consuming a wait slot.
func (h *hostNetwork) waitDNSRouting(ctx context.Context, n *Network, owner int, ips []netip.Addr, unroutable map[netip.Addr]bool) error {
	if h.routeWake == nil {
		return nil
	} // a direct test helper has no coordinator
	needsUpdate := func() bool {
		state := h.routing.Load()
		stable := h.routingStable(state, n)
		for _, ip := range ips {
			if ctx.Err() != nil {
				return true
			}
			if unroutable[ip] {
				continue
			}
			choice := n.IPRoute(ip)
			if choice.Selected.Member != owner {
				continue
			}
			if h.hostIPMatchesOwner(n, ip, owner) {
				continue
			}
			if stable {
				if state.errors[choice.Selected.ProfileID] != "" {
					continue
				}
				// An unrouted secondary public address remains suppressed. It is not
				// permission to send the query's connection through the main table.
				if owner != 0 && !choice.Selected.Prefix.IsValid() {
					continue
				}
				if routes, err := netlink.RouteGet(net.IP(ip.AsSlice())); err == nil && slices.ContainsFunc(routes, func(route netlink.Route) bool { return route.Type == unix.RTN_LOCAL }) {
					continue
				}
			}
			return true
		}
		return false
	}
	if !needsUpdate() {
		return nil
	}
	wait, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	h.requestDNSRouting(n)
	for {
		if h.network.load() != n {
			return errCompositionChanged
		}
		done := h.routeCompletion.Load()
		if done == nil {
			return errors.New("host routing worker is not ready")
		}
		select {
		case <-wait.Done():
			return wait.Err()
		case <-done.done:
			if !needsUpdate() {
				return nil
			}
		}
	}
}
