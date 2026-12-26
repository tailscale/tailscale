// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

// Package wf controls the Windows Filtering Platform to change Windows firewall rules.
package wf

import (
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
	"tailscale.com/net/netaddr"
)

// Known addresses.
var (
	linkLocalRange           = netip.MustParsePrefix("fe80::/10")
	linkLocalDHCPMulticast   = netip.MustParseAddr("ff02::1:2")
	siteLocalDHCPMulticast   = netip.MustParseAddr("ff05::1:3")
	linkLocalRouterMulticast = netip.MustParseAddr("ff02::2")

	linkLocalMulticastIPv4Range = netip.MustParsePrefix("224.0.0.0/24")
	linkLocalMulticastIPv6Range = netip.MustParsePrefix("ff02::/16")

	limitedBroadcast = netip.MustParsePrefix("255.255.255.255/32")
)

type direction int

const (
	directionInbound direction = iota
	directionOutbound
	directionBoth
)

type protocol int

const (
	protocolV4 protocol = iota
	protocolV6
	protocolAll
)

// getLayers returns the wf.LayerIDs where the rules should be added based
// on the protocol and direction.
func (p protocol) getLayers(d direction) []wf.LayerID {
	var layers []wf.LayerID
	if p == protocolAll || p == protocolV4 {
		if d == directionBoth || d == directionInbound {
			layers = append(layers, wf.LayerALEAuthRecvAcceptV4)
		}
		if d == directionBoth || d == directionOutbound {
			layers = append(layers, wf.LayerALEAuthConnectV4)
		}
	}
	if p == protocolAll || p == protocolV6 {
		if d == directionBoth || d == directionInbound {
			layers = append(layers, wf.LayerALEAuthRecvAcceptV6)
		}
		if d == directionBoth || d == directionOutbound {
			layers = append(layers, wf.LayerALEAuthConnectV6)
		}
	}
	return layers
}

func ruleName(action wf.Action, layerID wf.LayerID, name string) string {
	switch layerID {
	case wf.LayerALEAuthConnectV4:
		return fmt.Sprintf("%s outbound %s (IPv4)", action, name)
	case wf.LayerALEAuthConnectV6:
		return fmt.Sprintf("%s outbound %s (IPv6)", action, name)
	case wf.LayerALEAuthRecvAcceptV4:
		return fmt.Sprintf("%s inbound %s (IPv4)", action, name)
	case wf.LayerALEAuthRecvAcceptV6:
		return fmt.Sprintf("%s inbound %s (IPv6)", action, name)
	}
	return ""
}

// Firewall uses the Windows Filtering Platform to implement a network firewall.
// It is not safe for concurrent use by multiple goroutines.
type Firewall struct {
	luid       uint64
	providerID wf.ProviderID
	sublayerID wf.SublayerID
	session    *wf.Session

	killswitchEnabled bool
	// killswitchRules are the rules of the killswitch.
	killswitchRules []*wf.Rule
	// permittedRoutes are the killswitch rules added for each permitted route.
	permittedRoutes map[netip.Prefix][]*wf.Rule
}

// New returns a new Firewall for the interface with the given LUID.
//
// It permits all inbound traffic on the interface, and, for the current executable
// when run by the current user, inbound UDP traffic and all outbound traffic.
// This includes traffic that Windows Firewall rules would otherwise block,
// regardless of the network category of the interface.
//
// It can also block traffic that bypasses the interface,
// see [Firewall.EnableKillswitch].
//
// The rules are removed when the Firewall is closed or the process exits.
func New(luid uint64) (_ *Firewall, err error) {
	session, err := wf.New(&wf.Options{
		Name:    "Tailscale firewall",
		Dynamic: true,
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			session.Close()
		}
	}()
	wguid, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	providerID := wf.ProviderID(wguid)
	if err := session.AddProvider(&wf.Provider{
		ID:   providerID,
		Name: "Tailscale provider",
	}); err != nil {
		return nil, err
	}
	wguid, err = windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	sublayerID := wf.SublayerID(wguid)
	if err := session.AddSublayer(&wf.Sublayer{
		ID:     sublayerID,
		Name:   "Tailscale permissive and blocking filters",
		Weight: 0,
	}); err != nil {
		return nil, err
	}
	f := &Firewall{
		luid:            luid,
		session:         session,
		providerID:      providerID,
		sublayerID:      sublayerID,
		permittedRoutes: make(map[netip.Prefix][]*wf.Rule),
	}
	if err := f.transact(f.permitTailscaleTraffic); err != nil {
		return nil, err
	}
	return f, nil
}

// permitTailscaleTraffic adds the rules that permit Tailscale traffic, see [New].
func (f *Firewall) permitTailscaleTraffic() error {
	if err := f.hardPermit("on TUN", f.matchArrivalOnTun(), directionInbound); err != nil {
		return err
	}
	if err := f.hardPermit("reauthorized on TUN", f.matchReauthorizeOnTun(), directionInbound); err != nil {
		return err
	}
	service, err := matchTailscaleService()
	if err != nil {
		return err
	}
	if err := f.hardPermit("traffic for Tailscale service", service, directionOutbound); err != nil {
		return err
	}
	serviceUDP := append(service, &wf.Match{
		Field: wf.FieldIPProtocol,
		Op:    wf.MatchTypeEqual,
		Value: wf.IPProtoUDP,
	})
	return f.hardPermit("UDP for Tailscale service", serviceUDP, directionInbound)
}

// Close removes all rules added by f.
// It is safe to call more than once.
func (f *Firewall) Close() error {
	f.killswitchEnabled = false
	f.killswitchRules = nil
	clear(f.permittedRoutes)
	return f.session.Close()
}

// EnableKillswitch blocks all traffic that does not go through the interface of f,
// other than traffic of the current executable, DNS, DHCP, NDP, loopback traffic,
// and traffic to and from the given local routes.
// If the killswitch is already enabled, it only updates the local routes.
// The changes take effect together, or not at all if it fails.
//
// It is not safe for concurrent use with other methods of f.
func (f *Firewall) EnableKillswitch(localRoutes []netip.Prefix) error {
	return f.transact(func() error {
		if !f.killswitchEnabled {
			if err := f.enable(); err != nil {
				return err
			}
			f.killswitchEnabled = true
		}
		return f.updatePermittedRoutes(localRoutes)
	})
}

// DisableKillswitch removes the rules added by [Firewall.EnableKillswitch],
// all of them or none if it fails.
func (f *Firewall) DisableKillswitch() error {
	if !f.killswitchEnabled {
		return nil
	}
	return f.transact(func() error {
		for _, r := range f.killswitchRules {
			if err := f.deleteRule(r); err != nil {
				return err
			}
		}
		f.killswitchRules = nil
		clear(f.permittedRoutes)
		f.killswitchEnabled = false
		return nil
	})
}

// transact calls fn in a WFP transaction, which it commits if fn succeeds.
// Otherwise, it aborts the transaction and restores the killswitch state of f.
func (f *Firewall) transact(fn func() error) error {
	tx, err := f.session.BeginTransaction()
	if err != nil {
		return err
	}
	defer tx.Abort()

	enabled := f.killswitchEnabled
	rules := slices.Clone(f.killswitchRules)
	routes := maps.Clone(f.permittedRoutes)
	if err = fn(); err == nil {
		err = tx.Commit()
	}
	if err != nil {
		f.killswitchEnabled = enabled
		f.killswitchRules = rules
		f.permittedRoutes = routes
	}
	return err
}

// deleteRule deletes r, unless something else already has.
func (f *Firewall) deleteRule(r *wf.Rule) error {
	err := f.session.DeleteRule(r.ID)
	if err == windows.Errno(windows.FWP_E_FILTER_NOT_FOUND) {
		return nil
	}
	return err
}

type weight uint64

const (
	weightHardPermit       weight = 16
	weightTailscaleTraffic weight = 15
	weightKnownTraffic     weight = 12
	weightCatchAll         weight = 0
)

func (f *Firewall) enable() error {
	if err := f.permitTailscaleService(weightTailscaleTraffic); err != nil {
		return fmt.Errorf("permitTailscaleService failed: %w", err)
	}

	if err := f.permitTunInterface(weightTailscaleTraffic); err != nil {
		return fmt.Errorf("permitTunInterface failed: %w", err)
	}

	if err := f.permitDNS(weightTailscaleTraffic); err != nil {
		return fmt.Errorf("permitDNS failed: %w", err)
	}

	if err := f.permitLoopback(weightTailscaleTraffic); err != nil {
		return fmt.Errorf("permitLoopback failed: %w", err)
	}

	if err := f.permitDHCPv4(weightKnownTraffic); err != nil {
		return fmt.Errorf("permitDHCPv4 failed: %w", err)
	}

	if err := f.permitDHCPv6(weightKnownTraffic); err != nil {
		return fmt.Errorf("permitDHCPv6 failed: %w", err)
	}

	if err := f.permitNDP(weightKnownTraffic); err != nil {
		return fmt.Errorf("permitNDP failed: %w", err)
	}

	/* TODO: actually evaluate if this does anything and if we need this. It's layer 2; our other rules are layer 3.
	 *  In other words, if somebody complains, try enabling it. For now, keep it off.
	 * TODO(maisem): implement this.
	err = permitHyperV(session, baseObjects, weightKnownTraffic)
	if err != nil {
		return wrapErr(err)
	}
	*/

	if err := f.blockAll(weightCatchAll); err != nil {
		return fmt.Errorf("blockAll failed: %w", err)
	}
	return nil
}

// updatePermittedRoutes adds rules to allow incoming and outgoing connections
// from the provided prefixes. It will also remove rules for routes that were
// previously added but have been removed.
// It runs in a WFP transaction.
func (f *Firewall) updatePermittedRoutes(newRoutes []netip.Prefix) error {
	var routesToAdd []netip.Prefix
	routeMap := make(map[netip.Prefix]bool)
	for _, r := range newRoutes {
		if routeMap[r] {
			continue
		}
		routeMap[r] = true
		if _, ok := f.permittedRoutes[r]; !ok {
			routesToAdd = append(routesToAdd, r)
		}
	}
	var routesToRemove []netip.Prefix
	for r := range f.permittedRoutes {
		if !routeMap[r] {
			routesToRemove = append(routesToRemove, r)
		}
	}
	for _, r := range routesToRemove {
		rules := f.permittedRoutes[r]
		for _, rule := range rules {
			if err := f.deleteRule(rule); err != nil {
				return err
			}
		}
		f.killswitchRules = slices.DeleteFunc(f.killswitchRules, func(kr *wf.Rule) bool {
			return slices.Contains(rules, kr)
		})
		delete(f.permittedRoutes, r)
	}
	for _, r := range routesToAdd {
		conditions := []*wf.Match{
			{
				Field: wf.FieldIPRemoteAddress,
				Op:    wf.MatchTypeEqual,
				Value: r,
			},
		}
		var p protocol
		if r.Addr().Is4() {
			p = protocolV4
		} else {
			p = protocolV6
		}
		name := "local route - " + r.String()
		rules, err := f.addRules(name, weightKnownTraffic, conditions, wf.ActionPermit, p, directionBoth)
		if err != nil {
			return err
		}

		multicastRules, err := f.addLinkLocalMulticastRules(p, r)
		if err != nil {
			return err
		}
		rules = append(rules, multicastRules...)

		broadcastRules, err := f.addLimitedBroadcastRules(p, r)
		if err != nil {
			return err
		}
		rules = append(rules, broadcastRules...)

		f.permittedRoutes[r] = rules
	}
	return nil
}

// addLinkLocalMulticastRules adds rules to allow inbound and outbound
// link-local multicast traffic to or from the specified network.
// It returns the added rules, or an error.
func (f *Firewall) addLinkLocalMulticastRules(p protocol, r netip.Prefix) ([]*wf.Rule, error) {
	name := "link-local multicast - " + r.String()
	conditions := matchLinkLocalMulticast(r, false)
	outboundRules, err := f.addRules(name, weightKnownTraffic, conditions, wf.ActionPermit, p, directionOutbound)
	if err != nil {
		return nil, err
	}
	conditions = matchLinkLocalMulticast(r, true)
	inboundRules, err := f.addRules(name, weightKnownTraffic, conditions, wf.ActionPermit, p, directionInbound)
	if err != nil {
		return nil, err
	}
	return append(outboundRules, inboundRules...), nil
}

// matchLinkLocalMulticast returns a list of conditions that match
// outbound or inbound link-local multicast traffic to or from the
// specified network.
func matchLinkLocalMulticast(pfx netip.Prefix, inbound bool) []*wf.Match {
	var linkLocalMulticastRange netip.Prefix
	if pfx.Addr().Is4() {
		linkLocalMulticastRange = linkLocalMulticastIPv4Range
	} else {
		linkLocalMulticastRange = linkLocalMulticastIPv6Range
	}
	var localAddr, remoteAddr netip.Prefix
	if inbound {
		localAddr, remoteAddr = linkLocalMulticastRange, pfx
	} else {
		localAddr, remoteAddr = pfx, linkLocalMulticastRange
	}
	return []*wf.Match{
		{
			Field: wf.FieldIPProtocol,
			Op:    wf.MatchTypeEqual,
			Value: wf.IPProtoUDP,
		},
		{
			Field: wf.FieldIPLocalAddress,
			Op:    wf.MatchTypeEqual,
			Value: localAddr,
		},
		{
			Field: wf.FieldIPRemoteAddress,
			Op:    wf.MatchTypeEqual,
			Value: remoteAddr,
		},
	}
}

// addLimitedBroadcastRules adds rules to allow inbound and outbound
// limited broadcast traffic to or from the specified network,
// if the network is IPv4. It returns the added rules, or an error.
func (f *Firewall) addLimitedBroadcastRules(p protocol, r netip.Prefix) ([]*wf.Rule, error) {
	if !r.Addr().Is4() {
		return nil, nil
	}
	name := "broadcast - " + r.String()
	conditions := matchLimitedBroadcast(r, false)
	outboundRules, err := f.addRules(name, weightKnownTraffic, conditions, wf.ActionPermit, p, directionOutbound)
	if err != nil {
		return nil, err
	}
	conditions = matchLimitedBroadcast(r, true)
	inboundRules, err := f.addRules(name, weightKnownTraffic, conditions, wf.ActionPermit, p, directionInbound)
	if err != nil {
		return nil, err
	}
	return append(outboundRules, inboundRules...), nil
}

// matchLimitedBroadcast returns a list of conditions that match
// outbound or inbound limited broadcast traffic to or from the
// specified network. It panics if the pfx is not IPv4.
func matchLimitedBroadcast(pfx netip.Prefix, inbound bool) []*wf.Match {
	if !pfx.Addr().Is4() {
		panic("limited broadcast is only applicable to IPv4")
	}
	var localAddr, remoteAddr netip.Prefix
	if inbound {
		localAddr, remoteAddr = limitedBroadcast, pfx
	} else {
		localAddr, remoteAddr = pfx, limitedBroadcast
	}
	return []*wf.Match{
		{
			Field: wf.FieldIPProtocol,
			Op:    wf.MatchTypeEqual,
			Value: wf.IPProtoUDP,
		},
		{
			Field: wf.FieldIPLocalAddress,
			Op:    wf.MatchTypeEqual,
			Value: localAddr,
		},
		{
			Field: wf.FieldIPRemoteAddress,
			Op:    wf.MatchTypeEqual,
			Value: remoteAddr,
		},
	}
}

func (f *Firewall) newRule(name string, w weight, layer wf.LayerID, conditions []*wf.Match, action wf.Action) (*wf.Rule, error) {
	id, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	return &wf.Rule{
		Name:       ruleName(action, layer, name),
		ID:         wf.RuleID(id),
		Provider:   f.providerID,
		Sublayer:   f.sublayerID,
		Layer:      layer,
		Weight:     uint64(w),
		Conditions: conditions,
		Action:     action,
	}, nil
}

// addRules adds killswitch rules.
func (f *Firewall) addRules(name string, w weight, conditions []*wf.Match, action wf.Action, p protocol, d direction) ([]*wf.Rule, error) {
	var rules []*wf.Rule
	for _, layer := range p.getLayers(d) {
		r, err := f.newRule(name, w, layer, conditions, action)
		if err != nil {
			return nil, err
		}
		if err := f.session.AddRule(r); err != nil {
			return nil, err
		}
		f.killswitchRules = append(f.killswitchRules, r)
		rules = append(rules, r)
	}
	return rules, nil
}

// hardPermit adds rules that permit traffic matching the conditions in the direction d.
// The permit is hard, as Windows Firewall blocks win over a soft one from another sublayer.
// The rules outweigh those of the killswitch, whose permits are soft.
func (f *Firewall) hardPermit(name string, conditions []*wf.Match, d direction) error {
	for _, layer := range protocolAll.getLayers(d) {
		r, err := f.newRule(name, weightHardPermit, layer, conditions, wf.ActionPermit)
		if err != nil {
			return err
		}
		r.HardAction = true
		if err := f.session.AddRule(r); err != nil {
			return err
		}
	}
	return nil
}

func (f *Firewall) blockAll(w weight) error {
	_, err := f.addRules("all", w, nil, wf.ActionBlock, protocolAll, directionBoth)
	return err
}

func (f *Firewall) permitNDP(w weight) error {
	// These are aliased according to:
	// https://social.msdn.microsoft.com/Forums/azure/en-US/eb2aa3cd-5f1c-4461-af86-61e7d43ccc23/filtering-icmp-by-type-code?forum=wfp
	fieldICMPType := wf.FieldIPLocalPort
	fieldICMPCode := wf.FieldIPRemotePort

	var icmpConditions = func(t, c uint16, remoteAddress any) []*wf.Match {
		conditions := []*wf.Match{
			{
				Field: wf.FieldIPProtocol,
				Op:    wf.MatchTypeEqual,
				Value: wf.IPProtoICMPV6,
			},
			{
				Field: fieldICMPType,
				Op:    wf.MatchTypeEqual,
				Value: t,
			},
			{
				Field: fieldICMPCode,
				Op:    wf.MatchTypeEqual,
				Value: c,
			},
		}
		if remoteAddress != nil {
			conditions = append(conditions, &wf.Match{
				Field: wf.FieldIPRemoteAddress,
				Op:    wf.MatchTypeEqual,
				Value: remoteAddress,
			})
		}
		return conditions
	}
	/* TODO: actually handle the hop limit somehow! The rules should vaguely be:
	 *  - icmpv6 133: must be outgoing, dst must be FF02::2/128, hop limit must be 255
	 *  - icmpv6 134: must be incoming, src must be FE80::/10, hop limit must be 255
	 *  - icmpv6 135: either incoming or outgoing, hop limit must be 255
	 *  - icmpv6 136: either incoming or outgoing, hop limit must be 255
	 *  - icmpv6 137: must be incoming, src must be FE80::/10, hop limit must be 255
	 */

	//
	// Router Solicitation Message
	// ICMP type 133, code 0. Outgoing.
	//
	conditions := icmpConditions(133, 0, linkLocalRouterMulticast)
	if _, err := f.addRules("NDP type 133", w, conditions, wf.ActionPermit, protocolV6, directionOutbound); err != nil {
		return err
	}

	//
	// Router Advertisement Message
	// ICMP type 134, code 0. Incoming.
	//
	conditions = icmpConditions(134, 0, linkLocalRange)
	if _, err := f.addRules("NDP type 134", w, conditions, wf.ActionPermit, protocolV6, directionInbound); err != nil {
		return err
	}

	//
	// Neighbor Solicitation Message
	// ICMP type 135, code 0. Bi-directional.
	//
	conditions = icmpConditions(135, 0, nil)
	if _, err := f.addRules("NDP type 135", w, conditions, wf.ActionPermit, protocolV6, directionBoth); err != nil {
		return err
	}

	//
	// Neighbor Advertisement Message
	// ICMP type 136, code 0. Bi-directional.
	//
	conditions = icmpConditions(136, 0, nil)
	if _, err := f.addRules("NDP type 136", w, conditions, wf.ActionPermit, protocolV6, directionBoth); err != nil {
		return err
	}

	//
	// Redirect Message
	// ICMP type 137, code 0. Incoming.
	//
	conditions = icmpConditions(137, 0, linkLocalRange)
	if _, err := f.addRules("NDP type 137", w, conditions, wf.ActionPermit, protocolV6, directionInbound); err != nil {
		return err
	}
	return nil
}

func (f *Firewall) permitDHCPv6(w weight) error {
	var dhcpConditions = func(remoteAddrs ...any) []*wf.Match {
		conditions := []*wf.Match{
			{
				Field: wf.FieldIPProtocol,
				Op:    wf.MatchTypeEqual,
				Value: wf.IPProtoUDP,
			},
			{
				Field: wf.FieldIPLocalAddress,
				Op:    wf.MatchTypeEqual,
				Value: linkLocalRange,
			},
			{
				Field: wf.FieldIPLocalPort,
				Op:    wf.MatchTypeEqual,
				Value: uint16(546),
			},
			{
				Field: wf.FieldIPRemotePort,
				Op:    wf.MatchTypeEqual,
				Value: uint16(547),
			},
		}
		for _, a := range remoteAddrs {
			conditions = append(conditions, &wf.Match{
				Field: wf.FieldIPRemoteAddress,
				Op:    wf.MatchTypeEqual,
				Value: a,
			})
		}
		return conditions
	}
	conditions := dhcpConditions(linkLocalDHCPMulticast, siteLocalDHCPMulticast)
	if _, err := f.addRules("DHCP request", w, conditions, wf.ActionPermit, protocolV6, directionOutbound); err != nil {
		return err
	}
	conditions = dhcpConditions(linkLocalRange)
	if _, err := f.addRules("DHCP response", w, conditions, wf.ActionPermit, protocolV6, directionInbound); err != nil {
		return err
	}
	return nil
}

func (f *Firewall) permitDHCPv4(w weight) error {
	var dhcpConditions = func(remoteAddrs ...any) []*wf.Match {
		conditions := []*wf.Match{
			{
				Field: wf.FieldIPProtocol,
				Op:    wf.MatchTypeEqual,
				Value: wf.IPProtoUDP,
			},
			{
				Field: wf.FieldIPLocalPort,
				Op:    wf.MatchTypeEqual,
				Value: uint16(68),
			},
			{
				Field: wf.FieldIPRemotePort,
				Op:    wf.MatchTypeEqual,
				Value: uint16(67),
			},
		}
		for _, a := range remoteAddrs {
			conditions = append(conditions, &wf.Match{
				Field: wf.FieldIPRemoteAddress,
				Op:    wf.MatchTypeEqual,
				Value: a,
			})
		}
		return conditions
	}
	conditions := dhcpConditions(netaddr.IPv4(255, 255, 255, 255))
	if _, err := f.addRules("DHCP request", w, conditions, wf.ActionPermit, protocolV4, directionOutbound); err != nil {
		return err
	}

	conditions = dhcpConditions()
	if _, err := f.addRules("DHCP response", w, conditions, wf.ActionPermit, protocolV4, directionInbound); err != nil {
		return err
	}
	return nil
}

func (f *Firewall) permitTunInterface(w weight) error {
	condition := []*wf.Match{
		{
			Field: wf.FieldIPLocalInterface,
			Op:    wf.MatchTypeEqual,
			Value: f.luid,
		},
	}
	if _, err := f.addRules("on TUN", w, condition, wf.ActionPermit, protocolAll, directionOutbound); err != nil {
		return err
	}
	if _, err := f.addRules("on TUN", w, f.matchArrivalOnTun(), wf.ActionPermit, protocolAll, directionInbound); err != nil {
		return err
	}
	_, err := f.addRules("reauthorized on TUN", w, f.matchReauthorizeOnTun(), wf.ActionPermit, protocolAll, directionInbound)
	return err
}

// matchArrivalOnTun returns a list of conditions that match inbound traffic
// arriving on the Tailscale interface.
func (f *Firewall) matchArrivalOnTun() []*wf.Match {
	return []*wf.Match{
		{
			Field: wf.FieldIPArrivalInterface,
			Op:    wf.MatchTypeEqual,
			Value: f.luid,
		},
	}
}

// matchReauthorizeOnTun returns a list of conditions that match inbound connections
// to the Tailscale interface that are being reauthorized, as after a policy change.
// A connection reauthorized by an outbound packet has no arrival interface,
// so [Firewall.matchArrivalOnTun] does not match it.
func (f *Firewall) matchReauthorizeOnTun() []*wf.Match {
	return []*wf.Match{
		{
			Field: wf.FieldIPLocalInterface,
			Op:    wf.MatchTypeEqual,
			Value: f.luid,
		},
		{
			Field: wf.FieldFlags,
			Op:    wf.MatchTypeFlagsAllSet,
			Value: wf.ConditionFlagIsReauthorize,
		},
	}
}

func (f *Firewall) permitLoopback(w weight) error {
	condition := []*wf.Match{
		{
			Field: wf.FieldFlags,
			Op:    wf.MatchTypeFlagsAllSet,
			Value: wf.ConditionFlagIsLoopback,
		},
	}
	_, err := f.addRules("on loopback", w, condition, wf.ActionPermit, protocolAll, directionBoth)
	return err
}

func (f *Firewall) permitDNS(w weight) error {
	conditions := []*wf.Match{
		{
			Field: wf.FieldIPRemotePort,
			Op:    wf.MatchTypeEqual,
			Value: uint16(53),
		},
		// Repeat the condition type for logical OR.
		{
			Field: wf.FieldIPProtocol,
			Op:    wf.MatchTypeEqual,
			Value: wf.IPProtoUDP,
		},
		{
			Field: wf.FieldIPProtocol,
			Op:    wf.MatchTypeEqual,
			Value: wf.IPProtoTCP,
		},
	}
	_, err := f.addRules("DNS", w, conditions, wf.ActionPermit, protocolAll, directionBoth)
	return err
}

func (f *Firewall) permitTailscaleService(w weight) error {
	conditions, err := matchTailscaleService()
	if err != nil {
		return err
	}
	_, err = f.addRules("unrestricted traffic for Tailscale service", w, conditions, wf.ActionPermit, protocolAll, directionBoth)
	return err
}

// matchTailscaleService returns a list of conditions that match traffic
// to or from the current executable run by the current user.
func matchTailscaleService() ([]*wf.Match, error) {
	currentFile, err := os.Executable()
	if err != nil {
		return nil, err
	}
	// The process may have been started with a short (8.3) path,
	// which the application ID of its traffic does not have.
	currentFile, err = longPath(currentFile)
	if err != nil {
		return nil, err
	}

	appID, err := wf.AppID(currentFile)
	if err != nil {
		return nil, fmt.Errorf("could not get app id for %q: %w", currentFile, err)
	}
	user, err := matchCurrentUser()
	if err != nil {
		return nil, err
	}
	return []*wf.Match{
		{
			Field: wf.FieldALEAppID,
			Op:    wf.MatchTypeEqual,
			Value: appID,
		},
		user,
	}, nil
}

// matchCurrentUser returns a condition that matches traffic
// of the user the current process runs as.
func matchCurrentUser() (*wf.Match, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid.String()
	sddl := fmt.Sprintf("D:(A;;CC;;;%s)", sid) // CC is FWP_ACTRL_MATCH_FILTER
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	return &wf.Match{
		Field: wf.FieldALEUserID,
		Op:    wf.MatchTypeEqual,
		Value: sd,
	}, nil
}

// longPath returns path with its short (8.3) components
// replaced with their long names.
func longPath(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetLongPathName(p, &buf[0], uint32(len(buf)))
		if err != nil {
			return "", fmt.Errorf("could not get the long path of %q: %w", path, err)
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n)
	}
}
