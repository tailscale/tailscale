// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn"
	"tailscale.com/util/dnsname"
)

func (h *hostNetwork) startDNS(ctx context.Context) error {
	udp, err := net.ListenPacket("udp", h.opts.DNSAddress)
	if err != nil {
		return err
	}
	tcp, err := net.Listen("tcp", h.opts.DNSAddress)
	if err != nil {
		udp.Close()
		return err
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 64)
	secondarySlots := make(chan struct{}, 32)
	udpSlots := make(chan struct{}, 64)
	tcpSlots := make(chan struct{}, 128)
	var connectionsMu sync.Mutex
	connections := map[net.Conn]bool{}
	query := func(bs []byte, family string) []byte {
		// Reserve half the shared budget for primary/default DNS, so unrouted
		// secondary app-connector answers cannot starve primary resolution.
		var question dnsmessage.Message
		if question.Unpack(bs) == nil && len(question.Questions) == 1 {
			if n := h.network.load(); n != nil {
				name, err := dnsname.ToFQDN(strings.ToLower(question.Questions[0].Name.String()))
				owner, ownerErr := n.dnsOwner(name, question.Questions[0].Type)
				if err == nil && ownerErr == nil && owner != 0 {
					select {
					case secondarySlots <- struct{}{}:
						defer func() { <-secondarySlots }()
					default:
						return hostDNSFailure(bs)
					}
				}
			}
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			return hostDNSFailure(bs)
		}
		c, cancel := context.WithTimeout(ctx, 9*time.Second)
		defer cancel()
		reply, err := h.dnsQuery(c, bs, family)
		if err != nil {
			h.opts.Logf("host DNS: %v", err)
			return hostDNSFailure(bs)
		}
		return reply
	}
	wg.Go(func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			select {
			case udpSlots <- struct{}{}:
			default:
				continue
			}
			bs := append([]byte{}, buf[:n]...)
			wg.Go(func() {
				defer func() { <-udpSlots }()
				reply := query(bs, "udp")
				limit := 512
				var q dnsmessage.Message
				if q.Unpack(bs) == nil {
					for _, e := range q.Additionals {
						if e.Header.Type == dnsmessage.TypeOPT {
							limit = int(e.Header.Class)
							if limit < 512 {
								limit = 512
							}
							if limit > 4096 {
								limit = 4096
							}
						}
					}
				}
				if len(reply) > limit {
					reply = hostDNSFailure(bs)
					if len(reply) > 3 {
						reply[2] |= 2
						reply[3] &= 0xf0
					}
				}
				_, _ = udp.WriteTo(reply, from)
			})
		}
	})
	wg.Go(func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			select {
			case tcpSlots <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			connectionsMu.Lock()
			connections[conn] = true
			connectionsMu.Unlock()
			wg.Go(func() {
				defer func() { <-tcpSlots; connectionsMu.Lock(); delete(connections, conn); connectionsMu.Unlock() }()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				var size [2]byte
				for {
					if _, err := io.ReadFull(conn, size[:]); err != nil {
						return
					}
					bs := make([]byte, binary.BigEndian.Uint16(size[:]))
					if _, err := io.ReadFull(conn, bs); err != nil {
						return
					}
					reply := query(bs, "tcp")
					binary.BigEndian.PutUint16(size[:], uint16(len(reply)))
					if _, err := conn.Write(append(size[:], reply...)); err != nil {
						return
					}
				}
			})
		}
	})
	h.dnsClose = func() {
		udp.Close()
		tcp.Close()
		connectionsMu.Lock()
		for c := range connections {
			_ = c.Close()
		}
		connectionsMu.Unlock()
		wg.Wait()
	}
	return nil
}
func hostDNSFailure(bs []byte) []byte {
	var q dnsmessage.Message
	if q.Unpack(bs) != nil {
		return nil
	}
	q.Header = dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired, RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure}
	q.Answers = nil
	q.Authorities = nil
	q.Additionals = nil
	b, _ := q.Pack()
	return b
}

var errHostDNSOwnershipChanged = errors.New("host DNS ownership changed during query")

type hostDNSSelection struct {
	owner     int
	system    bool
	bootstrap bool
}

// selectDNS keeps underlay permission separate from profile ownership. Control
// bootstrap is the only exception to unknown saved DNS ownership.
func (h *hostNetwork) selectDNS(n *Network, name dnsname.FQDN, qtype dnsmessage.Type) (hostDNSSelection, error) {
	policies := n.dnsPolicies()
	owner, err := n.dnsOwnerWithPolicies(name, qtype, policies)
	if errors.Is(err, errUnknownDNSOwner) && h.isControlDNS(name) {
		return hostDNSSelection{system: true, bootstrap: true}, nil
	}
	if err != nil {
		return hostDNSSelection{}, err
	}
	selection := hostDNSSelection{owner: owner}
	if owner != 0 {
		return selection, nil
	}
	if qtype == dnsmessage.TypePTR {
		if ip := networkReverseIP(name); ip.IsValid() && len(n.IPRoute(ip).Candidates) != 0 {
			return selection, nil
		}
	}
	policy := policies[0]
	selection.system = !policy.defaultRoute && !policyOwnsName(policy, name) && !n.dnsAuthority().server.hasConfiguredDNSRoute(name)
	return selection, nil
}

func (h *hostNetwork) validateDNSSelection(n *Network, name dnsname.FQDN, qtype dnsmessage.Type, selection hostDNSSelection) error {
	current, err := h.selectDNS(n, name, qtype)
	if err != nil || current != selection {
		return errHostDNSOwnershipChanged
	}
	return nil
}

func (h *hostNetwork) dnsQuery(ctx context.Context, bs []byte, family string) ([]byte, error) {
	var q dnsmessage.Message
	if err := q.Unpack(bs); err != nil {
		return nil, err
	}
	if q.Response || q.OpCode != 0 || len(q.Questions) != 1 || q.Questions[0].Class != dnsmessage.ClassINET {
		return nil, errors.New("unsupported DNS query")
	}
	n := h.network.load()
	if n == nil {
		return nil, errors.New("network unavailable")
	}
	preferred := n.preferred.Load()
	name, err := dnsname.ToFQDN(strings.ToLower(q.Questions[0].Name.String()))
	if err != nil {
		return nil, err
	}
	selection, err := h.selectDNS(n, name, q.Questions[0].Type)
	if err != nil {
		return nil, err
	}
	var reply []byte
	owner := selection.owner
	s := n.members[owner].server
	if selection.system {
		// Bootstrap through the captured pre-VPN resolvers only when the primary
		// has no configured DNS route. A filtered or failed routed answer never
		// switches to these resolvers.
		reply, err = h.queryBaseDNS(ctx, bs, family)
		if err != nil {
			return nil, err
		}
	} else {
		if snapshot := n.members[owner].snapshot(); snapshot == nil || snapshot.NetMap == nil {
			return nil, errPendingDNSOwner
		}
		reply, err = n.queryDNSWith(ctx, owner, name, q.Questions[0].Type, func(ctx context.Context, s *Server) ([]byte, error) {
			// The native forwarder can modify the EDNS buffer size in place.
			return s.sys.DNSManager.Get().Query(ctx, bytes.Clone(bs), family, netip.MustParseAddrPort("127.0.0.1:0"))
		})
		if err != nil {
			return nil, err
		}
	}
	// Membership and preference may change while the upstream query runs.
	// An old snapshot must not approve an address for newly installed routes.
	if h.network.load() != n || n.preferred.Load() != preferred {
		return nil, errors.New("profile network changed during DNS query")
	}
	if err := h.validateDNSSelection(n, name, q.Questions[0].Type, selection); err != nil {
		return nil, err
	}
	// A UDP truncation is an instruction to retry over TCP, not a set of
	// addresses we can safely publish. Return only the original question.
	if len(reply) >= 4 && reply[2]&2 != 0 {
		if family == "tcp" {
			return nil, errors.New("truncated host TCP DNS response")
		}
		q.Header = dnsmessage.Header{ID: q.ID, Response: true, Truncated: true, RecursionDesired: q.RecursionDesired, RecursionAvailable: true}
		q.Answers, q.Authorities, q.Additionals = nil, nil, nil
		return q.Pack()
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(reply); err != nil {
		return nil, err
	}
	// Wait for app-connector routes before installing them and validating the
	// reply against actual local addresses. Local-table routes can override the
	// coordinated table even when IPRoute selected the DNS owner.
	unroutable := map[netip.Addr]bool{}
	if owner != 0 {
		waitCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		var wg sync.WaitGroup
		var mu sync.Mutex
		seen := map[netip.Addr]bool{}
		for _, rr := range answer.Answers {
			ip := hostDNSResourceIP(rr)
			if !ip.IsValid() || seen[ip] {
				continue
			}
			seen[ip] = true
			// Cap work per query independently of the upstream response size.
			if len(seen) > 32 {
				mu.Lock()
				unroutable[ip] = true
				mu.Unlock()
				continue
			}
			wg.Go(func() {
				if err := waitNetworkRoute(waitCtx, s, ip); err != nil {
					mu.Lock()
					unroutable[ip] = true
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		cancel()
	}
	var addresses []netip.Addr
	seenAddresses := map[netip.Addr]bool{}
	collect := func(ip netip.Addr) bool {
		if ip.IsValid() && !seenAddresses[ip] {
			addresses = append(addresses, ip)
			seenAddresses[ip] = true
		}
		return true
	}
	for _, section := range [][]dnsmessage.Resource{answer.Answers, answer.Authorities, answer.Additionals} {
		for _, rr := range section {
			collect(hostDNSResourceIP(rr))
			hostDNSHintsSafe(rr, collect)
		}
	}
	if q.Questions[0].Type == dnsmessage.TypePTR {
		collect(networkReverseIP(name))
	}
	if err := h.waitDNSRouting(ctx, n, owner, addresses, unroutable); err != nil {
		return nil, err
	}
	validationState := h.routing.Load()
	validationEpoch := h.routeEpoch.Load()
	allowed := map[netip.Addr]bool{}
	for _, ip := range addresses {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		allowed[ip] = !unroutable[ip] && h.hostIPMatchesOwner(n, ip, owner)
	}
	if h.network.load() != n || n.preferred.Load() != preferred {
		return nil, errors.New("profile network changed during DNS query")
	}
	if err := h.validateDNSSelection(n, name, q.Questions[0].Type, selection); err != nil {
		return nil, err
	}
	if q.Questions[0].Type == dnsmessage.TypePTR {
		if ip := networkReverseIP(name); ip.IsValid() && !allowed[ip] {
			return nil, errors.New("reverse DNS conflicts with host address ownership")
		}
	}
	// Also inspect glue: address records in additional sections must not bypass
	// ownership checks when a client consumes an SRV response, for example.
	for _, section := range []*[]dnsmessage.Resource{&answer.Answers, &answer.Authorities, &answer.Additionals} {
		filtered := (*section)[:0]
		for _, rr := range *section {
			if !hostDNSHintsSafe(rr, func(ip netip.Addr) bool { return allowed[ip] }) {
				answer.AuthenticData = false
				continue
			}
			if ip := hostDNSResourceIP(rr); ip.IsValid() && !allowed[ip] {
				answer.AuthenticData = false
				continue
			}
			filtered = append(filtered, rr)
		}
		*section = filtered
	}
	if h.network.load() != n || n.preferred.Load() != preferred {
		return nil, errors.New("profile network changed during DNS query")
	}
	if len(addresses) != 0 && (validationEpoch%2 != 0 || h.routeEpoch.Load() != validationEpoch || h.routing.Load() != validationState) {
		return nil, errors.New("host routing changed during DNS validation")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	answer.ID = q.ID
	answer.Questions = q.Questions
	return answer.Pack()
}

// hostDNSHintsSafe checks the typed resources produced by the wire parser,
// preserving unrelated service parameters such as ECH and ALPN.
func hostDNSHintsSafe(rr dnsmessage.Resource, allowed func(netip.Addr) bool) bool {
	var params []dnsmessage.SVCParam
	switch rr.Header.Type {
	case dnsmessage.TypeSVCB:
		resource, ok := rr.Body.(*dnsmessage.SVCBResource)
		if !ok {
			return false
		}
		params = resource.Params
	case dnsmessage.TypeHTTPS:
		resource, ok := rr.Body.(*dnsmessage.HTTPSResource)
		if !ok {
			return false
		}
		params = resource.Params
	default:
		return true
	}
	previous := -1
	for _, param := range params {
		if int(param.Key) <= previous {
			return false
		}
		previous = int(param.Key)
		width := 0
		if param.Key == dnsmessage.SVCParamIPv4Hint {
			width = 4
		}
		if param.Key == dnsmessage.SVCParamIPv6Hint {
			width = 16
		}
		if width == 0 {
			continue
		}
		if len(param.Value) == 0 || len(param.Value)%width != 0 {
			return false
		}
		for offset := 0; offset < len(param.Value); offset += width {
			ip, _ := netip.AddrFromSlice(param.Value[offset : offset+width])
			if !allowed(ip.Unmap()) {
				return false
			}
		}
	}
	return true
}

func hostDNSResourceIP(rr dnsmessage.Resource) netip.Addr {
	switch body := rr.Body.(type) {
	case *dnsmessage.AResource:
		return netip.AddrFrom4(body.A)
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(body.AAAA)
	}
	return netip.Addr{}
}

// queryBaseDNS accepts only a successful exchange, even if a failed transport
// supplied bytes. Keeping this boundary separate also permits userspace tests.
func (h *hostNetwork) queryBaseDNS(ctx context.Context, bs []byte, family string) ([]byte, error) {
	var reply []byte
	var err error
	// Production publishes this before starting the DNS stub. Initialize it
	// lazily as well for direct helpers that do not run ServeHost.
	if h.transportDNS.Load() == nil {
		h.transportDNS.CompareAndSwap(nil, &hostTransportDNSConfig{configurator: h.dns, base: h.base})
	}
	servers, err := h.baseDNSServers(ctx)
	if err != nil {
		return nil, err
	}
	for _, addr := range servers {
		attempt, cancel := context.WithTimeout(ctx, 2*time.Second)
		reply, err = h.hostDNSExchange(attempt, addr.String(), bs, family)
		cancel()
		if err == nil {
			break
		}
	}
	if err != nil || len(reply) == 0 {
		return nil, errors.New("primary DNS has no upstream or captured base resolver")
	}
	return reply, nil
}

func (h *hostNetwork) hostDNSExchange(ctx context.Context, address string, q []byte, family string) ([]byte, error) {
	if family == "udp" {
		reply, err := h.hostDNSExchangeOn(ctx, address, q, "udp")
		if err != nil || reply[2]&2 == 0 {
			return reply, err
		}
	}
	return h.hostDNSExchangeOn(ctx, address, q, "tcp")
}

func (h *hostNetwork) hostDNSExchangeOn(ctx context.Context, address string, q []byte, family string) ([]byte, error) {
	c, err := h.primary.dialer.SystemDial(ctx, family, address)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(deadline)
	}
	var reply []byte
	if family == "tcp" {
		packet := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
		if _, err := c.Write(append(packet, q...)); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(c, packet); err != nil {
			return nil, err
		}
		reply = make([]byte, binary.BigEndian.Uint16(packet))
		if _, err := io.ReadFull(c, reply); err != nil {
			return nil, err
		}
	} else {
		if _, err := c.Write(q); err != nil {
			return nil, err
		}
		reply = make([]byte, 65535)
		n, err := c.Read(reply)
		if err != nil {
			return nil, err
		}
		reply = reply[:n]
	}
	if err := validateHostDNSReply(q, reply); err != nil {
		return nil, err
	}
	if family == "tcp" && reply[2]&2 != 0 {
		return nil, errors.New("truncated base resolver TCP response")
	}
	return reply, nil
}

func validateHostDNSReply(query, reply []byte) error {
	var q, r dnsmessage.Message
	if q.Unpack(query) != nil || r.Unpack(reply) != nil || !r.Response || r.ID != q.ID || r.OpCode != q.OpCode || len(r.Questions) != len(q.Questions) {
		return fmt.Errorf("invalid base resolver response")
	}
	for i, a := range q.Questions {
		b := r.Questions[i]
		if !strings.EqualFold(a.Name.String(), b.Name.String()) || a.Type != b.Type || a.Class != b.Class {
			return fmt.Errorf("mismatched base resolver question")
		}
	}
	return nil
}

// isControlDNS permits only the explicit saved control hosts while an older
// catalog without ownership metadata is being restored. No application names
// may escape through another identity during that bootstrap interval.
func (h *hostNetwork) isControlDNS(name dnsname.FQDN) bool {
	for _, profile := range h.primary.lb.ListProfiles() {
		control := profile.ControlURL()
		if control == "" {
			control = ipn.DefaultControlURL
		}
		parsed, err := url.Parse(control)
		if err != nil {
			continue
		}
		if strings.EqualFold(parsed.Hostname()+".", name.WithTrailingDot()) {
			return true
		}
	}
	return false
}

// hostDNSPolicies also intercepts ownership whose runtime is not yet attached.
// Unknown inventory temporarily captures all names; dnsQuery permits only the
// explicit control bootstrap exceptions until discovery completes.
func (n *Network) hostDNSPolicies() []networkPolicy { return n.hostDNSPoliciesFrom(n.policies()) }

func (n *Network) hostDNSPoliciesFrom(active []networkPolicy) []networkPolicy {
	policies := n.dnsPoliciesFrom(active)
	for _, pending := range n.pending {
		if pending.unknown {
			policies[0].defaultRoute = true
		}
	}
	return policies
}
