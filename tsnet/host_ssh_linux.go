// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func (h *hostNetwork) ProfileSSHPeer(ctx context.Context, host string) (ipnstate.ProfileSSHPeer, error) {
	n := h.network.load()
	if n == nil {
		return ipnstate.ProfileSSHPeer{}, net.ErrClosed
	}
	owner, ips, err := n.lookupIP(ctx, "ip", host)
	if err != nil {
		return ipnstate.ProfileSSHPeer{}, err
	}
	s := n.members[owner].server
	if n != h.network.load() {
		return ipnstate.ProfileSSHPeer{}, errors.New("owning tailnet is unavailable")
	}
	for _, ip := range ips {
		peer := sshPeerAt(s, ip)
		if !peer.Valid() {
			continue
		}
		hi := peer.Hostinfo()
		if !hi.Valid() {
			continue
		}
		keys := hi.SSH_HostKeys().AsSlice()
		if len(keys) != 0 {
			return ipnstate.ProfileSSHPeer{Profile: string(s.lb.CurrentProfile().ID()), Node: peer.Key(), IP: ip, Keys: keys}, nil
		}
	}
	return ipnstate.ProfileSSHPeer{}, errors.New("destination has no advertised SSH host keys on the owning tailnet")
}

func (h *hostNetwork) DialProfileSSH(ctx context.Context, profile string, node key.NodePublic, dst netip.AddrPort) (net.Conn, error) {
	n := h.network.load()
	if n == nil {
		return nil, net.ErrClosed
	}
	for _, m := range n.members {
		s := m.server
		if string(s.lb.CurrentProfile().ID()) != profile {
			continue
		}
		matches := func() bool {
			peer := sshPeerAt(s, dst.Addr())
			return peer.Valid() && peer.Key() == node && string(s.lb.CurrentProfile().ID()) == profile
		}
		if !matches() {
			break
		}
		conn, err := s.dialer.NetstackDialTCP(ctx, dst)
		if err != nil {
			return nil, err
		}
		if n != h.network.load() {
			conn.Close()
			return nil, errCompositionChanged
		}
		if !matches() {
			conn.Close()
			break
		}
		return conn, nil
	}
	return nil, errors.New("SSH peer no longer belongs to the selected profile")
}

func sshPeerAt(s *Server, ip netip.Addr) tailcfg.NodeView {
	if s.lb.State() == ipn.Running {
		p, ok := s.lb.PeerForIP(ip)
		if ok && !p.IsSelf && slices.ContainsFunc(p.Node.Addresses().AsSlice(), func(prefix netip.Prefix) bool { return prefix.IsSingleIP() && prefix.Addr() == ip }) {
			return p.Node
		}
	}
	return tailcfg.NodeView{}
}
