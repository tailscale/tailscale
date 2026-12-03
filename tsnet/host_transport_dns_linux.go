// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"tailscale.com/net/dns"
)

// Published after OS DNS discovery and before application DNS installation.
// Transport resolvers may already be retrying while Server.Start completes.
type hostTransportDNSConfig struct {
	configurator dns.OSConfigurator
	base         dns.OSConfig
	underlay     func() (dns.OSConfig, error)
}

// transportDNSServers reads the underlay independently of application DNS.
// Self-referential configuration must not create a bootstrap cycle.
func (h *hostNetwork) transportDNSServers() ([]netip.AddrPort, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return h.baseDNSServers(ctx)
}

// dialTransportDNS ignores the application's resolver address. Control, DERP
// and STUN must bootstrap while the application stub still fails closed.
func (h *hostNetwork) dialTransportDNS(ctx context.Context, network, _ string) (net.Conn, error) {
	servers, err := h.baseDNSServers(ctx)
	if err != nil {
		return nil, err
	}
	// The Go resolver retries failed UDP exchanges by calling Dial again. Rotate
	// captured servers on each attempt rather than pinning retries to one dead IP.
	first := int((h.transportDNSNext.Add(1) - 1) % uint64(len(servers)))
	var failures []error
	for offset := range servers {
		conn, err := h.primary.dialer.SystemDial(ctx, network, servers[(first+offset)%len(servers)].String())
		if err == nil {
			if strings.HasPrefix(network, "udp") {
				// SystemDial wraps connections to track underlay changes. Restore
				// PacketConn's marker interface: net.Resolver otherwise sends TCP
				// length framing over this UDP socket.
				return hostTransportPacketConn{conn}, nil
			}
			return conn, nil
		}
		failures = append(failures, err)
	}
	return nil, fmt.Errorf("underlay DNS dial: %w", errors.Join(failures...))
}

// hostTransportPacketConn retains datagram framing around a connected, tracked
// SystemDial socket. This adapter never permits sending to another destination.
type hostTransportPacketConn struct{ net.Conn }

func (c hostTransportPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	return n, c.RemoteAddr(), err
}

func (c hostTransportPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr.String() != c.RemoteAddr().String() {
		return 0, errors.New("transport DNS destination changed")
	}
	return c.Write(p)
}
