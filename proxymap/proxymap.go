// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package proxymap contains a mapping table for ephemeral localhost ports used
// by tailscaled on behalf of remote Tailscale IPs for proxied connections.
package proxymap

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"tailscale.com/syncs"
	"tailscale.com/types/nettype"
	"tailscale.com/util/mak"
)

// Mapper tracks which localhost ip:ports correspond to which remote Tailscale
// IPs for connections proxied by tailscaled.
//
// This is then used (via the WhoIsIPPort method) by localhost applications to
// ask tailscaled (via the LocalAPI WhoIs method) the Tailscale identity that a
// given localhost:port corresponds to.
type Mapper struct {
	mu syncs.Mutex

	// m holds the mapping from localhost IP:ports to Tailscale IPs. It is
	// keyed first by the protocol ("tcp" or "udp"), then by the IP:port.
	//
	// +checklocks:mu
	m map[mappingKey]netip.Addr
}

// String returns a human-readable representation of the current mappings.
func (m *Mapper) String() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.m) == 0 {
		return "no mappings"
	}
	var sb strings.Builder
	for k, v := range m.m {
		fmt.Fprintf(&sb, "%v/%v=>%v\n", k.proto, k.ap, v)
	}
	return sb.String()
}

type mappingKey struct {
	proto string
	ap    netip.AddrPort
}

// RegisterIPPortIdentity registers a given node (identified by its
// Tailscale IP) as temporarily having the given IP:port for whois lookups.
//
// The IP:port is generally a localhost IP and an ephemeral port, used
// while proxying connections to localhost when tailscaled is running
// in netstack mode.
//
// The proto is the network protocol that is being proxied; it must be "tcp" or
// "udp" (not e.g. "tcp4", "udp6", etc.)
func (m *Mapper) RegisterIPPortIdentity(proto string, ipport netip.AddrPort, tsIP netip.Addr) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := mappingKey{proto, ipport}
	if v, ok := m.m[k]; ok {
		return fmt.Errorf("proxymap: RegisterIPPortIdentity: already registered: %v/%v=>%v", k.proto, k.ap, v)
	}
	mak.Set(&m.m, k, tsIP)
	return nil
}

// UnregisterIPPortIdentity removes a temporary IP:port registration
// made previously by RegisterIPPortIdentity.
func (m *Mapper) UnregisterIPPortIdentity(proto string, ipport netip.AddrPort) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := mappingKey{proto, ipport}
	delete(m.m, k) // safe to delete from a nil map
}

// RegisterConn registers tsIP as the identity for c's local IP:port under proto
// and returns a [net.Conn] whose Close unregisters the mapping before closing c.
//
// Unregistering before closing c keeps the kernel holding c's local port until
// the mapping is removed, even when a caller such as pipetcp.Pipe closes the
// connection directly before deferred cleanup runs. If c implements
// [nettype.TCPWriteCloser], the returned wrapper preserves CloseWrite.
func (m *Mapper) RegisterConn(proto string, c net.Conn, tsIP netip.Addr) (net.Conn, error) {
	ap, err := connLocalAddrPort(proto, c)
	if err != nil {
		return nil, err
	}
	if err := m.RegisterIPPortIdentity(proto, ap, tsIP); err != nil {
		return nil, err
	}
	u := &unregisterOnCloseConn{
		Conn: c,
		m:    m,
		k:    mappingKey{proto, ap},
	}
	if hc, ok := c.(nettype.TCPWriteCloser); ok {
		return &unregisterOnCloseTCPConn{
			unregisterOnCloseConn: u,
			TCPWriteCloser:        hc,
		}, nil
	}
	return u, nil
}

func connLocalAddrPort(proto string, c net.Conn) (netip.AddrPort, error) {
	var ap netip.AddrPort
	switch la := c.LocalAddr().(type) {
	case *net.TCPAddr:
		if proto == "tcp" {
			ap = la.AddrPort()
		}
	case *net.UDPAddr:
		if proto == "udp" {
			ap = la.AddrPort()
		}
	}
	if !ap.IsValid() || ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("proxymap: unsupported or invalid local address %v (%T) for %q", c.LocalAddr(), c.LocalAddr(), proto)
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

type unregisterOnCloseConn struct {
	net.Conn
	once sync.Once
	m    *Mapper
	k    mappingKey
}

func (c *unregisterOnCloseConn) Close() error {
	c.once.Do(func() {
		c.m.UnregisterIPPortIdentity(c.k.proto, c.k.ap)
	})
	return c.Conn.Close()
}

type unregisterOnCloseTCPConn struct {
	*unregisterOnCloseConn
	nettype.TCPWriteCloser
}

var whoIsSleeps = [...]time.Duration{
	0,
	10 * time.Millisecond,
	20 * time.Millisecond,
	50 * time.Millisecond,
	100 * time.Millisecond,
}

// WhoIsIPPort looks up an IP:port in the temporary registrations,
// and returns a matching Tailscale IP, if it exists.
func (m *Mapper) WhoIsIPPort(proto string, ipport netip.AddrPort) (tsIP netip.Addr, ok bool) {
	// We currently have a registration race,
	// https://github.com/tailscale/tailscale/issues/1616,
	// so loop a few times for now waiting for the registration
	// to appear.
	// TODO(bradfitz,namansood): remove this once #1616 is fixed.
	k := mappingKey{proto, ipport}
	for _, d := range whoIsSleeps {
		time.Sleep(d)
		m.mu.Lock()
		tsIP, ok := m.m[k]
		m.mu.Unlock()
		if ok {
			return tsIP, true
		}
	}
	return tsIP, false
}
