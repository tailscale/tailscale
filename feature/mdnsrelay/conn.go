// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var (
	groupV4 = net.IPv4(224, 0, 0, 251)
	groupV6 = net.ParseIP("ff02::fb")
)

// multicastConn is the real [lanConn]: a UDP socket bound to the mDNS port with
// address reuse (so it coexists with the host's own mDNS responder, such as
// mDNSResponder or Avahi) and joined to the mDNS multicast group on one
// interface.
//
// Where the OS allows it, the receiving socket is bound to the multicast group
// address itself, not the wildcard. That is what keeps it from ever receiving
// unicast datagrams to the mDNS port: when sockets share a port the kernel
// delivers each unicast datagram to just one of them, and if that were ours,
// the host's own responder would never see replies to its queries. Sending is
// done by a second socket, connected to the group, because on BSD-derived
// systems a socket bound to the group address would send from it. See
// listenGroup and listenSender.
//
// Multicast loopback is left on. Injected packets must reach the host's own
// responders and resolvers, which is the whole point on a client machine. The
// consequence is that our own socket hears our own injections, which the relay
// recognizes by their hash.
type multicastConn struct {
	ifi  net.Interface
	ipv6 bool
	port int
	// wildcard is whether the socket had to be bound to the wildcard address
	// although the system could have bound the group address.
	wildcard bool
	group    net.IP
	uc       *net.UDPConn // receives; also sends if tx is nil
	tx       *net.UDPConn // sends, if uc can't; see listenSender
	p4       *ipv4.PacketConn
	p6       *ipv6.PacketConn
}

func openMulticastConn(info ifaceInfo, ipv6Family bool) (lanConn, error) {
	return openMulticastConnOn(info, ipv6Family, mdnsPort)
}

// openMulticastConnOn is openMulticastConn on an arbitrary port, so that tests
// can run without the machine's own mDNS responder taking part.
func openMulticastConnOn(info ifaceInfo, ipv6Family bool, port int) (lanConn, error) {
	ifi, err := net.InterfaceByIndex(info.Index)
	if err != nil {
		return nil, err
	}
	var wildcard bool
	var tx *net.UDPConn
	uc, err := listenGroup(ifi, ipv6Family, port)
	if err == nil {
		if tx, err = listenSender(ifi, ipv6Family, port); err != nil {
			uc.Close()
		}
	}
	if err != nil {
		// Either this system can't bind a group address (Windows), or it
		// unexpectedly failed. Use one socket bound to the wildcard address, which
		// also hears unicast datagrams meant for the host's own mDNS responder,
		// and so is a last resort. read() discards those, but the responder can't
		// get them back.
		wildcard = !errors.Is(err, errNoGroupBind)
		var err2 error
		if uc, err2 = listenWildcard(ipv6Family, port); err2 != nil {
			return nil, fmt.Errorf("listen on %s: %w", ifi.Name, err2)
		}
		tx = nil
	}
	c := &multicastConn{ifi: *ifi, ipv6: ipv6Family, port: port, uc: uc, tx: tx, wildcard: wildcard}
	if ipv6Family {
		c.group = groupV6
		c.p6 = ipv6.NewPacketConn(c.uc)
		err = c.setupV6()
	} else {
		c.group = groupV4
		c.p4 = ipv4.NewPacketConn(c.uc)
		err = c.setupV4()
	}
	if err != nil {
		c.uc.Close()
		return nil, fmt.Errorf("mDNS socket on %s: %w", ifi.Name, err)
	}
	return c, nil
}

// errNoGroupBind is returned by listenGroup on systems that can't bind a
// multicast group address.
var errNoGroupBind = errors.New("cannot bind a multicast group address on this system")

// listenWildcard binds the mDNS port on all addresses, sharing it with other
// sockets.
func listenWildcard(ipv6 bool, port int) (*net.UDPConn, error) {
	network, addr := "udp4", fmt.Sprintf("0.0.0.0:%d", port)
	if ipv6 {
		network, addr = "udp6", fmt.Sprintf("[::]:%d", port)
	}
	lc := net.ListenConfig{Control: setReuse}
	pc, err := lc.ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s %s: %w", network, addr, err)
	}
	return pc.(*net.UDPConn), nil
}

// wildcardBound reports whether the socket had to fall back to the wildcard
// address; see openMulticastConnOn.
func (c *multicastConn) wildcardBound() bool { return c.wildcard }

func (c *multicastConn) setupV4() error {
	if err := c.p4.JoinGroup(&c.ifi, &net.UDPAddr{IP: c.group}); err != nil {
		return fmt.Errorf("join group: %w", err)
	}
	// Needed to tell which interface a datagram arrived on, because the
	// socket is bound to the wildcard address and can hear other interfaces.
	if err := c.p4.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true); err != nil {
		return fmt.Errorf("set control message: %w", err)
	}
	// RFC 6762 section 11: multicast TTL 255. Best effort for the rest.
	_ = c.p4.SetMulticastInterface(&c.ifi)
	_ = c.p4.SetMulticastLoopback(true)
	_ = c.p4.SetMulticastTTL(255)
	return nil
}

func (c *multicastConn) setupV6() error {
	if err := c.p6.JoinGroup(&c.ifi, &net.UDPAddr{IP: c.group}); err != nil {
		return fmt.Errorf("join group: %w", err)
	}
	if err := c.p6.SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true); err != nil {
		return fmt.Errorf("set control message: %w", err)
	}
	_ = c.p6.SetMulticastInterface(&c.ifi)
	_ = c.p6.SetMulticastLoopback(true)
	_ = c.p6.SetMulticastHopLimit(255)
	return nil
}

func (c *multicastConn) iface() string { return c.ifi.Name }
func (c *multicastConn) v6() bool      { return c.ipv6 }

func (c *multicastConn) read(buf []byte) (int, netip.AddrPort, error) {
	for {
		var (
			n       int
			dst     net.IP
			ifIndex int
			from    net.Addr
			err     error
		)
		if c.ipv6 {
			var cm *ipv6.ControlMessage
			n, cm, from, err = c.p6.ReadFrom(buf)
			if cm != nil {
				dst, ifIndex = cm.Dst, cm.IfIndex
			}
		} else {
			var cm *ipv4.ControlMessage
			n, cm, from, err = c.p4.ReadFrom(buf)
			if cm != nil {
				dst, ifIndex = cm.Dst, cm.IfIndex
			}
		}
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		if ifIndex != 0 && ifIndex != c.ifi.Index {
			continue // heard on a different interface than ours
		}
		if dst != nil && !dst.Equal(c.group) {
			continue // unicast, or some other group
		}
		var src netip.AddrPort
		if ua, ok := from.(*net.UDPAddr); ok {
			if a, ok := netip.AddrFromSlice(ua.IP); ok {
				src = netip.AddrPortFrom(a.Unmap(), uint16(ua.Port))
			}
		}
		return n, src, nil
	}
}

func (c *multicastConn) inject(pkt []byte) error {
	if c.tx != nil {
		_, err := c.tx.Write(pkt) // connected to the group on our interface
		return err
	}
	dst := &net.UDPAddr{IP: c.group, Port: c.port}
	if c.ipv6 {
		dst.Zone = c.ifi.Name
		_, err := c.p6.WriteTo(pkt, &ipv6.ControlMessage{IfIndex: c.ifi.Index}, dst)
		return err
	}
	_, err := c.p4.WriteTo(pkt, &ipv4.ControlMessage{IfIndex: c.ifi.Index}, dst)
	return err
}

// replyUnicast sends pkt from the mDNS port directly to dst, a host on our LAN.
//
// A reply has to come from port 5353, but a socket on that port that could
// send to anyone would also be handed unicast datagrams meant for the host's
// own responder. So each reply gets a socket of its own that is connected to
// dst the moment it is bound, and so can't be handed anyone else's datagrams,
// and is closed at once.
func (c *multicastConn) replyUnicast(dst netip.AddrPort, pkt []byte) error {
	a := dst.Addr().Unmap()
	switch {
	case dst.Port() == 0 || !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback():
		return fmt.Errorf("cannot reply to %v", dst)
	case a.Is6() != c.ipv6:
		return fmt.Errorf("%v is not on this socket's address family", dst)
	case !c.onLink(a):
		// Never send to somewhere a spoofed query could point us at, and
		// a legacy asker, which has no way to be anywhere else, is on the LAN.
		return fmt.Errorf("%v is not on %s", dst, c.ifi.Name)
	}
	if c.tx != nil {
		return sendUnicastFrom(&c.ifi, c.ipv6, c.port, netip.AddrPortFrom(a, dst.Port()), pkt)
	}
	// One socket does everything here; see openMulticastConnOn.
	if a.Is6() && a.IsLinkLocalUnicast() {
		a = a.WithZone(c.ifi.Name)
	}
	_, err := c.uc.WriteToUDPAddrPort(pkt, netip.AddrPortFrom(a, dst.Port()))
	return err
}

// onLink reports whether a is on one of c's interface's networks.
func (c *multicastConn) onLink(a netip.Addr) bool {
	if a.IsLinkLocalUnicast() {
		return true
	}
	addrs, err := c.ifi.Addrs()
	if err != nil {
		return false
	}
	for _, x := range addrs {
		if ipn, ok := x.(*net.IPNet); ok && ipn.Contains(a.AsSlice()) {
			return true
		}
	}
	return false
}

func (c *multicastConn) close() error {
	if c.tx != nil {
		c.tx.Close()
	}
	return c.uc.Close()
}
