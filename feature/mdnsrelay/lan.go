// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package mdnsrelay

import (
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"

	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
)

// lanConn is a multicast socket joined to the mDNS group on one network
// interface, for one IP family.
type lanConn interface {
	// iface returns the name of the network interface.
	iface() string

	// v6 reports whether this is the IPv6 (ff02::fb) socket.
	v6() bool

	// read blocks until the next datagram addressed to the mDNS group that
	// arrived on this connection's interface, and copies it into buf.
	// It returns an error once the connection is closed.
	read(buf []byte) (n int, src netip.AddrPort, err error)

	// inject multicasts pkt onto the interface, sourced from the mDNS port.
	inject(pkt []byte) error

	// replyUnicast sends pkt as a direct datagram, from the mDNS port, to dst
	// on this interface's network. It's for answering legacy queries, and
	// refuses to send to a host that isn't on that network.
	replyUnicast(dst netip.AddrPort, pkt []byte) error

	close() error
}

// ifaceInfo is the subset of a network interface that decides whether we
// run mDNS on it.
type ifaceInfo struct {
	Name  string
	Index int
	Flags net.Flags
	Addrs []netip.Prefix

	// Enslaved is whether it's a port of a bridge or bond, which carries the
	// traffic of its ports itself. See isEnslaved.
	Enslaved bool
}

// listIfaces returns the machine's network interfaces.
//
// It asks netmon, as the rest of tailscaled does, rather than net.Interfaces,
// because on Android that is denied to apps and netmon has the workaround.
func listIfaces() ([]ifaceInfo, error) {
	ifs, err := netmon.GetInterfaceList()
	if err != nil {
		return nil, err
	}
	ret := make([]ifaceInfo, 0, len(ifs))
	for _, ni := range ifs {
		if ni.Interface == nil {
			continue
		}
		info := ifaceInfo{Name: ni.Name, Index: ni.Index, Flags: ni.Flags, Enslaved: isEnslaved(ni.Name)}
		addrs, err := ni.Addrs()
		if err != nil {
			continue // interface disappeared underneath us
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
					ones, _ := ipn.Mask.Size()
					info.Addrs = append(info.Addrs, netip.PrefixFrom(ip.Unmap(), ones))
				}
			}
		}
		ret = append(ret, info)
	}
	return ret, nil
}

// lanID identifies the network that the interface is on, as far as its own
// addresses tell: its IPv4 addresses and its IPv6 link-local ones. Those change
// when the machine joins another network, and (unlike its other IPv6
// addresses, which are renewed every so often) only then.
func (i ifaceInfo) lanID() string {
	var ids []string
	for _, p := range i.Addrs {
		if a := p.Addr(); a.Is4() || a.IsLinkLocalUnicast() {
			ids = append(ids, p.String())
		}
	}
	slices.Sort(ids)
	return strings.Join(ids, ",")
}

// usable reports which IP families of the interface we should relay mDNS on.
//
// We want real link-layer networks that carry mDNS between hosts. That
// excludes loopback, point-to-point links (which is also what Tailscale's own
// TUN interface looks like, and where mDNS responders refuse to run anyway)
// and anything that isn't up and multicast capable. As a backstop against
// forwarding Tailscale traffic to itself, we also skip any interface that
// carries a Tailscale address.
func (i ifaceInfo) usable() (v4, v6 bool) {
	const want = net.FlagUp | net.FlagMulticast
	if i.Flags&want != want || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
		return false, false
	}
	if i.Enslaved {
		return false, false
	}
	if runtime.GOOS == "darwin" && isAppleInternalIface(i.Name) {
		return false, false
	}
	for _, p := range i.Addrs {
		if tsaddr.IsTailscaleIP(p.Addr()) {
			return false, false
		}
	}
	for _, p := range i.Addrs {
		a := p.Addr()
		switch {
		case a.Is4():
			v4 = true
		case a.Is6() && a.IsLinkLocalUnicast():
			// IPv6 mDNS is link-local scoped, so it needs a link-local
			// address on the interface.
			v6 = true
		}
	}
	return v4, v6
}

// isAppleInternalIface reports whether name is one of macOS's private
// interfaces. They are peer-to-peer radios (AirDrop, Continuity, Wi-Fi Direct)
// and internal plumbing, not LANs: injecting tailnet service announcements
// there would advertise them to any device that happens to be nearby.
func isAppleInternalIface(name string) bool {
	for _, p := range []string{"awdl", "llw", "anpi", "ap", "gif", "stf", "utun", "ipsec", "XHC"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
