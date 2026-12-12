// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
)

func init() {
	addIP = addIPLinux
}

// addIPLinux adds pfx to the VM's primary non-loopback ethernet interface.
// For IPv6 addresses, IFA_F_NODAD is set so the address is immediately usable.
func addIPLinux(pfx netip.Prefix) error {
	links, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("LinkList: %w", err)
	}
	var target netlink.Link
	for _, link := range links {
		attrs := link.Attrs()
		if attrs.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.HasPrefix(attrs.Name, "tailscale") || strings.HasPrefix(attrs.Name, "sit") {
			continue
		}
		if attrs.Flags&net.FlagUp != 0 {
			target = link
			break
		}
	}
	if target == nil {
		return fmt.Errorf("no up non-loopback network interface found")
	}
	ipNet := &net.IPNet{
		IP:   pfx.Addr().AsSlice(),
		Mask: net.CIDRMask(pfx.Bits(), pfx.Addr().BitLen()),
	}
	addr := &netlink.Addr{IPNet: ipNet}
	if pfx.Addr().Is6() {
		addr.Flags = unix.IFA_F_NODAD
	}
	if err := netlink.AddrAdd(target, addr); err != nil {
		return fmt.Errorf("AddrAdd(%s, %s): %w", target.Attrs().Name, pfx, err)
	}
	return nil
}
