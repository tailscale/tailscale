// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"net"
	"net/netip"
	"reflect"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
)

type hostRouteKey struct {
	family, table, metric int
	prefix                netip.Prefix
}

func hostRouteKernelKey(r netlink.Route) hostRouteKey {
	family := r.Family
	var prefix netip.Prefix
	if r.Dst != nil {
		addr, _ := netip.AddrFromSlice(r.Dst.IP)
		addr = addr.Unmap()
		bits, _ := r.Dst.Mask.Size()
		prefix = netip.PrefixFrom(addr, bits).Masked()
		if addr.Is4() {
			family = unix.AF_INET
		} else {
			family = unix.AF_INET6
		}
	} else if family == unix.AF_INET6 {
		prefix = netip.MustParsePrefix("::/0")
	} else {
		family = unix.AF_INET
		prefix = netip.MustParsePrefix("0.0.0.0/0")
	}
	metric := r.Priority
	// Linux supplies this default IPv6 metric when the requested metric is 0.
	if family == unix.AF_INET6 && prefix.Bits() == 0 && metric == 0 {
		metric = 1024
	}
	return hostRouteKey{family: family, table: r.Table, metric: metric, prefix: prefix}
}

// Compare the whole route, including encapsulation and metrics. A subset
// comparison can turn a cached inventory into permission to retain a different
// forwarding policy. Normalize only representations supplied by the kernel.
func hostRouteKernelSame(a, b netlink.Route) bool {
	if hostRouteKernelKey(a) != hostRouteKernelKey(b) {
		return false
	}
	return reflect.DeepEqual(normalizeHostKernelRoute(a), normalizeHostKernelRoute(b))
}

func normalizeHostKernelRoute(r netlink.Route) netlink.Route {
	key := hostRouteKernelKey(r)
	r.Family, r.Priority, r.Dst = key.family, key.metric, prefixIPNet(key.prefix)
	if r.Type == 0 {
		r.Type = unix.RTN_UNICAST
	}
	// Linux reports device-independent IPv6 blackholes on loopback.
	if r.Family == unix.AF_INET6 && r.Type == unix.RTN_BLACKHOLE && r.LinkIndex == 1 {
		r.LinkIndex = 0
	}
	normalizeIP := func(ip net.IP) net.IP {
		if len(ip) == 0 {
			return nil
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			return net.IP(addr.Unmap().AsSlice())
		}
		return ip
	}
	r.Src, r.Gw = normalizeIP(r.Src), normalizeIP(r.Gw)
	if len(r.MultiPath) == 0 {
		r.MultiPath = nil
	}
	return r
}
