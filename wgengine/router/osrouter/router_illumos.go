// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package osrouter

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/set"
	"tailscale.com/wgengine/router"
)

const (
	illumosTunNewPPA  = ('T' << 16) | 0x0001 // TUNNEWPPA from <net/if_tun.h>
	illumosMaxTunUnit = 19                   // TUNMAXPPA-1; the driver has 20 PPA slots
)

func init() {
	router.HookNewUserspaceRouter.Set(func(opts router.NewOpts) (router.Router, error) {
		return newUserspaceRouter(opts.Logf, opts.Tun, opts.NetMon, opts.Health, opts.Bus)
	})
	router.HookCleanUp.Set(func(logf logger.Logf, netMon *netmon.Monitor, ifName string) {
		cleanUp(logf, ifName)
	})
	router.HookInterfaceInUse.Set(interfaceInUse)
}

type illumosRouter struct {
	logf       logger.Logf
	netMon     *netmon.Monitor
	tunname    string
	local      []netip.Prefix
	primary4   netip.Prefix
	linkLocal6 bool
	local4     netip.Addr
	local6     netip.Addr
	routes     set.Set[netip.Prefix]
}

func newUserspaceRouter(logf logger.Logf, tundev tun.Device, netMon *netmon.Monitor, _ *health.Tracker, _ *eventbus.Bus) (router.Router, error) {
	tunname, err := tundev.Name()
	if err != nil {
		return nil, err
	}

	return &illumosRouter{
		logf:    logf,
		netMon:  netMon,
		tunname: tunname,
	}, nil
}

func cmd(args ...string) *exec.Cmd {
	if len(args) == 0 {
		log.Fatalf("exec.Cmd(%#v) invalid; need argv[0]", args)
	}
	return exec.Command(args[0], args[1:]...)
}

func (r *illumosRouter) Up() error {
	// On illumos, a newly plumbed point-to-point tun interface rejects
	// "ifconfig up" until an address is assigned, so bringing the interface up
	// happens in Set when addresses are added.
	return nil
}

func firstLocalAddrs(addrs []netip.Prefix) (v4, v6 netip.Addr) {
	for _, p := range addrs {
		if p.Addr().Is4() && !v4.IsValid() {
			v4 = p.Addr()
		} else if p.Addr().Is6() && !v6.IsValid() {
			v6 = p.Addr()
		}
	}
	return v4, v6
}

func ipv4NetmaskString(bits int) string {
	m := net.CIDRMask(bits, 32)
	return fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
}

func illumosRouteArgs(op string, route netip.Prefix, gw netip.Addr) []string {
	route = route.Masked()
	if route.Addr().Is6() {
		switch route.Bits() {
		case 128:
			return []string{"/usr/sbin/route", "-n", op, "-inet6", "-host", route.Addr().String(), gw.String(), "-interface"}
		case 0:
			return []string{"/usr/sbin/route", "-n", op, "-inet6", "default", gw.String(), "-interface"}
		default:
			return []string{"/usr/sbin/route", "-n", op, "-inet6", route.String(), gw.String(), "-interface"}
		}
	}
	switch route.Bits() {
	case 32:
		return []string{"/usr/sbin/route", "-n", op, "-host", route.Addr().String(), gw.String(), "-interface"}
	case 0:
		return []string{"/usr/sbin/route", "-n", op, "default", gw.String(), "-interface"}
	default:
		return []string{"/usr/sbin/route", "-n", op, "-net", route.String(), gw.String(), "-interface"}
	}
}

func (r *illumosRouter) Set(cfg *router.Config) (reterr error) {
	if cfg == nil {
		cfg = &shutdownConfig
	}

	setErr := func(err error) {
		if reterr == nil {
			reterr = err
		}
	}

	newLocal4, newLocal6 := firstLocalAddrs(cfg.LocalAddrs)

	newRoutes := set.Set[netip.Prefix]{}
	for _, route := range cfg.Routes {
		newRoutes.Add(route.Masked())
	}

	// Delete obsolete routes (or routes whose local gateway address changed)
	// before removing old interface addresses.
	for route := range r.routes {
		oldGw := r.local4
		newGw := newLocal4
		if route.Addr().Is6() {
			oldGw = r.local6
			newGw = newLocal6
		}
		if !newRoutes.Contains(route) || oldGw != newGw {
			if oldGw.IsValid() {
				routedel := illumosRouteArgs("delete", route, oldGw)
				if out, err := cmd(routedel...).CombinedOutput(); err != nil {
					r.logf("route del failed: %v: %v\n%s", routedel, err, out)
					setErr(err)
				}
			}
			delete(r.routes, route)
		}
	}

	// Remove old interface addresses.
	for _, addr := range r.local {
		if slices.Contains(cfg.LocalAddrs, addr) {
			continue
		}
		if addr.Addr().Is6() {
			addrdel := []string{"/usr/sbin/ifconfig", r.tunname, "inet6", "removeif", addr.Addr().String()}
			if out, err := cmd(addrdel...).CombinedOutput(); err != nil {
				r.logf("addr del failed: %v: %v\n%s", addrdel, err, out)
				setErr(err)
			}
			continue
		}
		if addr == r.primary4 {
			if out, err := cmd("/usr/sbin/ifconfig", r.tunname, "down").CombinedOutput(); err != nil {
				r.logf("ifconfig down failed: %v\n%s", err, out)
				setErr(err)
			}
			if out, err := cmd("/usr/sbin/ifconfig", r.tunname, "0.0.0.0", "0.0.0.0").CombinedOutput(); err != nil {
				r.logf("ifconfig zero addr failed: %v\n%s", err, out)
				setErr(err)
			}
			r.primary4 = netip.Prefix{}
		} else {
			addrdel := []string{"/usr/sbin/ifconfig", r.tunname, "removeif", addr.Addr().String()}
			if out, err := cmd(addrdel...).CombinedOutput(); err != nil {
				r.logf("addr del failed: %v: %v\n%s", addrdel, err, out)
				setErr(err)
			}
		}
	}

	// Add new interface addresses, tracking the ones that are configured so
	// that a later Set retries any that failed.
	var installedLocal []netip.Prefix
	for _, addr := range cfg.LocalAddrs {
		if slices.Contains(r.local, addr) {
			installedLocal = append(installedLocal, addr)
			continue
		}
		if addr.Addr().Is6() {
			if !r.linkLocal6 {
				// illumos requires a link-local address on the primary IPv6
				// logical interface before global/ULA logical interfaces can be
				// added and brought up.
				llAdd := []string{"/usr/sbin/ifconfig", r.tunname, "inet6", "fe80::1/10", "fe80::2", "up"}
				if out, err := cmd(llAdd...).CombinedOutput(); err != nil {
					r.logf("ipv6 link-local add failed: %v: %v\n%s", llAdd, err, out)
					setErr(err)
					continue
				}
				r.linkLocal6 = true
			}
			addradd := []string{"/usr/sbin/ifconfig", r.tunname, "inet6", "addif", addr.String(), addr.Addr().String(), "up"}
			if out, err := cmd(addradd...).CombinedOutput(); err != nil {
				r.logf("addr add failed: %v: %v\n%s", addradd, err, out)
				setErr(err)
			} else {
				installedLocal = append(installedLocal, addr)
			}
			continue
		}
		ipStr := addr.Addr().String()
		maskStr := ipv4NetmaskString(addr.Bits())
		if !r.primary4.IsValid() {
			addradd := []string{"/usr/sbin/ifconfig", r.tunname, ipStr, ipStr, "netmask", maskStr, "up"}
			if out, err := cmd(addradd...).CombinedOutput(); err != nil {
				r.logf("addr add failed: %v: %v\n%s", addradd, err, out)
				setErr(err)
			} else {
				r.primary4 = addr
				installedLocal = append(installedLocal, addr)
			}
		} else {
			addradd := []string{"/usr/sbin/ifconfig", r.tunname, "addif", ipStr, ipStr, "netmask", maskStr, "up"}
			if out, err := cmd(addradd...).CombinedOutput(); err != nil {
				r.logf("addr add failed: %v: %v\n%s", addradd, err, out)
				setErr(err)
			} else {
				installedLocal = append(installedLocal, addr)
			}
		}
	}

	if !newLocal6.IsValid() && r.linkLocal6 {
		if out, err := cmd("/usr/sbin/ifconfig", r.tunname, "inet6", "down").CombinedOutput(); err != nil {
			r.logf("ifconfig inet6 down failed: %v\n%s", err, out)
			setErr(err)
		}
		r.linkLocal6 = false
	}

	if cfg.NewMTU > 0 {
		mtuStr := strconv.Itoa(cfg.NewMTU)
		if out, err := cmd("/usr/sbin/ifconfig", r.tunname, "mtu", mtuStr).CombinedOutput(); err != nil {
			r.logf("ipv4 mtu update failed: %v\n%s", err, out)
			setErr(err)
		}
		if r.linkLocal6 || newLocal6.IsValid() {
			if out, err := cmd("/usr/sbin/ifconfig", r.tunname, "inet6", "mtu", mtuStr).CombinedOutput(); err != nil {
				r.logf("ipv6 mtu update failed: %v\n%s", err, out)
				setErr(err)
			}
		}
	}

	// Add new routes.
	installedRoutes := set.Set[netip.Prefix]{}
	for route := range r.routes {
		installedRoutes.Add(route)
	}
	for route := range newRoutes {
		if installedRoutes.Contains(route) {
			continue
		}
		gw := newLocal4
		if route.Addr().Is6() {
			gw = newLocal6
		}
		if !gw.IsValid() {
			r.logf("route add skipped for %v: no local address for family", route)
			continue
		}
		routeadd := illumosRouteArgs("add", route, gw)
		if out, err := cmd(routeadd...).CombinedOutput(); err != nil {
			r.logf("route add failed: %v: %v\n%s", routeadd, err, out)
			setErr(err)
		} else {
			installedRoutes.Add(route)
		}
	}

	r.local = installedLocal
	r.local4 = newLocal4
	r.local6 = newLocal6
	r.routes = installedRoutes

	return reterr
}

func (r *illumosRouter) Close() error {
	_ = r.Set(nil)
	return nil
}

func parseIllumosUnit(ifName string) (int32, bool) {
	rest, ok := strings.CutPrefix(ifName, "tun")
	if !ok || rest == "" {
		return 0, false
	}
	if len(rest) > 1 && rest[0] == '0' {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 || n > illumosMaxTunUnit {
		return 0, false
	}
	return int32(n), true
}

func interfaceInUse(ifName string) bool {
	unit, ok := parseIllumosUnit(ifName)
	if !ok {
		return false
	}
	fd, err := unix.Open("/dev/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)

	ppaArg := unit
	strio := unix.Strioctl{
		Cmd:    illumosTunNewPPA,
		Timout: 0,
		Len:    int32(unsafe.Sizeof(ppaArg)),
		Dp:     (*int8)(unsafe.Pointer(&ppaArg)),
	}
	_, err = unix.IoctlSetStrioctlRetInt(fd, unix.I_STR, &strio)
	return errors.Is(err, unix.EEXIST)
}

func cleanUp(logf logger.Logf, interfaceName string) {
	if _, ok := parseIllumosUnit(interfaceName); !ok {
		return
	}
	if _, err := net.InterfaceByName(interfaceName); err != nil {
		return
	}
	for _, args := range [][]string{
		{interfaceName, "inet", "unplumb"},
		{interfaceName, "inet6", "unplumb"},
	} {
		if out, err := exec.Command("/usr/sbin/ifconfig", args...).CombinedOutput(); err != nil {
			if !strings.Contains(string(out), "no such interface") {
				logf("ifconfig %s: %v\n%s", strings.Join(args, " "), err, out)
			}
		}
	}
}
