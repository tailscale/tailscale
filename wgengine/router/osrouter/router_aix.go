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
	"syscall"

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/set"
	"tailscale.com/wgengine/router"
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

type aixRouter struct {
	logf    logger.Logf
	netMon  *netmon.Monitor
	tunname string
	local   []netip.Prefix
	local4  netip.Addr
	local6  netip.Addr
	routes  set.Set[netip.Prefix]
}

func newUserspaceRouter(logf logger.Logf, tundev tun.Device, netMon *netmon.Monitor, _ *health.Tracker, _ *eventbus.Bus) (router.Router, error) {
	tunname, err := tundev.Name()
	if err != nil {
		return nil, err
	}

	return &aixRouter{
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

func (r *aixRouter) Up() error {
	ifup := []string{"/usr/sbin/ifconfig", r.tunname, "up"}
	if out, err := cmd(ifup...).CombinedOutput(); err != nil {
		r.logf("running ifconfig up failed: %v\n%s", err, out)
		return err
	}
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

func aixRouteAddArgs(route netip.Prefix, gw netip.Addr) []string {
	route = route.Masked()
	if route.Addr().Is6() {
		// AIX IPv6 routes over an Ethernet TAP interface require -cloning so
		// the kernel performs Neighbor Discovery for individual destinations.
		switch route.Bits() {
		case 128:
			return []string{"/usr/sbin/route", "-q", "-n", "add", "-inet6", "-host", route.Addr().String(), "-cloning", "-interface", gw.String()}
		case 0:
			return []string{"/usr/sbin/route", "-q", "-n", "add", "-inet6", "default", "-cloning", "-interface", gw.String()}
		default:
			return []string{"/usr/sbin/route", "-q", "-n", "add", "-inet6", "-net", route.String(), "-cloning", "-interface", gw.String()}
		}
	}
	switch route.Bits() {
	case 32:
		return []string{"/usr/sbin/route", "-q", "-n", "add", "-host", route.Addr().String(), "-interface", gw.String()}
	default:
		return []string{"/usr/sbin/route", "-q", "-n", "add", "-net", route.String(), "-interface", gw.String()}
	}
}

func aixRouteDelArgs(route netip.Prefix, ifName string) []string {
	route = route.Masked()
	if route.Addr().Is6() {
		switch route.Bits() {
		case 128:
			return []string{"/usr/sbin/route", "-q", "-n", "delete", "-inet6", "-host", route.Addr().String(), "-if", ifName}
		case 0:
			return []string{"/usr/sbin/route", "-q", "-n", "delete", "-inet6", "default", "-if", ifName}
		default:
			return []string{"/usr/sbin/route", "-q", "-n", "delete", "-inet6", "-net", route.String(), "-if", ifName}
		}
	}
	switch route.Bits() {
	case 32:
		return []string{"/usr/sbin/route", "-q", "-n", "delete", "-host", route.Addr().String(), "-if", ifName}
	default:
		return []string{"/usr/sbin/route", "-q", "-n", "delete", "-net", route.String(), "-if", ifName}
	}
}

func (r *aixRouter) Set(cfg *router.Config) (reterr error) {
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
			routedel := aixRouteDelArgs(route, r.tunname)
			if out, err := cmd(routedel...).CombinedOutput(); err != nil {
				r.logf("route del failed: %v: %v\n%s", routedel, err, out)
				setErr(err)
			}
			delete(r.routes, route)
		}
	}

	// Remove old interface addresses.
	for _, addr := range r.local {
		if slices.Contains(cfg.LocalAddrs, addr) {
			continue
		}
		var addrdel []string
		if addr.Addr().Is6() {
			addrdel = []string{"/usr/sbin/ifconfig", r.tunname, "inet6", addr.String(), "delete"}
		} else {
			addrdel = []string{"/usr/sbin/ifconfig", r.tunname, "inet", addr.Addr().String(), "delete"}
		}
		if out, err := cmd(addrdel...).CombinedOutput(); err != nil {
			r.logf("addr del failed: %v: %v\n%s", addrdel, err, out)
			setErr(err)
		}
	}

	// Add new interface addresses.
	for _, addr := range cfg.LocalAddrs {
		if slices.Contains(r.local, addr) {
			continue
		}
		var addradd []string
		if addr.Addr().Is6() {
			addradd = []string{"/usr/sbin/ifconfig", r.tunname, "inet6", addr.String(), "alias", "up"}
		} else {
			addradd = []string{"/usr/sbin/ifconfig", r.tunname, "inet", addr.Addr().String(), "netmask", ipv4NetmaskString(addr.Bits()), "alias", "up"}
		}
		if out, err := cmd(addradd...).CombinedOutput(); err != nil {
			r.logf("addr add failed: %v: %v\n%s", addradd, err, out)
			setErr(err)
		}
	}

	if cfg.NewMTU > 0 {
		mtuCmd := []string{"/usr/sbin/ifconfig", r.tunname, "mtu", strconv.Itoa(cfg.NewMTU)}
		if out, err := cmd(mtuCmd...).CombinedOutput(); err != nil {
			r.logf("mtu update failed: %v: %v\n%s", mtuCmd, err, out)
			setErr(err)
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
		routeadd := aixRouteAddArgs(route, gw)
		if out, err := cmd(routeadd...).CombinedOutput(); err != nil {
			r.logf("route add failed: %v: %v\n%s", routeadd, err, out)
			setErr(err)
		} else {
			installedRoutes.Add(route)
		}
	}

	r.local = slices.Clone(cfg.LocalAddrs)
	r.local4 = newLocal4
	r.local6 = newLocal6
	r.routes = installedRoutes

	return reterr
}

func (r *aixRouter) Close() error {
	_ = r.Set(nil)
	// Bring the interface down, but do not destroy it here because the TUN
	// device file descriptor is still open and is closed afterwards by
	// wgengine; destroying an open AIX TAP device fails with device busy.
	if out, err := cmd("/usr/sbin/ifconfig", r.tunname, "down").CombinedOutput(); err != nil {
		r.logf("ifconfig down: %v\n%s", err, out)
	}
	return nil
}

func interfaceInUse(ifName string) bool {
	if ifName == "" || ifName == "tap" || !strings.HasPrefix(ifName, "tap") {
		return false
	}
	fd, err := syscall.Open("/dev/"+ifName, syscall.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errors.Is(err, syscall.EBUSY)
	}
	syscall.Close(fd)
	return false
}

func cleanUp(logf logger.Logf, interfaceName string) {
	if interfaceName == "" || interfaceName == "tap" || !strings.HasPrefix(interfaceName, "tap") {
		return
	}
	if _, err := net.InterfaceByName(interfaceName); err != nil {
		return
	}
	for _, args := range [][]string{
		{interfaceName, "down"},
		{interfaceName, "detach"},
		{interfaceName, "destroy"},
	} {
		if out, err := exec.Command("/usr/sbin/ifconfig", args...).CombinedOutput(); err != nil {
			logf("ifconfig %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
}
