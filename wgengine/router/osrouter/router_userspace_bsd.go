// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin || freebsd

package osrouter

import (
	"log"
	"net/netip"
	"os/exec"
	"runtime"
	"sync"

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/net/routetable"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/logger"
	"tailscale.com/version"
	"tailscale.com/wgengine/router"
)

type userspaceBSDRouter struct {
	logf      logger.Logf
	health    *health.Tracker
	tunname   string
	getRoutes func(int) ([]routetable.RouteEntry, error)

	mu               sync.Mutex // serializes Set, route repair, and Close
	unregisterNetMon func()
	closed           bool
	local            []netip.Prefix
	routes           map[netip.Prefix]bool
}

func newUserspaceBSDRouter(logf logger.Logf, tundev tun.Device, netMon *netmon.Monitor, health *health.Tracker) (*userspaceBSDRouter, error) {
	tunname, err := tundev.Name()
	if err != nil {
		return nil, err
	}

	r := &userspaceBSDRouter{
		logf:      logf,
		health:    health,
		tunname:   tunname,
		getRoutes: routetable.Get,
	}
	if netMon != nil {
		r.unregisterNetMon = netMon.RegisterChangeCallback(r.onLinkChange)
	}
	return r, nil
}

func (r *userspaceBSDRouter) addrsToRemove(newLocalAddrs []netip.Prefix) (remove []netip.Prefix) {
	for _, cur := range r.local {
		found := false
		for _, v := range newLocalAddrs {
			found = (v == cur)
			if found {
				break
			}
		}
		if !found {
			remove = append(remove, cur)
		}
	}
	return
}

func (r *userspaceBSDRouter) addrsToAdd(newLocalAddrs []netip.Prefix) (add []netip.Prefix) {
	for _, cur := range newLocalAddrs {
		found := false
		for _, v := range r.local {
			found = (v == cur)
			if found {
				break
			}
		}
		if !found {
			add = append(add, cur)
		}
	}
	return
}

func cmd(args ...string) *exec.Cmd {
	if len(args) == 0 {
		log.Fatalf("exec.Cmd(%#v) invalid; need argv[0]", args)
	}
	return exec.Command(args[0], args[1:]...)
}

func (r *userspaceBSDRouter) Up() error {
	ifup := []string{"ifconfig", r.tunname, "up"}
	if out, err := cmd(ifup...).CombinedOutput(); err != nil {
		r.logf("running ifconfig failed: %v\n%s", err, out)
		return err
	}
	return nil
}

func inet(p netip.Prefix) string {
	if p.Addr().Is6() {
		return "inet6"
	}
	return "inet"
}

func (r *userspaceBSDRouter) Set(cfg *router.Config) (reterr error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if cfg == nil {
		cfg = &shutdownConfig
	}

	setErr := func(err error) {
		if reterr == nil {
			reterr = err
		}
	}
	addrsToRemove := r.addrsToRemove(cfg.LocalAddrs)

	// If we're removing all addresses, we need to remove and re-add all
	// routes.
	resetRoutes := len(r.local) > 0 && len(addrsToRemove) == len(r.local)

	// Update the addresses.
	for _, addr := range addrsToRemove {
		arg := []string{"ifconfig", r.tunname, inet(addr), addr.String(), "-alias"}
		out, err := cmd(arg...).CombinedOutput()
		if err != nil {
			r.logf("addr del failed: %v => %v\n%s", arg, err, out)
			setErr(err)
		}
	}
	for _, addr := range r.addrsToAdd(cfg.LocalAddrs) {
		var arg []string
		if runtime.GOOS == "freebsd" && addr.Addr().Is6() && addr.Bits() == 128 {
			// FreeBSD rejects tun addresses of the form fc00::1/128 -> fc00::1,
			// https://bugs.freebsd.org/bugzilla/show_bug.cgi?id=218508
			// Instead add our whole /48, which works because we use a /48 route.
			// Full history: https://github.com/tailscale/tailscale/issues/1307
			tmp := netip.PrefixFrom(addr.Addr(), 48)
			arg = []string{"ifconfig", r.tunname, inet(tmp), tmp.String()}
		} else {
			arg = []string{"ifconfig", r.tunname, inet(addr), addr.String(), addr.Addr().String()}
		}
		out, err := cmd(arg...).CombinedOutput()
		if err != nil {
			r.logf("addr add failed: %v => %v\n%s", arg, err, out)
			setErr(err)
		}
	}

	newRoutes := make(map[netip.Prefix]bool)
	for _, route := range cfg.Routes {
		if runtime.GOOS != "darwin" && route == tsaddr.TailscaleULARange() {
			// Because we added the interface address as a /48 above,
			// the kernel already created the Tailscale ULA route
			// implicitly. We mustn't try to add/delete it ourselves.
			continue
		}
		newRoutes[route.Masked()] = true
	}
	// Delete any preexisting routes.
	for route := range r.routes {
		if resetRoutes || !newRoutes[route] {
			del := "del"
			if version.OS() == "macOS" {
				del = "delete"
			}
			routedel := []string{"route", "-q", "-n",
				del, "-" + inet(route), route.String(),
				"-iface", r.tunname}
			out, err := cmd(routedel...).CombinedOutput()
			if err != nil {
				r.logf("route del failed: %v: %v\n%s", routedel, err, out)
				setErr(err)
			}
		}
	}
	// Previously requested routes may have disappeared from the kernel.
	var installed map[netip.Prefix]bool
	if !resetRoutes && len(r.routes) > 0 && len(newRoutes) > 0 {
		installed = r.installedRoutesLocked()
	}
	if err := r.addMissingRoutesLocked(newRoutes, installed); err != nil {
		setErr(err)
	}

	// Store the interface and routes so we know what to change on an update.
	if reterr == nil {
		r.local = append([]netip.Prefix{}, cfg.LocalAddrs...)
	}
	r.routes = newRoutes

	return reterr
}

// installedRoutesLocked reads the routes pointing into our tunnel.
func (r *userspaceBSDRouter) installedRoutesLocked() map[netip.Prefix]bool {
	entries, err := r.getRoutes(0)
	if err != nil {
		r.logf("reading system routes: %v", err)
		// Fall back to the normal configuration diff if we can't reconcile.
		return r.routes
	}
	installed := make(map[netip.Prefix]bool)
	for _, entry := range entries {
		if entry.Interface == r.tunname {
			installed[entry.Dst.Prefix.Masked()] = true
		}
	}
	return installed
}

func (r *userspaceBSDRouter) addMissingRoutesLocked(want, installed map[netip.Prefix]bool) (firstErr error) {
	for route := range want {
		if installed[route] {
			continue
		}
		routeadd := []string{"route", "-q", "-n",
			"add", "-" + inet(route), route.String(),
			"-iface", r.tunname}
		if out, err := cmd(routeadd...).CombinedOutput(); err != nil {
			r.logf("route add failed: %v: %v\n%s", routeadd, err, out)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (r *userspaceBSDRouter) onLinkChange(*netmon.ChangeDelta) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || len(r.routes) == 0 {
		return
	}
	// The engine skips Set when the desired configuration hasn't changed.
	r.addMissingRoutesLocked(r.routes, r.installedRoutesLocked())
}

func (r *userspaceBSDRouter) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.unregisterNetMon != nil {
		r.unregisterNetMon()
		r.unregisterNetMon = nil
	}
	return nil
}
