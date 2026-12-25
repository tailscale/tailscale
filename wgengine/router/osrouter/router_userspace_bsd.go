// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin || freebsd

package osrouter

import (
	"bytes"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"

	"github.com/tailscale/wireguard-go/tun"
	"go4.org/netipx"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/logger"
	"tailscale.com/version"
	"tailscale.com/wgengine/router"
)

type userspaceBSDRouter struct {
	logf            logger.Logf
	netMon          *netmon.Monitor
	health          *health.Tracker
	tunname         string
	local           []netip.Prefix
	routes          map[netip.Prefix]bool
	runCmd          func(args ...string) ([]byte, error) // nil uses cmd(...).CombinedOutput()
	routeOwnedByTun func(p netip.Prefix) (bool, error)   // nil uses defaultRouteOwnedByTun
}

func newUserspaceBSDRouter(logf logger.Logf, tundev tun.Device, netMon *netmon.Monitor, health *health.Tracker) (*userspaceBSDRouter, error) {
	tunname, err := tundev.Name()
	if err != nil {
		return nil, err
	}

	return &userspaceBSDRouter{
		logf:    logf,
		netMon:  netMon,
		health:  health,
		tunname: tunname,
	}, nil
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

func (r *userspaceBSDRouter) execCmd(args ...string) ([]byte, error) {
	if r.runCmd != nil {
		return r.runCmd(args...)
	}
	return cmd(args...).CombinedOutput()
}

func formatRoutePrefix(p netip.Prefix) string {
	net := netipx.PrefixIPNet(p)
	nip := net.IP.Mask(net.Mask)
	return fmt.Sprintf("%v/%d", nip, p.Bits())
}

func parseRouteGetOutput(out []byte) (dst, mask, iface string) {
	for line := range strings.SplitSeq(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "destination:"):
			dst = strings.TrimSpace(strings.TrimPrefix(line, "destination:"))
		case strings.HasPrefix(line, "mask:"):
			mask = strings.TrimSpace(strings.TrimPrefix(line, "mask:"))
		case strings.HasPrefix(line, "interface:"):
			iface = strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	return dst, mask, iface
}

func routeGetOutputMatches(p netip.Prefix, tunname string, out []byte) (bool, error) {
	dst, mask, iface := parseRouteGetOutput(out)
	if iface == "" {
		return false, fmt.Errorf("route get output missing interface: %s", bytes.TrimSpace(out))
	}
	if iface != tunname {
		return false, nil
	}
	dst, _, _ = strings.Cut(dst, "%")
	want := p.Masked()
	if want.Bits() == 0 {
		if dst != "default" {
			addr, err := netip.ParseAddr(dst)
			if err != nil || addr != want.Addr() {
				return false, nil
			}
		}
		if mask != "" && mask != "default" {
			maddr, err := netip.ParseAddr(mask)
			if err != nil || !maddr.IsUnspecified() {
				return false, nil
			}
		}
		return true, nil
	}
	dstAddr, err := netip.ParseAddr(dst)
	if err != nil || dstAddr != want.Addr() {
		return false, nil
	}
	wantMask, ok := netip.AddrFromSlice(netipx.PrefixIPNet(want).Mask)
	if !ok {
		return false, fmt.Errorf("invalid mask for prefix %v", want)
	}
	if want.IsSingleIP() {
		if mask == "" {
			return true, nil
		}
		maskAddr, err := netip.ParseAddr(mask)
		return err == nil && maskAddr == wantMask, nil
	}
	maskAddr, err := netip.ParseAddr(mask)
	return err == nil && maskAddr == wantMask, nil
}

func (r *userspaceBSDRouter) isRouteOwnedByTun(p netip.Prefix) (bool, error) {
	if r.routeOwnedByTun != nil {
		return r.routeOwnedByTun(p)
	}
	return r.defaultRouteOwnedByTun(p)
}

func (r *userspaceBSDRouter) defaultRouteOwnedByTun(p netip.Prefix) (bool, error) {
	if runtime.GOOS != "darwin" {
		// FreeBSD uses different `route get` syntax for CIDR/default prefixes;
		// rely on Layer 1 route tracking there until verified on FreeBSD.
		return true, nil
	}
	target := formatRoutePrefix(p)
	if p.IsSingleIP() {
		// On macOS, `route -n get <ip>/32` misses RTF_HOST entries and falls
		// through to the default route; pass the bare host address instead.
		target = p.Addr().String()
	}
	out, err := r.execCmd("route", "-n", "get", "-"+inet(p), target)
	if err != nil {
		if bytes.Contains(out, []byte("not in table")) {
			return false, nil
		}
		return false, fmt.Errorf("route get %s failed: %w (%s)", target, err, bytes.TrimSpace(out))
	}
	owned, err := routeGetOutputMatches(p, r.tunname, out)
	if err != nil {
		return false, fmt.Errorf("route get %s: %w", target, err)
	}
	return owned, nil
}

func (r *userspaceBSDRouter) Up() error {
	ifup := []string{"ifconfig", r.tunname, "up"}
	if out, err := r.execCmd(ifup...); err != nil {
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
	if cfg == nil {
		cfg = &shutdownConfig
	}

	var addrErr error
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
		out, err := r.execCmd(arg...)
		if err != nil {
			r.logf("addr del failed: %v => %v\n%s", arg, err, out)
			setErr(err)
			if addrErr == nil {
				addrErr = err
			}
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
		out, err := r.execCmd(arg...)
		if err != nil {
			r.logf("addr add failed: %v => %v\n%s", arg, err, out)
			setErr(err)
			if addrErr == nil {
				addrErr = err
			}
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
		newRoutes[route] = true
	}
	tracked := maps.Clone(r.routes)
	if tracked == nil {
		tracked = make(map[netip.Prefix]bool)
	}
	// Delete any preexisting routes that are still owned by this tunnel.
	// BSD `route delete` matches by destination only and ignores `-iface` as a
	// filter, so deleting an unowned route would clobber the physical interface's
	// default or LAN route.
	for route := range r.routes {
		if resetRoutes || !newRoutes[route] {
			owned, err := r.isRouteOwnedByTun(route)
			if err != nil {
				r.logf("route ownership check failed: %v: %v", route, err)
				setErr(err)
				continue
			}
			if !owned {
				r.logf("route del skipped for %v: not owned by %s", route, r.tunname)
				delete(tracked, route)
				continue
			}
			nstr := formatRoutePrefix(route)
			del := "del"
			if version.OS() == "macOS" {
				del = "delete"
			}
			routedel := []string{"route", "-q", "-n",
				del, "-" + inet(route), nstr,
				"-iface", r.tunname}
			out, err := r.execCmd(routedel...)
			if err != nil && !bytes.Contains(out, []byte("not in table")) {
				r.logf("route del failed: %v: %v\n%s", routedel, err, out)
				setErr(err)
				continue
			}
			delete(tracked, route)
		}
	}
	// Add the routes, tracking only those that were successfully installed.
	for route := range newRoutes {
		if !tracked[route] {
			nstr := formatRoutePrefix(route)
			routeadd := []string{"route", "-q", "-n",
				"add", "-" + inet(route), nstr,
				"-iface", r.tunname}
			out, err := r.execCmd(routeadd...)
			if err != nil {
				r.logf("route add failed: %v: %v\n%s", routeadd, err, out)
				setErr(err)
				continue
			}
			tracked[route] = true
		}
	}

	// Store the interface and routes so we know what to change on an update.
	if addrErr == nil {
		r.local = append([]netip.Prefix{}, cfg.LocalAddrs...)
	}
	r.routes = tracked

	return reterr
}

func (r *userspaceBSDRouter) Close() error {
	return nil
}
