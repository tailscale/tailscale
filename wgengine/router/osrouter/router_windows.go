// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package osrouter

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
	"tailscale.com/util/backoff"
	"tailscale.com/util/clientmetric"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/winutil"
	"tailscale.com/wf"
	"tailscale.com/wgengine/router"
)

func init() {
	router.HookNewUserspaceRouter.Set(func(opts router.NewOpts) (router.Router, error) {
		return newUserspaceRouter(opts.Logf, opts.Tun, opts.NetMon, opts.Health, opts.Bus)
	})
}

var metricTrafficPermitError = clientmetric.NewCounter("router_windows_traffic_permit_error")

var trafficPermitWarnable = health.Register(&health.Warnable{
	Code:     "windows-firewall-permit-failed",
	Severity: health.SeverityMedium,
	Title:    "Windows Firewall configuration failed",
	Text: func(args health.Args) string {
		return fmt.Sprintf("Failed to permit Tailscale traffic through Windows Firewall. Connectivity may be impacted. Error: %s", args[health.ArgError])
	},
})

type winRouter struct {
	logf                func(fmt string, args ...any)
	netMon              *netmon.Monitor // may be nil
	health              *health.Tracker
	nativeTun           *tun.NativeTun
	routeChangeCallback *winipcfg.RouteChangeCallback
	firewall            *firewallTweaker

	// wfpRules holds the WFP rules that permit Tailscale traffic
	// through Windows Firewall. It is nil if adding them failed.
	wfpRules *wf.Firewall
}

func newUserspaceRouter(logf logger.Logf, tundev tun.Device, netMon *netmon.Monitor, health *health.Tracker, bus *eventbus.Bus) (router.Router, error) {
	nativeTun := tundev.(*tun.NativeTun)
	luid := winipcfg.LUID(nativeTun.LUID())
	guid, err := luid.GUID()
	if err != nil {
		return nil, err
	}

	return &winRouter{
		logf:      logf,
		netMon:    netMon,
		health:    health,
		nativeTun: nativeTun,
		firewall: &firewallTweaker{
			logf:    logger.WithPrefix(logf, "firewall: "),
			tunGUID: *guid,
		},
	}, nil
}

func (r *winRouter) Up() error {
	r.firewall.clear()
	go deleteLegacyFirewallRules(r.firewall)

	r.permitTailscaleTraffic()

	t0 := time.Now()
	var err error
	r.routeChangeCallback, err = monitorDefaultRoutes(r.nativeTun)
	d := time.Since(t0).Round(time.Millisecond)
	if err != nil {
		return fmt.Errorf("monitorDefaultRoutes, after %v: %v", d, err)
	}
	r.logf("monitorDefaultRoutes done after %v", d)
	return nil
}

// permitTailscaleTraffic adds the WFP rules that permit Tailscale traffic
// through Windows Firewall, unless they have already been added.
//
// It is called again from Set if it failed in Up, as the Base Filtering Engine
// may not have been running yet when tailscaled started at boot.
func (r *winRouter) permitTailscaleTraffic() {
	if r.wfpRules != nil {
		return
	}
	var err error
	r.wfpRules, err = wf.PermitTailscaleTraffic(r.nativeTun.LUID())
	if err != nil {
		metricTrafficPermitError.Add(1)
		r.logf("failed to permit Tailscale traffic: %v", err)
		r.health.SetUnhealthy(trafficPermitWarnable, health.Args{
			health.ArgError: err.Error(),
		})
		return
	}
	r.health.SetHealthy(trafficPermitWarnable)
}

func (r *winRouter) Set(cfg *router.Config) error {
	if cfg == nil {
		cfg = &shutdownConfig
	}

	r.permitTailscaleTraffic()

	r.firewall.set(cfg.Routes, cfg.LocalRoutes)

	err := configureInterface(cfg, r.nativeTun, r.health)
	if err != nil {
		r.logf("ConfigureInterface: %v", err)
		return err
	}

	return nil
}

func hasDefaultRoute(routes []netip.Prefix) bool {
	for _, route := range routes {
		if route.Bits() == 0 {
			return true
		}
	}
	return false
}

func (r *winRouter) Close() error {
	r.firewall.clear()
	if r.wfpRules != nil {
		r.wfpRules.Close()
		r.wfpRules = nil
	}

	if r.routeChangeCallback != nil {
		r.routeChangeCallback.Unregister()
	}

	return nil
}

// firewallTweaker changes the Windows firewall. Normally this wouldn't be so complicated,
// but it can be REALLY SLOW to change the Windows firewall for reasons not understood.
// Like 4 minutes slow. But usually it's tens of milliseconds.
// See https://github.com/tailscale/tailscale/issues/785.
// So this tracks the desired state and runs the actual adjusting code asynchronously.
type firewallTweaker struct {
	logf    logger.Logf
	tunGUID windows.GUID

	mu      sync.Mutex
	running bool // doAsyncSet goroutine is running
	known   bool // firewall is in known state

	localRoutes     []netip.Prefix
	lastLocalRoutes []netip.Prefix

	wantKillswitch bool
	lastKillswitch bool

	// Only touched by doAsyncSet, so mu doesn't need to be held.

	// fwProc is a subprocess that runs the wireguard-windows firewall
	// killswitch code. It is only non-nil when the default route
	// killswitch is active, and may go back and forth between nil and
	// non-nil any number of times during the process's lifetime.
	fwProc *exec.Cmd
	// stop makes fwProc exit when closed.
	fwProcWriter  io.WriteCloser
	fwProcEncoder *json.Encoder

	// The path to the 'netsh.exe' binary, populated during the first call
	// to runFirewall.
	//
	// not protected by mu; netshPath is only mutated inside netshPathOnce
	netshPathOnce sync.Once
	netshPath     string
}

func (ft *firewallTweaker) clear() { ft.set(nil, nil) }

// set takes the routes that point into the Tailscale tun interface,
// and the local routes to allow when the killswitch is active.
func (ft *firewallTweaker) set(routes, localRoutes []netip.Prefix) {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	ft.localRoutes = localRoutes
	ft.wantKillswitch = hasDefaultRoute(routes)
	if ft.running {
		// The doAsyncSet goroutine will check ft.wantKillswitch/localRoutes
		// before returning.
		return
	}
	ft.logf("starting firewall goroutine")
	ft.running = true
	go ft.doAsyncSet()
}

// getNetshPath returns the path that should be used to execute netsh.
//
// We've seen a report from a customer that we're triggering the "cannot run
// executable found relative to current directory" protection that was added to
// prevent running possibly attacker-controlled binaries. To mitigate this,
// first try looking up the path to netsh.exe in the System32 directory
// explicitly, and then fall back to the prior behaviour of passing "netsh" to
// os/exec.Command.
func (ft *firewallTweaker) getNetshPath() string {
	ft.netshPathOnce.Do(func() {
		// The default value is the old approach: just run "netsh" and
		// let os/exec resolve that into a full path.
		ft.netshPath = "netsh"

		path, err := windows.KnownFolderPath(windows.FOLDERID_System, 0)
		if err != nil {
			ft.logf("getNetshPath: error getting FOLDERID_System: %v", err)
			return
		}

		expath := filepath.Join(path, "netsh.exe")
		if _, err := os.Stat(expath); err == nil {
			ft.netshPath = expath
			return
		} else if !os.IsNotExist(err) {
			ft.logf("getNetshPath: error checking for existence of %q: %v", expath, err)
		}

		// Keep default
	})
	return ft.netshPath
}

func (ft *firewallTweaker) runFirewall(args ...string) (time.Duration, error) {
	t0 := time.Now()
	args = append([]string{"advfirewall", "firewall"}, args...)
	cmd := exec.Command(ft.getNetshPath(), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.DETACHED_PROCESS,
	}
	b, err := cmd.CombinedOutput()
	if err != nil {
		err = fmt.Errorf("%w: %v", err, string(b))
	}
	return time.Since(t0).Round(time.Millisecond), err
}

// legacyFirewallRulesDeletedRegValue is the name of the value
// under the Tailscale registry key that is non-zero
// once [deleteLegacyFirewallRules] has run on this device.
const legacyFirewallRulesDeletedRegValue = "LegacyFirewallRulesDeleted"

// deleteLegacyFirewallRules deletes the Windows Firewall rules created
// by earlier versions, which [wf.PermitTailscaleTraffic] has replaced.
// It does so once per device.
//
// Earlier versions deleted their Tailscale-In rules on shutdown,
// so those are only left behind if the service was not stopped properly.
// They never deleted their Tailscale-Process rule.
//
// TODO(nickkhyl): remove this, [firewallTweaker.runFirewall]
// and [firewallTweaker.getNetshPath] a few releases after 1.108.
func deleteLegacyFirewallRules(ft *firewallTweaker) {
	if done, _ := winutil.GetRegInteger(legacyFirewallRulesDeletedRegValue); done != 0 {
		return
	}
	for _, name := range []string{"Tailscale-In", "Tailscale-Process"} {
		// netsh exits with an error if no rule matches.
		d, err := ft.runFirewall("delete", "rule", "name="+name, "dir=in")
		if err != nil && !errors.As(err, new(*exec.ExitError)) {
			ft.logf("error deleting legacy %s firewall rules: %v", name, err)
			return
		}
		ft.logf("deleted legacy %s firewall rules in %v", name, d)
	}
	if err := winutil.SetRegInteger(legacyFirewallRulesDeletedRegValue, 1); err != nil {
		ft.logf("error setting %s: %v", legacyFirewallRulesDeletedRegValue, err)
	}
}

func (ft *firewallTweaker) doAsyncSet() {
	bo := backoff.NewBackoff("win-firewall", ft.logf, time.Minute)
	ctx := context.Background()

	ft.mu.Lock()
	for { // invariant: ft.mu must be locked when beginning this block
		if ft.known && ft.wantKillswitch == ft.lastKillswitch && slices.Equal(ft.localRoutes, ft.lastLocalRoutes) {
			ft.running = false
			ft.logf("ending firewall goroutine")
			ft.mu.Unlock()
			return
		}
		wantKillswitch := ft.wantKillswitch
		localRoutes := ft.localRoutes
		ft.mu.Unlock()

		err := ft.doSet(wantKillswitch, localRoutes)
		if err != nil {
			ft.logf("set failed: %v", err)
		}
		bo.BackOff(ctx, err)

		ft.mu.Lock()
		ft.lastLocalRoutes = localRoutes
		ft.lastKillswitch = wantKillswitch
		ft.known = (err == nil)
	}
}

// doSet enables or disables the wireguard-windows based internet killswitch,
// which prevents use of non-Tailscale default routes.
// allowedRoutes are the local routes it lets through.
//
// Must only be invoked from doAsyncSet.
func (ft *firewallTweaker) doSet(killswitch bool, allowedRoutes []netip.Prefix) error {
	if !killswitch {
		if ft.fwProc != nil {
			ft.fwProcWriter.Close()
			ft.fwProcWriter = nil
			ft.fwProc.Wait()
			ft.fwProc = nil
			ft.fwProcEncoder = nil
		}
		return nil
	}
	if ft.fwProc == nil {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		proc := exec.Command(exe, "/firewall", ft.tunGUID.String())
		proc.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: windows.DETACHED_PROCESS,
		}
		in, err := proc.StdinPipe()
		if err != nil {
			return err
		}
		out, err := proc.StdoutPipe()
		if err != nil {
			in.Close()
			return err
		}

		go func(out io.ReadCloser) {
			b := bufio.NewReaderSize(out, 1<<10)
			for {
				line, err := b.ReadString('\n')
				if err != nil {
					return
				}
				line = strings.TrimSpace(line)
				if line != "" {
					ft.logf("fw-child: %s", line)
				}
			}
		}(out)
		proc.Stderr = proc.Stdout

		if err := proc.Start(); err != nil {
			return err
		}
		ft.fwProcWriter = in
		ft.fwProc = proc
		ft.fwProcEncoder = json.NewEncoder(in)
	}
	// Note(maisem): when local lan access toggled, we need to inform the
	// firewall to let the local routes through. The set of routes is passed
	// in via stdin encoded in json.
	return ft.fwProcEncoder.Encode(allowedRoutes)
}
