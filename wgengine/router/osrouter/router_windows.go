// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package osrouter

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
	"tailscale.com/util/clientmetric"
	"tailscale.com/util/coalescedop"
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

var (
	metricTrafficPermitError = clientmetric.NewCounter("router_windows_traffic_permit_error")
	metricKillswitchError    = clientmetric.NewCounter("router_windows_killswitch_error")
)

var trafficPermitWarnable = health.Register(&health.Warnable{
	Code:     "windows-firewall-permit-failed",
	Severity: health.SeverityHigh,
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

	mu              sync.Mutex     // protects the fields below
	wantKillswitch  bool           // whether the killswitch should be enabled
	wantLocalRoutes []netip.Prefix // routes to let through when the killswitch is enabled
	closed          bool

	// syncFirewallOp runs [winRouter.syncFirewall],
	// one call at a time. Requests made while a call
	// is running are coalesced into one more call.
	// The fields below are only accessed by syncFirewall.
	syncFirewallOp  *coalescedop.CoalescedOp
	fw              *wf.Firewall
	lastKillswitch  bool
	lastLocalRoutes []netip.Prefix

	// nlaSetter sets the network category of the Tailscale interface.
	nlaSetter nlaCategorySetter
}

func newUserspaceRouter(logf logger.Logf, tundev tun.Device, netMon *netmon.Monitor, health *health.Tracker, bus *eventbus.Bus) (router.Router, error) {
	nativeTun := tundev.(*tun.NativeTun)
	luid := winipcfg.LUID(nativeTun.LUID())
	r := &winRouter{
		logf:      logf,
		netMon:    netMon,
		health:    health,
		nativeTun: nativeTun,
		nlaSetter: nlaCategorySetter{logf: logf, luid: luid},
		firewall: &firewallTweaker{
			logf: logger.WithPrefix(logf, "firewall: "),
		},
	}
	r.syncFirewallOp = coalescedop.New(r.syncFirewall)
	return r, nil
}

func (r *winRouter) Up() error {
	go deleteLegacyFirewallRules(r.firewall)

	r.syncFirewallOp.Do()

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

func (r *winRouter) Set(cfg *router.Config) error {
	if cfg == nil {
		cfg = &shutdownConfig
	}

	r.mu.Lock()
	r.wantKillswitch = hasDefaultRoute(cfg.Routes)
	r.wantLocalRoutes = cfg.LocalRoutes
	r.mu.Unlock()
	r.syncFirewallOp.Do()

	err := configureInterface(cfg, r.nativeTun)
	if err != nil {
		r.logf("ConfigureInterface: %v", err)
		return err
	}

	// Setting the network category requires the network to be identified,
	// which seems to depend, among other things, on the interface having
	// an IP address assigned.
	if len(cfg.LocalAddrs) != 0 {
		r.nlaSetter.start(cfg.LocalAddrs)
	} else {
		r.nlaSetter.stop()
	}

	return nil
}

// syncFirewall permits Tailscale traffic through Windows Firewall,
// and enables or disables the killswitch, as last requested by Set.
//
// At most one call to syncFirewall is running at a time,
// and at most one call is queued behind it.
func (r *winRouter) syncFirewall() {
	r.mu.Lock()
	closed := r.closed
	wantKillswitch := r.wantKillswitch
	wantLocalRoutes := r.wantLocalRoutes
	r.mu.Unlock()

	if closed {
		if r.fw != nil {
			r.fw.Close()
			r.fw = nil
		}
		return
	}

	// Create a WFP session if necessary and permit
	// Tailscale's own traffic on all interfaces.
	r.permitTailscaleTraffic()

	noChanges := wantKillswitch == r.lastKillswitch &&
		(!wantKillswitch || slices.Equal(wantLocalRoutes, r.lastLocalRoutes))
	if noChanges {
		return
	}

	var err error
	switch {
	case r.fw == nil:
		if !wantKillswitch {
			return
		}
		err = errors.New("no firewall session")
	case wantKillswitch:
		err = r.fw.EnableKillswitch(wantLocalRoutes)
	default:
		err = r.fw.DisableKillswitch()
	}
	if err != nil {
		metricKillswitchError.Add(1)
		r.logf("failed to set killswitch to %v: %v", wantKillswitch, err)
		return
	}
	if wantKillswitch != r.lastKillswitch {
		r.lastKillswitch = wantKillswitch
		r.logf("killswitch enabled: %v", wantKillswitch)
	}
	r.lastLocalRoutes = wantLocalRoutes
}

// permitTailscaleTraffic creates a WFP session and adds rules
// that permit Tailscale traffic through Windows Firewall,
// unless they have already been added.
//
// It must only be called from [winRouter.syncFirewall].
func (r *winRouter) permitTailscaleTraffic() {
	if r.fw != nil {
		return
	}
	var err error
	r.fw, err = wf.New(r.nativeTun.LUID())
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

func hasDefaultRoute(routes []netip.Prefix) bool {
	for _, route := range routes {
		if route.Bits() == 0 {
			return true
		}
	}
	return false
}

func (r *winRouter) Close() error {
	r.nlaSetter.stop() // best effort

	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	// Request the firewall session to be closed and wait
	// for it (and any in-flight firewall operations) to complete.
	r.syncFirewallOp.Do()
	r.syncFirewallOp.Wait()

	if r.routeChangeCallback != nil {
		r.routeChangeCallback.Unregister()
	}

	return nil
}

// firewallTweaker runs netsh to delete the Windows Firewall rules
// created by earlier versions, see [deleteLegacyFirewallRules].
type firewallTweaker struct {
	logf logger.Logf

	// The path to the 'netsh.exe' binary, populated during the first call
	// to runFirewall.
	//
	// netshPath is only mutated inside netshPathOnce
	netshPathOnce sync.Once
	netshPath     string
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
// by earlier versions, which the rules of [wf.New] have replaced.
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
