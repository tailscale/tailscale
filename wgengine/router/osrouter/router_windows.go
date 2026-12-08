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

var (
	metricTrafficPermitError       = clientmetric.NewCounter("router_windows_traffic_permit_error")
	metricKillswitchUnexpectedExit = clientmetric.NewCounter("router_windows_killswitch_unexpected_exit")
)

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

	// nlaSetter sets the network category of the Tailscale interface.
	nlaSetter nlaCategorySetter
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
		nlaSetter: nlaCategorySetter{logf: logf, luid: luid},
		firewall: &firewallTweaker{
			logf:    logger.WithPrefix(logf, "firewall: "),
			tunGUID: *guid,
		},
	}, nil
}

func (r *winRouter) Up() error {
	r.firewall.clear()
	go deleteLegacyFirewallRules(r.firewall)

	var err error
	r.wfpRules, err = wf.PermitTailscaleTraffic(r.nativeTun.LUID())
	if err != nil {
		metricTrafficPermitError.Add(1)
		r.logf("failed to permit Tailscale traffic: %v", err)
		r.health.SetUnhealthy(trafficPermitWarnable, health.Args{
			health.ArgError: err.Error(),
		})
	} else {
		r.health.SetHealthy(trafficPermitWarnable)
	}

	t0 := time.Now()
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

	r.firewall.set(cfg.Routes, cfg.LocalRoutes)

	err := configureInterface(cfg, r.nativeTun)
	if err != nil {
		r.logf("ConfigureInterface: %v", err)
		return err
	}

	if len(cfg.LocalAddrs) != 0 {
		r.nlaSetter.start(cfg.LocalAddrs)
	} else {
		r.nlaSetter.stop()
	}

	return nil
}

// nlaCategorySetter sets the network category of the Tailscale interface to private.
//
// Connectivity does not depend on the category, as [wf.PermitTailscaleTraffic]
// permits Tailscale traffic regardless of it. It is set so that Windows
// and other software show and treat the network as private rather than public.
//
// Windows does not let it be changed while NLA is identifying the network,
// which may take a while, so it retries in a goroutine,
// and gives up after [nlaCategoryTimeout].
type nlaCategorySetter struct {
	logf logger.Logf
	luid winipcfg.LUID

	// mu protects the fields below, as stop may be called concurrently with start.
	mu     sync.Mutex
	cancel context.CancelFunc // stops the goroutine; nil if not started or stopped
	done   chan struct{}      // closed when the goroutine exits
	addrs  []netip.Prefix     // interface addresses when the goroutine was last started
}

const (
	nlaCategoryTimeout        = 15 * time.Minute
	nlaCategoryInitialBackoff = 10 * time.Second
	nlaCategoryMaxBackoff     = 5 * time.Minute
)

var (
	metricNetworkAlreadyPrivate      = clientmetric.NewGauge("router_windows_network_already_private")
	metricNetworkMadePrivate         = clientmetric.NewGauge("router_windows_network_made_private")
	metricNetworkDomainAuthenticated = clientmetric.NewGauge("router_windows_network_domain_authenticated")
	metricNetworkCategoryError       = clientmetric.NewGauge("router_windows_network_category_error")
	metricNetworkCategoryGaveUp      = clientmetric.NewGauge("router_windows_network_category_gave_up")

	// The Network List Service could not start, as it is disabled
	// or a service it depends on, such as NLA, failed to start.
	metricNetworkListServiceDisabled         = clientmetric.NewGauge("router_windows_network_list_service_disabled")
	metricNetworkListServiceDependencyFailed = clientmetric.NewGauge("router_windows_network_list_service_dependency_failed")
)

// start starts the goroutine, unless it is already running,
// or the addresses of the interface have not changed since it was last started.
func (s *nlaCategorySetter) start(addrs []netip.Prefix) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Equal(addrs, s.addrs) {
		return
	}
	s.addrs = slices.Clone(addrs)
	if s.done != nil {
		select {
		case <-s.done:
			s.cancel()
		default:
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), nlaCategoryTimeout)
	s.cancel, s.done = cancel, make(chan struct{})
	go s.run(ctx, s.done)
}

// stop stops the goroutine, if it is running. It does not wait for it to exit,
// as a call into the Network List Manager cannot be interrupted.
func (s *nlaCategorySetter) stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addrs = nil
	if s.cancel == nil {
		return
	}
	s.cancel()
	s.cancel, s.done = nil, nil
}

// run calls [setPrivateNetwork] until it succeeds, ctx is done,
// or the Network List Service turns out to be unavailable, and then closes done.
func (s *nlaCategorySetter) run(ctx context.Context, done chan<- struct{}) {
	defer close(done)

	bo := backoff.NewBackoff("setPrivateNetwork", s.logf, nlaCategoryMaxBackoff,
		backoff.WithInitialBackoff(nlaCategoryInitialBackoff))
	var lastErr string
	for ctx.Err() == nil {
		status, err := setPrivateNetwork(s.luid)
		// Retrying does not help if the Network List Service cannot start.
		disabled := errors.Is(err, windows.ERROR_SERVICE_DISABLED)
		dependencyFailed := errors.Is(err, windows.ERROR_SERVICE_DEPENDENCY_FAIL)
		if disabled || dependencyFailed {
			if disabled {
				metricNetworkListServiceDisabled.Set(1)
				metricNetworkListServiceDependencyFailed.Set(0)
			} else {
				metricNetworkListServiceDisabled.Set(0)
				metricNetworkListServiceDependencyFailed.Set(1)
			}
			metricNetworkCategoryError.Set(1)
			metricNetworkCategoryGaveUp.Set(1)
			s.logf("setPrivateNetwork: giving up: %v", err)
			return
		}
		if err != nil {
			metricNetworkCategoryError.Set(1)
		} else if status == networkNotFound {
			err = errors.New("network not found")
		}
		if err == nil {
			if lastErr != "" {
				s.logf("setPrivateNetwork: success")
			}
			s.reportStatus(status)
			return
		}
		if msg := err.Error(); msg != lastErr {
			s.logf("setPrivateNetwork: %v", err)
			lastErr = msg
		}
		bo.BackOff(ctx, err)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		s.logf("setPrivateNetwork: giving up after %v", nlaCategoryTimeout)
		metricNetworkCategoryGaveUp.Set(1)
	}
}

// reportStatus sets the client metrics for a successful [setPrivateNetwork] call.
// The failure metrics are only cleared here, so that they do not flap between attempts.
func (s *nlaCategorySetter) reportStatus(status networkCategoryStatus) {
	var alreadyPrivate, madePrivate, domainAuthenticated int64
	switch status {
	case networkAlreadyPrivate:
		alreadyPrivate = 1
	case networkMadePrivate:
		madePrivate = 1
	case networkDomainAuthenticated:
		domainAuthenticated = 1
	}
	metricNetworkAlreadyPrivate.Set(alreadyPrivate)
	metricNetworkMadePrivate.Set(madePrivate)
	metricNetworkDomainAuthenticated.Set(domainAuthenticated)
	metricNetworkCategoryError.Set(0)
	metricNetworkCategoryGaveUp.Set(0)
	metricNetworkListServiceDisabled.Set(0)
	metricNetworkListServiceDependencyFailed.Set(0)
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
	r.nlaSetter.stop()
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
	// fwProcDone is closed when fwProc exits.
	fwProcDone chan struct{}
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
	if ft.fwProc != nil && (!killswitch || ft.fwProcExited()) {
		ft.fwProcWriter.Close()
		ft.fwProcWriter = nil
		<-ft.fwProcDone
		ft.fwProc = nil
		ft.fwProcEncoder = nil
	}
	if !killswitch {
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
		ft.fwProcDone = make(chan struct{})
		ft.fwProcEncoder = json.NewEncoder(in)
		go ft.waitFwProc(proc, ft.fwProcDone, time.Now())
	}
	// Note(maisem): when local lan access toggled, we need to inform the
	// firewall to let the local routes through. The set of routes is passed
	// in via stdin encoded in json.
	return ft.fwProcEncoder.Encode(allowedRoutes)
}

// fwProcExited reports whether the killswitch subprocess has exited.
//
// Must only be invoked from doAsyncSet.
func (ft *firewallTweaker) fwProcExited() bool {
	select {
	case <-ft.fwProcDone:
		return true
	default:
		return false
	}
}

// waitFwProc waits for the killswitch subprocess to exit and closes done.
// If the killswitch is still wanted, it has the subprocess started again,
// as its firewall rules are removed when it exits.
func (ft *firewallTweaker) waitFwProc(proc *exec.Cmd, done chan<- struct{}, started time.Time) {
	err := proc.Wait()
	close(done)

	ft.mu.Lock()
	wantKillswitch := ft.wantKillswitch
	ft.mu.Unlock()
	if !wantKillswitch {
		return
	}
	ft.logf("killswitch subprocess exited unexpectedly: %v", err)
	metricKillswitchUnexpectedExit.Add(1)
	if time.Since(started) < time.Minute {
		// Do not spin if it keeps failing to start.
		time.Sleep(time.Second)
	}

	ft.mu.Lock()
	defer ft.mu.Unlock()
	ft.known = false
	if !ft.running {
		ft.running = true
		go ft.doAsyncSet()
	}
}
