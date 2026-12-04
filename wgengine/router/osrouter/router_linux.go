// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !android

package osrouter

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tailscale/netlink"
	"github.com/tailscale/wireguard-go/tun"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
	"golang.org/x/time/rate"
	"tailscale.com/envknob"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tsconst"
	"tailscale.com/types/logger"
	"tailscale.com/types/opt"
	"tailscale.com/types/preftype"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/linuxfw"
	"tailscale.com/util/set"
	"tailscale.com/version/distro"
	"tailscale.com/wgengine/router"
)

func init() {
	router.HookNewUserspaceRouter.Set(func(opts router.NewOpts) (router.Router, error) {
		return newUserspaceRouter(opts.Logf, opts.Tun, opts.NetMon, opts.Health, opts.Bus)
	})
	router.HookCleanUp.Set(func(logf logger.Logf, netMon *netmon.Monitor, ifName string) {
		cleanUp(logf, ifName)
	})
}

var getDistroFunc = distro.Get

const (
	netfilterOff      = preftype.NetfilterOff
	netfilterNoDivert = preftype.NetfilterNoDivert
	netfilterOn       = preftype.NetfilterOn
)

// linuxRouter is the Linux implementation of router.Router.
//
// The embedded routerFixed is written once, by newLinuxRouter, and only read
// afterwards. Every other field is guarded by mu, atomic, or written by
// subscribeEvents.
type linuxRouter struct {
	routerFixed

	closed        atomic.Bool
	eventClient   *eventbus.Client                // set by subscribeEvents
	rulesAddedPub *eventbus.Publisher[AddIPRules] // set by subscribeEvents
	unregNetMon   func()

	// ruleRestorePending is whether a timer has been started to
	// restore deleted ip rules.
	ruleRestorePending atomic.Bool

	// fwmaskWorksLazy is whether we can use 'ip rule...fwmark <mark>/<mask>';
	// set lazily.
	fwmaskWorksLazy opt.Bool

	// interfaceV6UsableMemo memoizes interfaceV6Usable for the duration of a
	// single Set, so its many getV6Available calls don't each hit /proc. It's
	// an atomic tri-state (see the memoV6 constants) because getV6Available is
	// also reached, without holding mu, from the onIPRuleDeleted timer's
	// justAddIPRules; the unset value there means "read live". See #20447.
	interfaceV6UsableMemo atomic.Int32

	nfr linuxfw.NetfilterRunner

	mu                sync.Mutex
	addrs             map[netip.Prefix]bool
	lastScanAddrs     set.Set[netip.Prefix] // desired addrs at the last successful orphan scan; nil until the first scan
	serviceAddrs      map[netip.Prefix]bool // service addresses with a loopback rule
	routes            map[netip.Prefix]bool
	localRoutes       map[netip.Prefix]bool
	snatSubnetRoutes  bool
	statefulFiltering bool
	connmarkEnabled   bool // whether connmark rules are currently enabled
	netfilterMode     preftype.NetfilterMode
	netfilterKind     string
	cgnatMode         linuxfw.CGNATMode
	magicsockPortV4   uint16
	magicsockPortV6   uint16

	// underlaySrcRules is the set of local underlay addresses for which we
	// have installed a "from <addr> lookup main" ip rule so that strict
	// reverse path filtering keeps working while using an exit node. See
	// rpfilter_linux.go.
	underlaySrcRules set.Set[underlayRule]

	// exitRouteV4 and exitRouteV6 are whether the current config routes
	// 0.0.0.0/0 and ::/0 into table 52, i.e. whether we use an exit node.
	// Set from the config at the start of Set, before routes change, so
	// the underlay rules can be installed ahead of the default route.
	exitRouteV4, exitRouteV6 bool

	// underlaySrcRulesCapped is whether the last reconcile hit
	// maxUnderlaySrcRulesPerFamily; used to log only on transitions.
	underlaySrcRulesCapped bool

	// underlayAddrs returns the host's candidate underlay source addresses.
	// It defaults to reading the netmon interface state; tests override it
	// before subscribeEvents, or later with mu held. Read with mu held.
	underlayAddrs func() []netip.Addr

	// underlaySrcRepairPending is whether a repair of externally deleted
	// underlay source rules is scheduled.
	underlaySrcRepairPending atomic.Bool

	// netChangePending is whether an underlay source rule reconcile for a
	// network change is queued but hasn't yet acquired mu.
	netChangePending atomic.Bool

	// underlayPortRulesUnsupported is whether the kernel turned out not to
	// support the magicsock port rule's selectors.
	underlayPortRulesUnsupported bool

	// underlayMagicsockPortV4 and V6 are the magicsock ports for the
	// rp_filter underlay port rules. Unlike magicsockPortV4/V6, which track
	// the netfilter rule actually installed, they're set even when the
	// netfilter update fails.
	underlayMagicsockPortV4 uint16

	// lastUnderlayErr is the last underlay rule error logged, so a
	// persistent failure isn't logged on every network change.
	lastUnderlayErr string

	// rpFilterStrictV4Seen is the IPv4 rp_filter mode the underlay rules
	// were last computed with, which recheckRPFilter compares against.
	rpFilterStrictV4Seen bool

	// rpFilterRecheckPending is whether a recheckRPFilter is scheduled.
	rpFilterRecheckPending atomic.Bool

	// ipRulesV6 is whether the base ip rules were last installed for IPv6
	// too. Read without mu by onIPRuleDeleted.
	ipRulesV6 atomic.Bool
}

// routerFixed holds the linuxRouter fields that are fixed for its lifetime:
// what it is built with, the hooks that replace parts of it in tests, and
// what newLinuxRouter derives from those. newLinuxRouter takes one by value,
// so a router is complete when it returns: there is no window in which a
// caller could still be setting a field that an eventbus callback already
// reads.
//
// Those callbacks read these fields without holding mu, which is race-free
// only because every write to them happens before subscribeEvents registers
// the callbacks; see subscribeEvents.
type routerFixed struct {
	logf    func(fmt string, args ...any)
	tunname string
	netMon  *netmon.Monitor
	health  *health.Tracker
	cmd     commandRunner

	// interfaceV6Usable reports whether the kernel has IPv6 enabled on the
	// tunnel interface specifically (distinct from global IPv6 support,
	// which the netfilter runner tracks). Nil means the production
	// default, interfaceV6UsableForTun. See #20447.
	interfaceV6Usable func() bool

	// rpFilterStrictV4 reports whether the kernel's IPv4 rp_filter is in
	// strict mode somewhere, gating the IPv4 underlay rules. Nil means the
	// production default, which reads the sysctls.
	rpFilterStrictV4 func() bool

	// afterFunc, if non-nil, replaces time.AfterFunc for the router's rule
	// restore and repair timers. For tests.
	afterFunc func(time.Duration, func())

	// ipRuleAvailable is whether the kernel was built with
	// IP_MULTIPLE_TABLES.
	ipRuleAvailable bool

	// ipPolicyPrefBase is the base priority at which ip rules are
	// installed. Zero means defaultIPPolicyPrefBase.
	ipPolicyPrefBase int

	// ipRuleFixLimiter rate limits restores of the base ip rules, and
	// underlayRepairLimiter repairs of the rp_filter underlay rules, so we
	// don't get into a high-speed fight with another process deleting them.
	ipRuleFixLimiter      *rate.Limiter
	underlayRepairLimiter *rate.Limiter
}

const (
	// defaultIPPolicyPrefBase is the default base priority for our ip rules.
	defaultIPPolicyPrefBase = 5200
	// mwan3IPPolicyPrefBase is the base priority used when OpenWrt mwan3 is
	// detected; see newUserspaceRouterAdvanced.
	mwan3IPPolicyPrefBase = 1300
)

func newUserspaceRouter(logf logger.Logf, tunDev tun.Device, netMon *netmon.Monitor, health *health.Tracker, bus *eventbus.Bus) (router.Router, error) {
	tunname, err := tunDev.Name()
	if err != nil {
		return nil, err
	}

	cmd := osCommandRunner{
		ambientCapNetAdmin: useAmbientCaps(),
	}

	return newUserspaceRouterAdvanced(logf, tunname, netMon, cmd, health, bus)
}

func newUserspaceRouterAdvanced(logf logger.Logf, tunname string, netMon *netmon.Monitor, cmd commandRunner, health *health.Tracker, bus *eventbus.Bus) (router.Router, error) {
	r := newLinuxRouter(routerFixed{
		logf:    logf,
		tunname: tunname,
		netMon:  netMon,
		health:  health,
		cmd:     cmd,
	})
	// Must be last; see subscribeEvents.
	r.subscribeEvents(bus)
	return r, nil
}

// newLinuxRouter builds a fully initialized linuxRouter that isn't yet
// connected to the eventbus. Everything fixed for the router's lifetime
// arrives in fixed, whose unset fields newLinuxRouter fills in with their
// production defaults, so a returned router has nothing left to set before
// subscribeEvents apart from the mu-guarded fields tests replace.
func newLinuxRouter(fixed routerFixed) *linuxRouter {
	if fixed.ipPolicyPrefBase == 0 {
		fixed.ipPolicyPrefBase = defaultIPPolicyPrefBase
	}
	if fixed.ipRuleFixLimiter == nil {
		fixed.ipRuleFixLimiter = rate.NewLimiter(rate.Every(5*time.Second), 10)
	}
	if fixed.underlayRepairLimiter == nil {
		fixed.underlayRepairLimiter = rate.NewLimiter(rate.Every(5*time.Second), 10)
	}
	r := &linuxRouter{
		routerFixed:   fixed,
		netfilterMode: netfilterOff,
	}
	if r.interfaceV6Usable == nil {
		r.interfaceV6Usable = func() bool { return interfaceV6UsableForTun(r.tunname) }
	}
	if r.rpFilterStrictV4 == nil {
		r.rpFilterStrictV4 = r.rpFilterStrictV4FromSysctl
	}
	r.underlayAddrs = r.underlayAddrsFromNetMon
	if r.useIPCommand() {
		r.ipRuleAvailable = (r.cmd.run("ip", "rule") == nil)
	} else {
		if rules, err := netlink.RuleList(netlink.FAMILY_V4); err != nil {
			r.logf("error querying IP rules (does kernel have IP_MULTIPLE_TABLES?): %v", err)
			r.logf("warning: running without policy routing")
		} else {
			r.logf("[v1] policy routing available; found %d rules", len(rules))
			r.ipRuleAvailable = true
		}
	}

	// A common installation of OpenWRT involves use of the 'mwan3' package.
	// This package installs ip-tables rules like:
	//  -A mwan3_fallback_policy -m mark --mark 0x0/0x3f00 -j MARK --set-xmark 0x100/0x3f00
	//
	// which coupled with an ip rule:
	//  2001: from all fwmark 0x100/0x3f00 lookup 1
	//
	// has the effect of gobbling tailscale packets, because tailscale by default installs
	// its policy routing rules at priority 52xx.
	//
	// As such, if we are running on openWRT, detect a mwan3 config, AND detect a rule
	// with a preference 2001 (corresponding to the first interface wman3 manages), we
	// shift the priority of our policies to 13xx. This effectively puts us between mwan3's
	// permit-by-src-ip rules and mwan3 lookup of its own routing table which would drop
	// the packet.
	isMWAN3, err := checkOpenWRTUsingMWAN3()
	if err != nil {
		r.logf("error checking mwan3 installation: %v", err)
	} else if isMWAN3 {
		r.ipPolicyPrefBase = mwan3IPPolicyPrefBase
		r.logf("mwan3 on openWRT detected, switching policy base priority to 1300")
	}

	r.fixupWSLMTU()
	return r
}

// subscribeEvents connects r to the eventbus. From the first SubscribeFunc
// on, callbacks run concurrently on eventbus goroutines and read r's
// routerFixed fields without holding mu. Those reads are race-free only
// because every write to them happens before this call; eventbus
// registration provides the happens-before edge. So:
//
//   - call subscribeEvents exactly once, as the last step of construction;
//   - never write a routerFixed field after calling it.
//
// TestSubscribeEventsAfterInit enforces this under the race detector.
func (r *linuxRouter) subscribeEvents(bus *eventbus.Bus) {
	if r.eventClient != nil {
		panic("linuxRouter.subscribeEvents called twice")
	}
	ec := bus.Client("router-linux")
	r.eventClient = ec
	r.rulesAddedPub = eventbus.Publish[AddIPRules](ec)
	eventbus.SubscribeFunc(ec, func(rs netmon.RuleDeleted) {
		r.onIPRuleDeleted(rs.Family, rs.Table, rs.Priority)
	})
	eventbus.SubscribeFunc(ec, func(pu router.PortUpdate) {
		r.logf("portUpdate(port=%v, network=%s)", pu.UDPPort, pu.EndpointNetwork)
		if err := r.updateMagicsockPort(pu.UDPPort, pu.EndpointNetwork); err != nil {
			r.logf("updateMagicsockPort(port=%v, network=%s) failed: %v", pu.UDPPort, pu.EndpointNetwork, err)
		}
		// The rp_filter magicsock port rules follow the port.
		r.queueNetworkChange()
	})
	eventbus.SubscribeFunc(ec, func(netmon.ChangeDelta) {
		r.queueNetworkChange()
	})
}

// after runs f after d on the router's timer hook (routerFixed.afterFunc),
// which tests replace to drive the router's timers instead of waiting on
// the wall clock.
func (r *linuxRouter) after(d time.Duration, f func()) {
	if r.afterFunc != nil {
		r.afterFunc(d, f)
		return
	}
	time.AfterFunc(d, f)
}

// ipCmdSupportsFwmask returns true if the system 'ip' binary supports using a
// fwmark stanza with a mask specified. To our knowledge, everything except busybox
// pre-1.33 supports this.
func ipCmdSupportsFwmask() (bool, error) {
	ipPath, err := exec.LookPath("ip")
	if err != nil {
		return false, fmt.Errorf("lookpath: %v", err)
	}
	stat, err := os.Lstat(ipPath)
	if err != nil {
		return false, fmt.Errorf("lstat: %v", err)
	}
	if stat.Mode()&os.ModeSymlink == 0 {
		// Not a symlink, so can't be busybox. Must be regular ip utility.
		return true, nil
	}

	linkDest, err := os.Readlink(ipPath)
	if err != nil {
		return false, err
	}
	if !strings.Contains(strings.ToLower(linkDest), "busybox") {
		// Not busybox, presumably supports fwmark masks.
		return true, nil
	}

	// If we got this far, the ip utility is a busybox version with an
	// unknown version.
	// We run `ip --version` and look for the busybox banner (which
	// is a stable 'BusyBox vX.Y.Z (<builddate>)' string) to determine
	// the version.
	out, err := exec.Command("ip", "--version").CombinedOutput()
	if err != nil {
		return false, err
	}
	major, minor, _, err := busyboxParseVersion(string(out))
	if err != nil {
		return false, nil
	}

	// Support for masks added in 1.33.0.
	switch {
	case major > 1:
		return true, nil
	case major == 1 && minor >= 33:
		return true, nil
	default:
		return false, nil
	}
}

func busyboxParseVersion(output string) (major, minor, patch int, err error) {
	bannerStart := strings.Index(output, "BusyBox v")
	if bannerStart < 0 {
		return 0, 0, 0, errors.New("missing BusyBox banner")
	}
	bannerEnd := bannerStart + len("BusyBox v")

	end := strings.Index(output[bannerEnd:], " ")
	if end < 0 {
		return 0, 0, 0, errors.New("missing end delimiter")
	}

	elements := strings.Split(output[bannerEnd:bannerEnd+end], ".")
	if len(elements) < 3 {
		return 0, 0, 0, fmt.Errorf("expected 3 version elements, got %d", len(elements))
	}

	if major, err = strconv.Atoi(elements[0]); err != nil {
		return 0, 0, 0, fmt.Errorf("parsing major: %v", err)
	}
	if minor, err = strconv.Atoi(elements[1]); err != nil {
		return 0, 0, 0, fmt.Errorf("parsing minor: %v", err)
	}
	if patch, err = strconv.Atoi(elements[2]); err != nil {
		return 0, 0, 0, fmt.Errorf("parsing patch: %v", err)
	}
	return major, minor, patch, nil
}

func useAmbientCaps() bool {
	if getDistroFunc() != distro.Synology {
		return false
	}
	return distro.DSMVersion() >= 7
}

var forceIPCommand = envknob.RegisterBool("TS_DEBUG_USE_IP_COMMAND")

// disableSrcValidMark, if true, disables setting
// net.ipv4.conf.all.src_valid_mark=1, which is normally enabled along with the
// connmark-based rp_filter workaround.
var disableSrcValidMark = envknob.RegisterBool("TS_DEBUG_DISABLE_SRC_VALID_MARK")

// useIPCommand reports whether r should use the "ip" command (or its
// fake commandRunner for tests) instead of netlink.
func (r *linuxRouter) useIPCommand() bool {
	if r.cmd == nil {
		panic("invalid init")
	}
	if forceIPCommand() {
		return true
	}
	// In the future we might need to fall back to using the "ip"
	// command if, say, netlink is blocked somewhere but the ip
	// command is allowed to use netlink. For now we only use the ip
	// command runner in tests.
	_, ok := r.cmd.(osCommandRunner)
	return !ok
}

// fwmaskWorks reports whether we can use 'ip rule...fwmark <mark>/<mask>'.
// This is computed lazily on first use. By default, we don't run the "ip"
// command, so never actually runs this. But the "ip" command is used in tests
// and can be forced. (see useIPCommand)
func (r *linuxRouter) fwmaskWorks() bool {
	if v, ok := r.fwmaskWorksLazy.Get(); ok {
		return v
	}
	// To be a good denizen of the 4-byte 'fwmark' bitspace on every packet, we try to
	// only use the third byte. However, support for masking to part of the fwmark bitspace
	// was only added to busybox in 1.33.0. As such, we want to detect older versions and
	// not issue such a stanza.
	v, err := ipCmdSupportsFwmask()
	if err != nil {
		r.logf("failed to determine ip command fwmask support: %v", err)
	}
	r.fwmaskWorksLazy.Set(v)
	if v {
		r.logf("[v1] ip command supports fwmark masks")
	} else {
		r.logf("[v1] ip command does NOT support fwmark masks")
	}
	return v
}

// AddIPRules is used as an event signal to signify that rules have been added.
// It is added to aid testing, but could be extended if there's a reason for it.
type AddIPRules struct{}

// onIPRuleDeleted is the callback from the network monitor for when an IP
// policy rule is deleted. See Issue 1591.
//
// If an ip rule is deleted (with pref number 52xx, as Tailscale sets), then
// set a timer to restore our rules, in case they were deleted. The timer lets
// us do one fixup in response to a batch of rule deletes. It also lets us
// delay arbitrarily to prevent a high-speed fight over the rule between
// competing processes. (Although empirically, systemd doesn't fight us
// like that... yet.)
//
// Note that we don't care about the table number. We don't strictly even care
// about the priority number. We could just do this in response to any netlink
// change. Filtering by known priority ranges cuts back on some logspam.
//
// family is the deleted rule's address family (unix.AF_INET or AF_INET6),
// or 0 if unknown. IPv6 deletions are ignored while we have no IPv6 rules
// installed (no usable IPv6), as there's nothing of ours to restore.
func (r *linuxRouter) onIPRuleDeleted(family uint8, table uint8, priority uint32) {
	if int(priority) < r.ipPolicyPrefBase || int(priority) >= (r.ipPolicyPrefBase+100) {
		// Not our rule.
		return
	}
	if family == unix.AF_INET6 && !r.ipRulesV6.Load() {
		return
	}
	if r.isUnderlayRulePriority(int(priority)) {
		// rp_filter underlay rules are added and removed by us
		// as addresses come and go, so don't run the full restore
		// (which would feed back into ourselves). Instead do an
		// add-only repair in case another process deleted one of ours.
		// An external flush (systemd-networkd) also deletes the base
		// rules, whose events run the full restore below.
		r.scheduleUnderlaySrcRuleRepair()
		return
	}
	if r.ruleRestorePending.Swap(true) {
		// Another timer is already pending.
		return
	}
	rr := r.ipRuleFixLimiter.Reserve()
	if !rr.OK() {
		r.ruleRestorePending.Swap(false)
		return
	}

	r.rulesAddedPub.Publish(AddIPRules{})

	r.after(rr.Delay()+250*time.Millisecond, func() {
		if r.ruleRestorePending.Swap(false) && !r.closed.Load() {
			r.logf("somebody (likely systemd-networkd) deleted ip rules; restoring Tailscale's")
			r.justAddIPRules()
			r.restoreUnderlaySrcRules()
		}
	})
}

func (r *linuxRouter) Up() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.setNetfilterModeLocked(netfilterOff); err != nil {
		return fmt.Errorf("setting netfilter mode: %w", err)
	}
	if err := r.addIPRules(); err != nil {
		return fmt.Errorf("adding IP rules: %w", err)
	}
	// Remove rp_filter underlay source rules left by a previous instance
	// that didn't shut down cleanly. Set installs fresh ones as needed.
	r.sweepStaleUnderlaySrcRulesLocked()
	if err := r.upInterface(); err != nil {
		return fmt.Errorf("bringing interface up: %w", err)
	}

	return nil
}

func (r *linuxRouter) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed.Store(true)
	if r.unregNetMon != nil {
		r.unregNetMon()
	}
	r.eventClient.Close()

	// Clean up connmark rules
	if err := r.nfr.DelConnmarkSaveRule(); err != nil {
		r.logf("warning: failed to delete connmark rules: %v", err)
	}

	// Remove the rp_filter underlay rules last, once the interface (and
	// with it the exit node default route) and the base rules are gone,
	// even if one of those steps fails.
	defer func() {
		if err := r.removeUnderlaySrcRulesLocked(); err != nil {
			r.logf("warning: %v", err)
		}
	}()

	if err := r.downInterface(); err != nil {
		return err
	}
	if err := r.delIPRules(); err != nil {
		return err
	}
	if err := r.setNetfilterModeLocked(netfilterOff); err != nil {
		return err
	}
	if err := r.delRoutes(); err != nil {
		return err
	}

	r.addrs = nil
	r.routes = nil
	r.localRoutes = nil

	return nil
}

// setupNetfilterLocked initializes the NetfilterRunner in r.nfr. It expects r.nfr
// to be nil, or the current netfilter to be set to netfilterOff.
// kind should be either a linuxfw.FirewallMode, or the empty string for auto.
func (r *linuxRouter) setupNetfilterLocked(kind string) error {
	r.netfilterKind = kind

	var err error
	r.nfr, err = linuxfw.New(r.logf, r.netfilterKind)
	if err != nil {
		return fmt.Errorf("could not create new netfilter: %w", err)
	}

	return nil
}

// Set implements the Router interface.
func (r *linuxRouter) Set(cfg *router.Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Memoize the tun's IPv6 usability for the duration of this Set so the
	// per-address/route getV6Available calls don't each re-read /proc.
	// snapshotV6Usable runs now; the closure it returns (trailing ()) is
	// deferred to clear the memo on return.
	defer r.snapshotV6Usable()()
	var errs []error
	if cfg == nil {
		cfg = &shutdownConfig
	}

	if cfg.NetfilterKind != r.netfilterKind {
		if err := r.setNetfilterModeLocked(netfilterOff); err != nil {
			err = fmt.Errorf("could not disable existing netfilter: %w", err)
			errs = append(errs, err)
		} else {
			r.nfr = nil
			if err := r.setupNetfilterLocked(cfg.NetfilterKind); err != nil {
				errs = append(errs, err)
			}
		}
	}

	if err := r.setNetfilterModeLocked(cfg.NetfilterMode); err != nil {
		errs = append(errs, err)
	}

	// Install the rp_filter underlay rules (add only) before the exit node
	// default route below, so replies to tailscaled's sockets are never
	// dropped in between. Removals wait for the full reconcile after the
	// routes have changed. This is best effort: a failure shouldn't fail
	// Set or mark the router unhealthy. The full reconcile below retries,
	// and logs.
	r.exitRouteV4 = slices.Contains(cfg.Routes, tsaddr.AllIPv4()) || r.routes[tsaddr.AllIPv4()]
	r.exitRouteV6 = slices.Contains(cfg.Routes, tsaddr.AllIPv6()) || r.routes[tsaddr.AllIPv6()]
	r.updateUnderlaySrcRulesLocked(true)

	newLocalRoutes, err := cidrDiff("localRoute", r.localRoutes, cfg.LocalRoutes, r.addThrowRoute, r.delThrowRoute, r.logf)
	if err != nil {
		errs = append(errs, err)
	}
	r.localRoutes = newLocalRoutes

	newRoutes, err := cidrDiff("route", r.routes, cfg.Routes, r.addRoute, r.delRoute, r.logf)
	if err != nil {
		errs = append(errs, err)
	}
	r.routes = newRoutes

	prevAddrs := r.addrs
	newAddrs, err := cidrDiff("addr", r.addrs, cfg.LocalAddrs, r.addAddress, r.delAddress, r.logf)
	if err != nil {
		errs = append(errs, err)
	}
	r.addrs = newAddrs

	newServiceAddrs, err := cidrDiff("serviceAddr", r.serviceAddrs, cfg.ServiceAddrs, r.addServiceAddr, r.delServiceAddr, r.logf)
	if err != nil {
		errs = append(errs, err)
	}
	r.serviceAddrs = newServiceAddrs

	// r.addrs only tracks what this instance configured, so it misses
	// Tailscale addresses a previous instance left on a persistent tailscale0.
	// After the reconcile above (so our own addresses and their loopback rules
	// are installed first), sweep any Tailscale-range interface address that
	// isn't desired and that we don't already track (prevAddrs). Like cidrDiff,
	// this trusts cfg.LocalAddrs to be authoritative. See #19974.
	//
	// The sweep leaves cfg.ServiceAddrs alone. An operator serving a Tailscale
	// Service in TUN mode may assign its addresses to the tunnel interface.
	// The sweep is also skipped while cfg.LocalAddrs is empty, such as after
	// "tailscale down". That config carries no ServiceAddrs, so the sweep
	// could not tell a Service address from a stale one. The next Set with
	// addresses runs the sweep again.
	//
	// TODO(bcreane): a late orphan with no config change -- IPv6 becoming
	// available, or an external re-add -- isn't caught here; re-run this sweep on
	// netmon.ChangeDelta to handle it. See tailscale/corp#43882.
	wantAddrs := set.SetOf(cfg.LocalAddrs)
	if len(cfg.LocalAddrs) == 0 {
		r.lastScanAddrs = nil
	} else if r.lastScanAddrs == nil || !r.lastScanAddrs.Equal(wantAddrs) {
		if ifaceAddrs, err := r.tailscaleInterfaceAddrs(); err != nil {
			r.logf("router: enumerating interface addresses failed, skipping orphan cleanup: %v", err)
		} else {
			r.lastScanAddrs = wantAddrs
			kernelAddrs := r.deletableAddrs(ifaceAddrs)
			serviceAddrs := make(set.Set[netip.Addr], len(cfg.ServiceAddrs))
			for _, p := range cfg.ServiceAddrs {
				serviceAddrs.Add(p.Addr())
			}
			var removed []netip.Prefix
			for p := range orphanedAddrs(kernelAddrs, cfg.LocalAddrs) {
				if prevAddrs[p] {
					continue // an address we were tracking; cidrDiff already handled it
				}
				if serviceAddrs.Contains(p.Addr()) {
					continue // assigned by the operator for a Service; not ours to remove
				}
				if err := r.delAddress(p); err != nil {
					r.logf("router: removing stale address %v from %s failed: %v", p, r.tunname, err)
					errs = append(errs, err)
					continue
				}
				removed = append(removed, p)
			}
			if len(removed) > 0 {
				r.logf("router: removed %d stale Tailscale address(es) from %s left by a previous instance: %v", len(removed), r.tunname, removed)
			}
		}
	}

	// Keep strict rp_filter working for replies to tailscaled's own
	// sockets while table 52 holds an exit-node default route. Runs after
	// r.routes and r.addrs are updated, as it depends on both.
	// Follow the default routes actually installed, not the desired
	// config: if deleting one failed, it's still there and so must the
	// rules be.
	r.exitRouteV4 = r.routes[tsaddr.AllIPv4()]
	r.exitRouteV6 = r.routes[tsaddr.AllIPv6()]
	r.logUnderlayErrLocked(r.updateUnderlaySrcRulesLocked(false))

	// Ensure that the SNAT rule is added or removed as needed.
	switch {
	case cfg.SNATSubnetRoutes == r.snatSubnetRoutes:
		// state already correct, nothing to do.
	case cfg.SNATSubnetRoutes:
		if err := r.addSNATRule(); err != nil {
			errs = append(errs, err)
		}
	default:
		if err := r.delSNATRule(); err != nil {
			errs = append(errs, err)
		}
	}
	r.snatSubnetRoutes = cfg.SNATSubnetRoutes

	// As above, for stateful filtering
	switch {
	case cfg.StatefulFiltering == r.statefulFiltering:
		// state already correct, nothing to do.
	case cfg.StatefulFiltering:
		if err := r.addStatefulRuleLocked(); err != nil {
			errs = append(errs, err)
		}
	default:
		if err := r.delStatefulRuleLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	r.statefulFiltering = cfg.StatefulFiltering
	r.updateStatefulFilteringWithDockerWarning(cfg)

	// Connmark rules for rp_filter compatibility.
	// Restoring the bypass mark on replies lets mark-aware reverse path
	// checks (e.g. an nftables "fib saddr . mark . iif oif" rule) pass. The
	// kernel's own rp_filter only consults the mark when
	// src_valid_mark=1, which we deliberately don't set (see #19796); for
	// that case, see the underlay source rules in rpfilter_linux.go.
	// Gate on r.netfilterMode (actual state) rather than cfg.NetfilterMode
	// (desired state) so we don't call into the runner when chain setup failed.
	netfilterOn := r.netfilterMode == netfilterOn
	switch {
	case netfilterOn == r.connmarkEnabled:
		// state already correct, nothing to do.
	case netfilterOn:
		r.logf("enabling connmark-based rp_filter workaround")
		if err := r.nfr.AddConnmarkSaveRule(); err != nil {
			r.logf("warning: failed to add connmark rules (rp_filter workaround may not work): %v", err)
			errs = append(errs, fmt.Errorf("enabling connmark rules: %w", err))
		} else {
			// Only update state on success to keep it in sync with actual rules
			r.connmarkEnabled = true
		}
<<<<<<< HEAD
		// Enable src_valid_mark so the kernel uses the packet's fwmark
		// during the rp_filter reverse-path check. Without this, the
		// connmark restore in mangle/PREROUTING is ineffective — rp_filter
		// does its routing lookup with fwmark=0, ignoring the restored
		// bypass mark, and drops reply packets as martians.
		if disableSrcValidMark() {
			r.logf("skipping src_valid_mark sysctl (disabled via TS_DEBUG_DISABLE_SRC_VALID_MARK)")
		} else if err := writeSysctl("net.ipv4.conf.all.src_valid_mark", "1"); err != nil {
			r.logf("warning: failed to enable src_valid_mark: %v", err)
		}
=======
>>>>>>> 7515c8699 (Revert "wgengine/router/osrouter: enable src_valid_mark for rp_filter workaround")
	default:
		r.logf("disabling connmark-based rp_filter workaround")
		if err := r.nfr.DelConnmarkSaveRule(); err != nil {
			// Deletion errors are only logged, not returned, because:
			// 1. Rules may not exist (e.g., first run or after manual deletion)
			// 2. Failure to delete is less critical than failure to add
			// 3. We still want to update state to attempt re-add on next enable
			r.logf("warning: failed to delete connmark rules: %v", err)
		}
		// Always clear state when disabling, even if delete failed
		r.connmarkEnabled = false
	}

	// Issue 11405: enable IP forwarding on gokrazy.
	advertisingRoutes := len(cfg.SubnetRoutes) > 0
	if getDistroFunc() == distro.Gokrazy && advertisingRoutes {
		r.enableIPForwarding()
	}

	// Remove the rule to drop off-tailnet CGNAT traffic, if needed.
	if netfilterOn || r.netfilterMode == netfilterNoDivert {
		var cgnatMode linuxfw.CGNATMode
		if cfg.RemoveCGNATDropRule {
			cgnatMode = linuxfw.CGNATModeReturn
		} else {
			cgnatMode = linuxfw.CGNATModeDrop
		}
		err := r.setCGNATDropModeLocked(cgnatMode)
		if err != nil {
			errs = append(errs, fmt.Errorf("set cgnat mode: %w", err))
		}
	}

	return errors.Join(errs...)
}

// setCGNATDropModeLocked clears old rules and add new rules for the desired
// behavior for incoming non-Tailscale CGNAT packets.
// [linuxRouter.mu] must be held.
func (r *linuxRouter) setCGNATDropModeLocked(want linuxfw.CGNATMode) error {
	if want == r.cgnatMode {
		return nil
	}
	// r.cgnatMode is empty at initial startup, before this function has been
	// called for the first time. In that case, we can skip deleting old
	// rules, because there aren't any.
	if r.cgnatMode != "" {
		err := r.nfr.DelExternalCGNATRules(r.cgnatMode, r.tunname)
		if err != nil {
			return fmt.Errorf("clear old cgnat rules: %w", err)
		}
	}
	err := r.nfr.AddExternalCGNATRules(want, r.tunname)
	if err != nil {
		// We currently have no rules set, so change the state to reflect that
		// so we might try again on a future Router update.
		r.cgnatMode = ""
		return fmt.Errorf("add new cgnat rules: %w", err)
	}
	r.cgnatMode = want
	return nil
}

var dockerStatefulFilteringWarnable = health.Register(&health.Warnable{
	Code:     "docker-stateful-filtering",
	Title:    "Docker with stateful filtering",
	Severity: health.SeverityMedium,
	Text:     health.StaticMessage("Stateful filtering is enabled and Docker was detected; this may prevent Docker containers on this host from resolving DNS and connecting to Tailscale nodes. See https://tailscale.com/s/stateful-docker"),
})

func (r *linuxRouter) updateStatefulFilteringWithDockerWarning(cfg *router.Config) {
	// If stateful filtering is disabled, clear the warning.
	if !r.statefulFiltering {
		r.health.SetHealthy(dockerStatefulFilteringWarnable)
		return
	}

	advertisingRoutes := len(cfg.SubnetRoutes) > 0

	// TODO(andrew-d,maisem): we might want to check if we're running in a
	// container, since, if so, stateful filtering might prevent other
	// containers from connecting through the Tailscale in this container.
	//
	// For now, just check for the case where we're running Tailscale on
	// the host and Docker is also running.

	// If this node isn't a subnet router or exit node, then we would never
	// have allowed traffic from a Docker container in to Tailscale, since
	// there wouldn't be an AllowedIP for the container's source IP. So we
	// don't need to warn in this case.
	//
	// cfg.SubnetRoutes contains all subnet routes for the node, including
	// the default route (0.0.0.0/0 or ::/0) if this node is an exit node.
	if advertisingRoutes {
		// Check for the presence of a Docker interface and warn if it's found
		// on the system.
		//
		// TODO(andrew-d): do a better job at detecting Docker, e.g. by looking
		// for it in the $PATH or by checking for the presence of the Docker
		// socket/daemon/etc.
		ifstate := r.netMon.InterfaceState()
		if _, found := ifstate.Interface["docker0"]; found {
			r.health.SetUnhealthy(dockerStatefulFilteringWarnable, nil)
			return
		}
	}

	// If we get here, then we have no warnings; clear anything existing.
	r.health.SetHealthy(dockerStatefulFilteringWarnable)
}

// updateMagicsockPort implements the Router interface.
func (r *linuxRouter) updateMagicsockPort(port uint16, network string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	// The rp_filter underlay rules don't use netfilter, so record the port
	// for them first, whatever happens with the netfilter rule below. They
	// only have IPv4 port rules.
	if network == "udp4" {
		r.underlayMagicsockPortV4 = port
	}
	if r.nfr == nil {
		if err := r.setupNetfilterLocked(r.netfilterKind); err != nil {
			return fmt.Errorf("could not setup netfilter: %w", err)
		}
	}

	var magicsockPort *uint16
	switch network {
	case "udp4":
		magicsockPort = &r.magicsockPortV4
	case "udp6":
		// Skip setting up MagicSock port if the host does not support
		// IPv6. MagicSock IPv6 port needs a filter rule to function. In
		// some cases (hosts with partial iptables support) filter
		// tables are not supported, so skip setting up the port for
		// those hosts too.
		if !r.getV6FilteringAvailable() {
			return nil
		}
		magicsockPort = &r.magicsockPortV6
	default:
		return fmt.Errorf("unsupported network %s", network)
	}

	// set the port, we'll make the firewall rule when netfilter turns back on
	if r.netfilterMode == netfilterOff {
		*magicsockPort = port
		return nil
	}

	if *magicsockPort == port {
		return nil
	}

	if *magicsockPort != 0 {
		if err := r.nfr.DelMagicsockPortRule(*magicsockPort, network); err != nil {
			return fmt.Errorf("del magicsock port rule: %w", err)
		}
	}

	if port != 0 {
		if err := r.nfr.AddMagicsockPortRule(port, network); err != nil {
			return fmt.Errorf("add magicsock port rule: %w", err)
		}
	}

	*magicsockPort = port
	return nil
}

// setNetfilterModeLocked switches the router to the given netfilter
// mode. Netfilter state is created or deleted appropriately to
// reflect the new mode, and r.snatSubnetRoutes is updated to reflect
// the current state of subnet SNATing.
func (r *linuxRouter) setNetfilterModeLocked(mode preftype.NetfilterMode) error {
	if !platformCanNetfilter() {
		mode = netfilterOff
	}

	if r.nfr == nil {
		if err := r.setupNetfilterLocked(r.netfilterKind); err != nil {
			return err
		}
	}

	if r.netfilterMode == mode {
		return nil
	}

	// Depending on the netfilter mode we switch from and to, we may
	// have created the Tailscale netfilter chains. If so, we have to
	// go back through existing router state, and add the netfilter
	// rules for that state.
	//
	// This bool keeps track of whether the current state transition
	// is one that requires adding rules of existing state.
	reprocess := false

	switch mode {
	case netfilterOff:
		switch r.netfilterMode {
		case netfilterNoDivert:
			if err := r.nfr.DelBase(); err != nil {
				return err
			}
			if err := r.nfr.DelChains(); err != nil {
				r.logf("note: %v", err)
				// harmless, continue.
				// This can happen if someone left a ref to
				// this table somewhere else.
			}
		case netfilterOn:
			if err := r.nfr.DelHooks(r.logf); err != nil {
				return err
			}
			if err := r.nfr.DelBase(); err != nil {
				return err
			}
			if err := r.nfr.DelChains(); err != nil {
				r.logf("note: %v", err)
				// harmless, continue.
				// This can happen if someone left a ref to
				// this table somewhere else.
			}
		}
		r.snatSubnetRoutes = false
	case netfilterNoDivert:
		switch r.netfilterMode {
		case netfilterOff:
			reprocess = true
			if err := r.nfr.AddChains(); err != nil {
				return err
			}
			if err := r.nfr.AddBase(r.tunname); err != nil {
				return err
			}
			if r.magicsockPortV4 != 0 {
				if err := r.nfr.AddMagicsockPortRule(r.magicsockPortV4, "udp4"); err != nil {
					return fmt.Errorf("could not add magicsock port rule v4: %w", err)
				}
			}
			if r.magicsockPortV6 != 0 && r.getV6FilteringAvailable() {
				if err := r.nfr.AddMagicsockPortRule(r.magicsockPortV6, "udp6"); err != nil {
					return fmt.Errorf("could not add magicsock port rule v6: %w", err)
				}
			}
			r.snatSubnetRoutes = false
		case netfilterOn:
			if err := r.nfr.DelHooks(r.logf); err != nil {
				return err
			}
		}
	case netfilterOn:
		// Because of bugs in old version of iptables-compat,
		// we can't add a "-j ts-forward" rule to FORWARD
		// while ts-forward contains an "-m mark" rule. But
		// we can add the row *before* populating ts-forward.
		// So we have to delBase, then add the hooks,
		// then re-addBase, just in case.
		switch r.netfilterMode {
		case netfilterOff:
			reprocess = true
			if err := r.nfr.AddChains(); err != nil {
				return err
			}
			if err := r.nfr.DelBase(); err != nil {
				return err
			}
			// AddHooks adds the ts loopback rule.
			if err := r.nfr.AddHooks(); err != nil {
				return err
			}
			// AddBase adds base ts rules
			if err := r.nfr.AddBase(r.tunname); err != nil {
				return err
			}
			if r.magicsockPortV4 != 0 {
				if err := r.nfr.AddMagicsockPortRule(r.magicsockPortV4, "udp4"); err != nil {
					return fmt.Errorf("could not add magicsock port rule v4: %w", err)
				}
			}
			if r.magicsockPortV6 != 0 && r.getV6FilteringAvailable() {
				if err := r.nfr.AddMagicsockPortRule(r.magicsockPortV6, "udp6"); err != nil {
					return fmt.Errorf("could not add magicsock port rule v6: %w", err)
				}
			}
			r.snatSubnetRoutes = false
		case netfilterNoDivert:
			reprocess = true
			if err := r.nfr.DelBase(); err != nil {
				return err
			}
			if err := r.nfr.AddHooks(); err != nil {
				return err
			}
			if err := r.nfr.AddBase(r.tunname); err != nil {
				return err
			}
			r.snatSubnetRoutes = false
		}
	default:
		panic("unhandled netfilter mode")
	}

	r.netfilterMode = mode

	if !reprocess {
		return nil
	}

	for cidr := range r.addrs {
		if err := r.addLoopbackRule(cidr.Addr()); err != nil {
			return fmt.Errorf("error adding loopback rule: %w", err)
		}
	}
	for cidr := range r.serviceAddrs {
		if err := r.addLoopbackRule(cidr.Addr()); err != nil {
			return fmt.Errorf("error adding service loopback rule: %w", err)
		}
	}

	// Re-add the CGNAT rules if we had any set.
	// This does not call [linuxRouter.setCGNATDropModeLocked] because that
	// function assumes that [linuxRouter.cgnatMode] accurately represents the
	// current state in the firewall. This would not be true when we hit this
	// code path, and is what we're fixing up here.
	if r.cgnatMode != "" {
		if err := r.nfr.AddExternalCGNATRules(r.cgnatMode, r.tunname); err != nil {
			// We currently have no rules set, so change the state to reflect that
			// so we might try again on a future Router update.
			r.cgnatMode = ""
			return fmt.Errorf("add cgnat rules: %w", err)
		}
	}

	return nil
}

// getV6FilteringAvailable returns true if the router is able to setup the
// required tailscale filter rules for IPv6.
func (r *linuxRouter) getV6FilteringAvailable() bool {
	if r.nfr == nil {
		return false
	}
	return r.nfr.HasIPV6() && r.nfr.HasIPV6Filter()
}

// getV6Available reports whether the router can manage IPv6. r.nfr can be nil if
// setupNetfilterLocked failed earlier in Set (which continues on error), so
// treat a nil runner as no IPv6 rather than dereferencing it.
//
// It requires both global IPv6 support (the netfilter runner) and IPv6 on the
// tun interface itself, which can differ: the kernel may refuse IPv6 on the tun
// while global IPv6 is fine. The per-interface check consults /proc, so within
// a single Set (which calls this once per address and route) the result is
// snapshotted by snapshotV6Usable rather than re-read each time. See #20447.
func (r *linuxRouter) getV6Available() bool {
	if r.nfr == nil {
		return false
	}
	switch memoV6(r.interfaceV6UsableMemo.Load()) {
	case memoV6Usable:
		return r.nfr.HasIPV6()
	case memoV6Unusable:
		return false
	default: // memoV6Unset: no snapshot active, read live.
		return r.nfr.HasIPV6() && r.interfaceV6Usable()
	}
}

// memoV6 is the state of a linuxRouter.interfaceV6UsableMemo snapshot.
type memoV6 int32

const (
	memoV6Unset    memoV6 = iota // no snapshot active; read live
	memoV6Usable                 // snapshot: IPv6 usable on the tun interface
	memoV6Unusable               // snapshot: IPv6 not usable on the tun interface
)

// snapshotV6Usable memoizes interfaceV6Usable for the duration of a Set, so
// its many getV6Available calls don't each hit /proc. It returns a function
// that clears the snapshot, intended to be deferred. The snapshot is taken
// once: an IPv6-enabled flip concurrent with a single Set is rare and, since a
// stray v6 operation is no longer fatal, harmless until the next Set. See
// #20447.
func (r *linuxRouter) snapshotV6Usable() func() {
	m := memoV6Unusable
	if r.interfaceV6Usable() {
		m = memoV6Usable
	}
	r.interfaceV6UsableMemo.Store(int32(m))
	return func() { r.interfaceV6UsableMemo.Store(int32(memoV6Unset)) }
}

// interfaceV6UsableForTun reports whether the kernel has IPv6 enabled on the
// named interface. The kernel creates /proc/sys/net/ipv6/conf/<iface>/ only
// once IPv6 is up on the interface (e.g. an MTU below the 1280-byte IPv6
// minimum removes it entirely), and disable_ipv6 within it reflects whether
// IPv6 has since been turned off explicitly.
func interfaceV6UsableForTun(tunname string) bool {
	if tunname == "" {
		return false
	}
	// Open under conf/ with os.OpenInRoot so a "../" or symlink in tunname can't
	// escape the directory.
	f, err := os.OpenInRoot("/proc/sys/net/ipv6/conf", filepath.Join(tunname, "disable_ipv6"))
	if err != nil {
		// A missing directory/knob means IPv6 isn't up on the interface, so it's
		// unavailable. Any other error (e.g. EACCES, or tunname escaping the
		// root) means we couldn't read the knob; assume IPv6 is usable rather
		// than skipping it on a transient or defensive error.
		return !os.IsNotExist(err)
	}
	defer f.Close()
	bs, err := io.ReadAll(f)
	if err != nil {
		return true // couldn't read; assume usable
	}
	disabled, err := strconv.ParseBool(strings.TrimSpace(string(bs)))
	if err != nil {
		return true // unparseable; assume usable
	}
	return !disabled
}

// addAddress adds an IP/mask to the tunnel interface. Fails if the
// address is already assigned to the interface, or if the addition
// fails.
func (r *linuxRouter) addAddress(addr netip.Prefix) error {
	if !r.getV6Available() && addr.Addr().Is6() {
		return nil
	}
	if r.useIPCommand() {
		if err := r.cmd.run("ip", "addr", "add", addr.String(), "dev", r.tunname); err != nil {
			return fmt.Errorf("adding address %q to tunnel interface: %w", addr, err)
		}
	} else {
		link, err := r.link()
		if err != nil {
			return fmt.Errorf("adding address %v, %w", addr, err)
		}
		if err := netlink.AddrReplace(link, nlAddrOfPrefix(addr)); err != nil {
			return fmt.Errorf("adding address %v from tunnel interface: %w", addr, err)
		}
	}
	if err := r.addLoopbackRule(addr.Addr()); err != nil {
		return err
	}
	return nil
}

// delAddress removes an IP/mask from the tunnel interface. It attempts both the
// loopback-rule teardown and the address deletion even if the former fails, so a
// missing firewall rule can't leak the address; errors from both are joined.
func (r *linuxRouter) delAddress(addr netip.Prefix) error {
	var errs []error
	if err := r.delLoopbackRule(addr.Addr()); err != nil {
		errs = append(errs, err)
	}
	if err := r.delAddrRaw(addr); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// delAddrRaw deletes addr from the tunnel interface without the loopback-rule
// teardown that [linuxRouter.delAddress] does.
func (r *linuxRouter) delAddrRaw(addr netip.Prefix) error {
	if r.useIPCommand() {
		if err := r.cmd.run("ip", "addr", "del", addr.String(), "dev", r.tunname); err != nil {
			return fmt.Errorf("deleting address %q from tunnel interface: %w", addr, err)
		}
		return nil
	}
	link, err := r.link()
	if err != nil {
		return fmt.Errorf("deleting address %v, %w", addr, err)
	}
	if err := netlink.AddrDel(link, nlAddrOfPrefix(addr)); err != nil {
		return fmt.Errorf("deleting address %v from tunnel interface: %w", addr, err)
	}
	return nil
}

// isDeletableAddr reports whether ip, found on the tunnel interface, is a
// Tailscale-range address the live router should delete. It excludes IPv6 when
// IPv6 is unavailable so the Set-time sweep doesn't churn on addresses this
// instance couldn't have installed; the teardown path uses [tailscaleAddrs]
// instead and removes every Tailscale-range address.
func (r *linuxRouter) isDeletableAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !tsaddr.IsTailscaleIP(ip) {
		return false
	}
	return !ip.Is6() || r.getV6Available()
}

// tailscaleAddrs yields only the Tailscale-range addresses from addrs, per
// [tsaddr.IsTailscaleIP].
func tailscaleAddrs(addrs iter.Seq[netip.Prefix]) iter.Seq[netip.Prefix] {
	return func(yield func(netip.Prefix) bool) {
		for p := range addrs {
			if tsaddr.IsTailscaleIP(p.Addr()) && !yield(p) {
				return
			}
		}
	}
}

// deletableAddrs yields the addresses from addrs the live router should delete,
// per [linuxRouter.isDeletableAddr].
func (r *linuxRouter) deletableAddrs(addrs iter.Seq[netip.Prefix]) iter.Seq[netip.Prefix] {
	return func(yield func(netip.Prefix) bool) {
		for p := range addrs {
			if r.isDeletableAddr(p.Addr()) && !yield(p) {
				return
			}
		}
	}
}

// tailscaleInterfaceAddrs yields the addresses on the tunnel interface,
// preserving each kernel prefix length so a later delete matches. It errors if
// the interface can't be read.
func (r *linuxRouter) tailscaleInterfaceAddrs() (iter.Seq[netip.Prefix], error) {
	if r.useIPCommand() {
		return r.tailscaleInterfaceAddrsIPCommand()
	}
	link, err := r.link()
	if err != nil {
		return nil, err
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	var ret []netip.Prefix
	for _, a := range addrs {
		if a.IPNet == nil {
			continue
		}
		if pfx, ok := netipx.FromStdIPNet(a.IPNet); ok {
			ret = append(ret, pfx)
		}
	}
	return slices.Values(ret), nil
}

// tailscaleInterfaceAddrsIPCommand is the "ip" command implementation of
// [linuxRouter.tailscaleInterfaceAddrs], used in tests and when
// TS_DEBUG_USE_IP_COMMAND is set.
func (r *linuxRouter) tailscaleInterfaceAddrsIPCommand() (iter.Seq[netip.Prefix], error) {
	out, err := r.cmd.output("ip", "-oneline", "addr", "show", "dev", r.tunname)
	if err != nil {
		return nil, err
	}
	var ret []netip.Prefix
	for line := range bytes.Lines(out) {
		// `ip -oneline addr show` puts each address on one line as
		// "inet <cidr>" or "inet6 <cidr>".
		fields := strings.Fields(string(line))
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] != "inet" && fields[i] != "inet6" {
				continue
			}
			p, err := netip.ParsePrefix(fields[i+1])
			if err != nil {
				break
			}
			ret = append(ret, p)
			break
		}
	}
	return slices.Values(ret), nil
}

// orphanedAddrs yields the addresses in kernelAddrs that are not in desired,
// i.e. the stale addresses left on the interface that the sweep should remove.
func orphanedAddrs(kernelAddrs iter.Seq[netip.Prefix], desired []netip.Prefix) iter.Seq[netip.Prefix] {
	want := set.SetOf(desired)
	return func(yield func(netip.Prefix) bool) {
		for p := range kernelAddrs {
			if !want.Contains(p) && !yield(p) {
				return
			}
		}
	}
}

// addLoopbackRule adds a firewall rule to permit loopback traffic to
// a local Tailscale IP.
func (r *linuxRouter) addLoopbackRule(addr netip.Addr) error {
	if r.netfilterMode == netfilterOff {
		return nil
	}
	if addr.Is6() && !r.nfr.HasIPV6Filter() {
		return nil
	}

	if err := r.nfr.AddLoopbackRule(addr); err != nil {
		return err
	}
	return nil
}

// addServiceAddr permits loopback traffic from the address of a
// Tailscale Service this node hosts. Unlike [linuxRouter.addAddress],
// it does not assign the address: in TUN mode the operator puts it on a
// local interface, and in the default mode netstack terminates it.
func (r *linuxRouter) addServiceAddr(addr netip.Prefix) error {
	return r.addLoopbackRule(addr.Addr())
}

// delServiceAddr removes the rule added by [linuxRouter.addServiceAddr].
func (r *linuxRouter) delServiceAddr(addr netip.Prefix) error {
	return r.delLoopbackRule(addr.Addr())
}

// delLoopbackRule removes the firewall rule permitting loopback
// traffic to a Tailscale IP.
func (r *linuxRouter) delLoopbackRule(addr netip.Addr) error {
	if r.netfilterMode == netfilterOff {
		return nil
	}
	if addr.Is6() && !r.nfr.HasIPV6Filter() {
		return nil
	}

	if err := r.nfr.DelLoopbackRule(addr); err != nil {
		return err
	}
	return nil
}

// addRoute adds a route for cidr, pointing to the tunnel
// interface. Fails if the route already exists, or if adding the
// route fails.
func (r *linuxRouter) addRoute(cidr netip.Prefix) error {
	if !r.getV6Available() && cidr.Addr().Is6() {
		return nil
	}
	if r.useIPCommand() {
		return r.addRouteDef([]string{normalizeCIDR(cidr), "dev", r.tunname}, cidr)
	}
	linkIndex, err := r.linkIndex()
	if err != nil {
		return err
	}
	return netlink.RouteReplace(&netlink.Route{
		LinkIndex: linkIndex,
		Dst:       netipx.PrefixIPNet(cidr.Masked()),
		Table:     r.routeTable(),
	})
}

// addThrowRoute adds a throw route for the provided cidr.
// This has the effect that lookup in the routing table is terminated
// pretending that no route was found. Fails if the route already exists,
// or if adding the route fails.
func (r *linuxRouter) addThrowRoute(cidr netip.Prefix) error {
	if !r.ipRuleAvailable {
		return nil
	}
	if !r.getV6Available() && cidr.Addr().Is6() {
		return nil
	}
	if r.useIPCommand() {
		return r.addRouteDef([]string{"throw", normalizeCIDR(cidr)}, cidr)
	}
	err := netlink.RouteReplace(&netlink.Route{
		Dst:   netipx.PrefixIPNet(cidr.Masked()),
		Table: tailscaleRouteTable.Num,
		Type:  unix.RTN_THROW,
	})
	if err != nil {
		r.logf("THROW ERROR adding %v: %#v", cidr, err)
	}
	return err
}

func (r *linuxRouter) addRouteDef(routeDef []string, cidr netip.Prefix) error {
	if !r.getV6Available() && cidr.Addr().Is6() {
		return nil
	}
	args := append([]string{"ip", "route", "add"}, routeDef...)
	if r.ipRuleAvailable {
		args = append(args, "table", tailscaleRouteTable.ipCmdArg())
	}
	err := r.cmd.run(args...)
	if err == nil {
		return nil
	}

	// This is an ugly hack to detect failure to add a route that
	// already exists (as happens in when we're racing to add
	// kernel-maintained routes when enabling exit nodes w/o Local
	// LAN access, Issue 3060). Fortunately in the common case we
	// use netlink directly instead and don't exercise this code.
	if errCode(err) == 2 && strings.Contains(err.Error(), "RTNETLINK answers: File exists") {
		r.logf("ignoring route add of %v; already exists", cidr)
		return nil
	}
	return err
}

var (
	errESRCH  error = syscall.ESRCH
	errENOENT error = syscall.ENOENT
	errEEXIST error = syscall.EEXIST
)

// delRoute removes the route for cidr pointing to the tunnel
// interface. Fails if the route doesn't exist, or if removing the
// route fails.
func (r *linuxRouter) delRoute(cidr netip.Prefix) error {
	if !r.getV6Available() && cidr.Addr().Is6() {
		return nil
	}
	if r.useIPCommand() {
		return r.delRouteDef([]string{normalizeCIDR(cidr), "dev", r.tunname}, cidr)
	}
	linkIndex, err := r.linkIndex()
	if err != nil {
		return err
	}
	err = netlink.RouteDel(&netlink.Route{
		LinkIndex: linkIndex,
		Dst:       netipx.PrefixIPNet(cidr.Masked()),
		Table:     r.routeTable(),
	})
	if errors.Is(err, errESRCH) {
		// Didn't exist to begin with.
		return nil
	}
	return err
}

// delThrowRoute removes the throw route for the cidr. Fails if the route
// doesn't exist, or if removing the route fails.
func (r *linuxRouter) delThrowRoute(cidr netip.Prefix) error {
	if !r.ipRuleAvailable {
		return nil
	}
	if !r.getV6Available() && cidr.Addr().Is6() {
		return nil
	}
	if r.useIPCommand() {
		return r.delRouteDef([]string{"throw", normalizeCIDR(cidr)}, cidr)
	}
	err := netlink.RouteDel(&netlink.Route{
		Dst:   netipx.PrefixIPNet(cidr.Masked()),
		Table: r.routeTable(),
		Type:  unix.RTN_THROW,
	})
	if errors.Is(err, errESRCH) {
		// Didn't exist to begin with.
		return nil
	}
	return err
}

func (r *linuxRouter) delRouteDef(routeDef []string, cidr netip.Prefix) error {
	if !r.getV6Available() && cidr.Addr().Is6() {
		return nil
	}
	args := append([]string{"ip", "route", "del"}, routeDef...)
	if r.ipRuleAvailable {
		args = append(args, "table", tailscaleRouteTable.ipCmdArg())
	}
	err := r.cmd.run(args...)
	if err != nil {
		ok, err := r.hasRoute(routeDef, cidr)
		if err != nil {
			r.logf("warning: error checking whether %v even exists after error deleting it: %v", err)
		} else {
			if !ok {
				r.logf("warning: tried to delete route %v but it was already gone; ignoring error", cidr)
				return nil
			}
		}
	}
	return err
}

func dashFam(ip netip.Addr) string {
	if ip.Is6() {
		return "-6"
	}
	return "-4"
}

func (r *linuxRouter) hasRoute(routeDef []string, cidr netip.Prefix) (bool, error) {
	args := append([]string{"ip", dashFam(cidr.Addr()), "route", "show"}, routeDef...)
	if r.ipRuleAvailable {
		args = append(args, "table", tailscaleRouteTable.ipCmdArg())
	}
	out, err := r.cmd.output(args...)
	if err != nil {
		return false, err
	}
	return len(out) > 0, nil
}

func (r *linuxRouter) link() (netlink.Link, error) {
	link, err := netlink.LinkByName(r.tunname)
	if err != nil {
		return nil, fmt.Errorf("failed to look up link %q: %w", r.tunname, err)
	}
	return link, nil
}

func (r *linuxRouter) linkIndex() (int, error) {
	// TODO(bradfitz): cache this? It doesn't change often, and on start-up
	// hundreds of addRoute calls to add /32s can happen quickly.
	link, err := r.link()
	if err != nil {
		return 0, err
	}
	return link.Attrs().Index, nil
}

// routeTable returns the route table to use.
func (r *linuxRouter) routeTable() int {
	if r.ipRuleAvailable {
		return tailscaleRouteTable.Num
	}
	return 0
}

// upInterface brings up the tunnel interface.
func (r *linuxRouter) upInterface() error {
	if r.useIPCommand() {
		return r.cmd.run("ip", "link", "set", "dev", r.tunname, "up")
	}
	link, err := r.link()
	if err != nil {
		return fmt.Errorf("bringing interface up, %w", err)
	}
	return netlink.LinkSetUp(link)
}

func (r *linuxRouter) enableIPForwarding() {
	sysctls := map[string]string{
		"net.ipv4.ip_forward":          "1",
		"net.ipv6.conf.all.forwarding": "1",
	}
	for k, v := range sysctls {
		if err := writeSysctl(k, v); err != nil {
			r.logf("warning: %v", k, v, err)
			continue
		}
		r.logf("sysctl(%v=%v): ok", k, v)
	}
}

func writeSysctl(key, val string) error {
	fn := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	if err := os.WriteFile(fn, []byte(val), 0644); err != nil {
		return fmt.Errorf("sysctl(%v=%v): %v", key, val, err)
	}
	return nil
}

// downInterface sets the tunnel interface administratively down.
func (r *linuxRouter) downInterface() error {
	if r.useIPCommand() {
		return r.cmd.run("ip", "link", "set", "dev", r.tunname, "down")
	}
	link, err := r.link()
	if err != nil {
		return fmt.Errorf("bringing interface down, %w", err)
	}
	return netlink.LinkSetDown(link)
}

// fixupWSLMTU sets the MTU on the eth0 interface to 1360 bytes if running under
// WSL, eth0 is the default route, and has the MTU 1280 bytes.
func (r *linuxRouter) fixupWSLMTU() {
	if !distro.IsWSL() {
		return
	}

	if r.useIPCommand() {
		r.logf("fixupWSLMTU: not implemented by ip command")
		return
	}

	link, err := netlink.LinkByName("eth0")
	if err != nil {
		r.logf("warning: fixupWSLMTU: could not open eth0: %v", err)
		return
	}

	routes, err := netlink.RouteGet(net.IPv4(8, 8, 8, 8))
	if err != nil || len(routes) == 0 {
		if err == nil {
			err = fmt.Errorf("none found")
		}
		r.logf("fixupWSLMTU: could not get default route: %v", err)
		return
	}

	if routes[0].LinkIndex != link.Attrs().Index {
		r.logf("fixupWSLMTU: default route is not via eth0")
		return
	}

	if link.Attrs().MTU == 1280 {
		if err := netlink.LinkSetMTU(link, 1360); err != nil {
			r.logf("warning: fixupWSLMTU: could not raise eth0 MTU: %v", err)
		}
	}
}

// addrFamily is an address family: IPv4 or IPv6.
type addrFamily byte

const (
	v4 = addrFamily(4)
	v6 = addrFamily(6)
)

func (f addrFamily) dashArg() string {
	switch f {
	case 4:
		return "-4"
	case 6:
		return "-6"
	}
	panic("illegal")
}

func (f addrFamily) netlinkInt() int {
	switch f {
	case 4:
		return netlink.FAMILY_V4
	case 6:
		return netlink.FAMILY_V6
	}
	panic("illegal")
}

func (r *linuxRouter) addrFamilies() []addrFamily {
	if r.getV6Available() {
		return []addrFamily{v4, v6}
	}
	return []addrFamily{v4}
}

// addIPRules adds the policy routing rule that avoids tailscaled
// routing loops. If the rule exists and appears to be a
// tailscale-managed rule, it is gracefully replaced.
func (r *linuxRouter) addIPRules() error {
	if !r.ipRuleAvailable {
		return nil
	}

	// Clear out old rules. After that, any error adding a rule is fatal,
	// because there should be no reason we add a duplicate.
	if err := r.delIPRules(); err != nil {
		return err
	}

	return r.justAddIPRules()
}

// RouteTable is a Linux routing table: both its name and number.
// See /etc/iproute2/rt_tables.
type RouteTable struct {
	Name string
	Num  int
}

var routeTableByNumber = map[int]RouteTable{}

// IpCmdArg returns the string form of the table to pass to the "ip" command.
func (rt RouteTable) ipCmdArg() string {
	if rt.Num >= 253 {
		return rt.Name
	}
	return strconv.Itoa(rt.Num)
}

func newRouteTable(name string, num int) RouteTable {
	rt := RouteTable{name, num}
	routeTableByNumber[num] = rt
	return rt
}

// MustRouteTable returns the RouteTable with the given number key.
// It panics if the number is unknown because this result is a part
// of IP rule argument and we don't want to continue with an invalid
// argument with table no exist.
func mustRouteTable(num int) RouteTable {
	rt, ok := routeTableByNumber[num]
	if !ok {
		panic(fmt.Sprintf("unknown route table %v", num))
	}
	return rt
}

var (
	mainRouteTable    = newRouteTable("main", 254)
	defaultRouteTable = newRouteTable("default", 253)

	// tailscaleRouteTable is the routing table number for Tailscale
	// network routes. See addIPRules for the detailed policy routing
	// logic that ends up doing lookups within that table.
	//
	// NOTE(danderson): We chose 52 because those are the digits above the
	// letters "TS" on a qwerty keyboard, and 52 is sufficiently unlikely
	// to be picked by other software.
	//
	// NOTE(danderson): You might wonder why we didn't pick some
	// high table number like 5252, to further avoid the potential
	// for collisions with other software. Unfortunately,
	// Busybox's `ip` implementation believes that table numbers
	// are 8-bit integers, so for maximum compatibility we had to
	// stay in the 0-255 range even though linux itself supports
	// larger numbers. (but nowadays we use netlink directly and
	// aren't affected by the busybox binary's limitations)
	tailscaleRouteTable = newRouteTable("tailscale", 52)
)

// baseIPRules are the policy routing rules that Tailscale uses, when not
// running on a UBNT device.
//
// The priority is the value represented here added to r.ipPolicyPrefBase,
// which is usually 5200.
//
// NOTE(apenwarr): We leave spaces between each pref number.
// This is so the sysadmin can override by inserting rules in
// between if they want.
//
// NOTE(apenwarr): This sequence seems complicated, right?
// If we could simply have a rule that said "match packets that
// *don't* have this fwmark", then we would only need to add one
// link to table 52 and we'd be done. Unfortunately, older kernels
// and 'ip rule' implementations (including busybox), don't support
// checking for the lack of a fwmark, only the presence. The technique
// below works even on very old kernels.
var baseIPRules = []netlink.Rule{
	// Packets from us, tagged with our fwmark, first try the kernel's
	// main routing table.
	{
		Priority: 10,
		Mark:     tsconst.LinuxBypassMarkNum,
		Table:    mainRouteTable.Num,
	},
	// ...and then we try the 'default' table, for correctness,
	// even though it's been empty on every Linux system I've ever seen.
	{
		Priority: 30,
		Mark:     tsconst.LinuxBypassMarkNum,
		Table:    defaultRouteTable.Num,
	},
	// If neither of those matched (no default route on this system?)
	// then packets from us should be aborted rather than falling through
	// to the tailscale routes, because that would create routing loops.
	{
		Priority: 50,
		Mark:     tsconst.LinuxBypassMarkNum,
		Type:     unix.RTN_UNREACHABLE,
	},
	// If we get to this point, capture all packets and send them
	// through to the tailscale route table. For apps other than us
	// (ie. with no fwmark set), this is the first routing table, so
	// it takes precedence over all the others, ie. VPN routes always
	// beat non-VPN routes.
	{
		Priority: 70,
		Table:    tailscaleRouteTable.Num,
	},
	// If that didn't match, then non-fwmark packets fall through to the
	// usual rules (pref 32766 and 32767, ie. main and default).
}

// ubntIPRules are the policy routing rules that Tailscale uses, when running
// on a UBNT device.
//
// The priority is the value represented here added to
// r.ipPolicyPrefBase, which is usually 5200.
//
// This represents an experiment that will be used to gather more information.
// If this goes well, Tailscale may opt to use this for all of Linux.
var ubntIPRules = []netlink.Rule{
	// non-fwmark packets fall through to the usual rules (pref 32766 and 32767,
	// ie. main and default).
	{
		Priority: 70,
		Invert:   true,
		Mark:     tsconst.LinuxBypassMarkNum,
		Table:    tailscaleRouteTable.Num,
	},
}

// ipRules returns the appropriate list of ip rules to be used by Tailscale. See
// comments on baseIPRules and ubntIPRules for more details.
func ipRules() []netlink.Rule {
	if getDistroFunc() == distro.UBNT {
		return ubntIPRules
	}
	return baseIPRules
}

// justAddIPRules adds policy routing rule without deleting any first.
func (r *linuxRouter) justAddIPRules() error {
	if !r.ipRuleAvailable {
		return nil
	}
	r.ipRulesV6.Store(slices.Contains(r.addrFamilies(), v6))
	if r.useIPCommand() {
		return r.addIPRulesWithIPCommand()
	}
	var errAcc error
	for _, family := range r.addrFamilies() {
		for _, ru := range ipRules() {
			// Note: r is a value type here; safe to mutate it.
			ru.Family = family.netlinkInt()
			if ru.Mark != 0 {
				ru.Mask = tsconst.LinuxFwmarkMaskNum
			}
			ru.Goto = -1
			ru.SuppressIfgroup = -1
			ru.SuppressPrefixlen = -1
			ru.Flow = -1
			ru.Priority += r.ipPolicyPrefBase

			err := netlink.RuleAdd(&ru)
			if errors.Is(err, errEEXIST) {
				// Ignore dups.
				continue
			}
			if err != nil && errAcc == nil {
				errAcc = err
			}
		}
	}
	return errAcc
}

func (r *linuxRouter) addIPRulesWithIPCommand() error {
	rg := newRunGroup(nil, r.cmd)

	for _, family := range r.addrFamilies() {
		for _, rule := range ipRules() {
			args := []string{
				"ip", family.dashArg(),
				"rule", "add",
				"pref", strconv.Itoa(rule.Priority + r.ipPolicyPrefBase),
			}
			if rule.Mark != 0 {
				if r.fwmaskWorks() {
					args = append(args, "fwmark", fmt.Sprintf("0x%x/%s", rule.Mark, tsconst.LinuxFwmarkMask))
				} else {
					args = append(args, "fwmark", fmt.Sprintf("0x%x", rule.Mark))
				}
			}
			if rule.Table != 0 {
				args = append(args, "table", mustRouteTable(rule.Table).ipCmdArg())
			}
			if rule.Type == unix.RTN_UNREACHABLE {
				args = append(args, "type", "unreachable")
			}
			rg.Run(args...)
		}
	}

	return rg.ErrAcc
}

// delRoutes removes any local routes that we added that would not be
// cleaned up on interface down.
func (r *linuxRouter) delRoutes() error {
	for rt := range r.localRoutes {
		if err := r.delThrowRoute(rt); err != nil {
			r.logf("failed to delete throw route(%q): %v", rt, err)
		}
	}
	return nil
}

// delIPRules removes the policy routing rules that avoid
// tailscaled routing loops, if it exists.
func (r *linuxRouter) delIPRules() error {
	if !r.ipRuleAvailable {
		return nil
	}
	if r.useIPCommand() {
		return r.delIPRulesWithIPCommand()
	}
	var errAcc error
	for _, family := range r.addrFamilies() {
		for _, ru := range ipRules() {
			// Note: r is a value type here; safe to mutate it.
			// When deleting rules, we want to be a bit specific (mention which
			// table we were routing to) but not *too* specific (fwmarks, etc).
			// That leaves us some flexibility to change these values in later
			// versions without having ongoing hacks for every possible
			// combination.
			ru.Family = family.netlinkInt()
			ru.Mark = -1
			ru.Mask = -1
			ru.Goto = -1
			ru.SuppressIfgroup = -1
			ru.SuppressPrefixlen = -1
			ru.Priority += r.ipPolicyPrefBase

			err := netlink.RuleDel(&ru)
			if errors.Is(err, errENOENT) {
				// Didn't exist to begin with.
				continue
			}
			if err != nil && errAcc == nil {
				errAcc = err
			}
		}
	}
	return errAcc
}

func (r *linuxRouter) delIPRulesWithIPCommand() error {
	// Error codes: 'ip rule' returns error code 2 if the rule is a
	// duplicate (add) or not found (del). It returns a different code
	// for syntax errors. This is also true of busybox.
	//
	// Some older versions of iproute2 also return error code 254 for
	// unknown rules during deletion.
	rg := newRunGroup([]int{2, 254}, r.cmd)

	for _, family := range r.addrFamilies() {
		// When deleting rules, we want to be a bit specific (mention which
		// table we were routing to) but not *too* specific (fwmarks, etc).
		// That leaves us some flexibility to change these values in later
		// versions without having ongoing hacks for every possible
		// combination.
		for _, rule := range ipRules() {
			args := []string{
				"ip", family.dashArg(),
				"rule", "del",
				"pref", strconv.Itoa(rule.Priority + r.ipPolicyPrefBase),
			}
			if rule.Table != 0 {
				args = append(args, "table", mustRouteTable(rule.Table).ipCmdArg())
			} else {
				args = append(args, "type", "unreachable")
			}
			rg.Run(args...)
		}
	}

	return rg.ErrAcc
}

// addSNATRule adds a netfilter rule to SNAT traffic destined for
// local subnets.
func (r *linuxRouter) addSNATRule() error {
	if r.netfilterMode == netfilterOff {
		return nil
	}

	if err := r.nfr.AddSNATRule(); err != nil {
		return err
	}
	return nil
}

// delSNATRule removes the netfilter rule to SNAT traffic destined for
// local subnets. Fails if the rule does not exist.
func (r *linuxRouter) delSNATRule() error {
	if r.netfilterMode == netfilterOff {
		return nil
	}

	if err := r.nfr.DelSNATRule(); err != nil {
		return err
	}
	return nil
}

// addStatefulRuleLocked adds a netfilter rule to perform stateful filtering from
// subnets onto the tailnet.
func (r *linuxRouter) addStatefulRuleLocked() error {
	if r.netfilterMode == netfilterOff {
		return nil
	}

	return r.nfr.AddStatefulRule(r.tunname)
}

// delStatefulRuleLocked removes the netfilter rule to perform stateful filtering
// from subnets onto the tailnet.
func (r *linuxRouter) delStatefulRuleLocked() error {
	if r.netfilterMode == netfilterOff {
		return nil
	}

	return r.nfr.DelStatefulRule(r.tunname)
}

// cidrDiff calls add and del as needed to make the set of prefixes in
// old and new match. Returns a map reflecting the actual new state
// (which may be somewhere in between old and new if some commands
// failed), and any error encountered while reconfiguring.
func cidrDiff(kind string, old map[netip.Prefix]bool, new []netip.Prefix, add, del func(netip.Prefix) error, logf logger.Logf) (map[netip.Prefix]bool, error) {
	newMap := make(map[netip.Prefix]bool, len(new))
	for _, cidr := range new {
		newMap[cidr] = true
	}

	// ret starts out as a copy of old, and updates as we
	// add/delete. That way we can always return it and have it be the
	// true state of what we've done so far.
	ret := make(map[netip.Prefix]bool, len(old))
	for cidr := range old {
		ret[cidr] = true
	}

	// We want to add before we delete, so that if there is no overlap, we don't
	// end up in a state where we have no addresses on an interface as that
	// results in other kernel entities (like routes) pointing to that interface
	// to also be deleted.
	var addFail []error
	for cidr := range newMap {
		if old[cidr] {
			continue
		}
		if err := add(cidr); err != nil {
			logf("%s add failed: %v", kind, err)
			addFail = append(addFail, err)
		} else {
			ret[cidr] = true
		}
	}

	if len(addFail) == 1 {
		return ret, addFail[0]
	}
	if len(addFail) > 0 {
		return ret, fmt.Errorf("%d add %s failures; first was: %w", len(addFail), kind, addFail[0])
	}

	var delFail []error
	for cidr := range old {
		if newMap[cidr] {
			continue
		}
		if err := del(cidr); err != nil {
			logf("%s del failed: %v", kind, err)
			delFail = append(delFail, err)
		} else {
			delete(ret, cidr)
		}
	}
	if len(delFail) == 1 {
		return ret, delFail[0]
	}
	if len(delFail) > 0 {
		return ret, fmt.Errorf("%d delete %s failures; first was: %w", len(delFail), kind, delFail[0])
	}

	return ret, nil
}

// normalizeCIDR returns cidr as an ip/mask string, with the host bits
// of the IP address zeroed out.
func normalizeCIDR(cidr netip.Prefix) string {
	return cidr.Masked().String()
}

// platformCanNetfilter reports whether the current distro/environment supports
// running iptables/nftables commands.
func platformCanNetfilter() bool {
	switch getDistroFunc() {
	case distro.Synology:
		// Synology doesn't support iptables or nftables. Attempting to run it
		// just blocks for a long time while it logs about failures.
		//
		// See https://github.com/tailscale/tailscale/issues/11737 for one such
		// prior regression where we tried to run iptables on Synology.
		return false
	}
	return true
}

// cleanUp removes all the rules and routes that were added by the linux router.
// The function calls cleanUp for both iptables and nftables since which ever
// netfilter runner is used, the cleanUp function for the other one doesn't do anything.
func cleanUp(logf logger.Logf, interfaceName string) {
	if interfaceName == "userspace-networking" {
		return
	}
	if platformCanNetfilter() {
		linuxfw.IPTablesCleanUp(logf)
		linuxfw.NfTablesCleanUp(logf)
	}
	removeOrphanedAddrsForCleanup(logf, osCommandRunner{ambientCapNetAdmin: useAmbientCaps()}, interfaceName)
	removeUnderlaySrcRulesForCleanup(logger.WithPrefix(logf, "router: "))
}

// removeOrphanedAddrsForCleanup removes every Tailscale-range address from
// interfaceName. On the teardown path (tailscaled --cleanup, and the cleanup at
// daemon start) there is no desired config or running router, so every such
// address is an orphan. Best-effort: failures are logged, not returned.
func removeOrphanedAddrsForCleanup(logf logger.Logf, cmd commandRunner, interfaceName string) {
	// A minimal router suffices: delAddress reaches delLoopbackRule, which
	// returns early because netfilterMode is netfilterOff (the zero value), so
	// the nil nfr/netMon/health are never dereferenced. logf is wrapped to match
	// the live router's "router: " prefix.
	r := &linuxRouter{
		routerFixed: routerFixed{
			logf:    logger.WithPrefix(logf, "router: "),
			tunname: interfaceName,
			cmd:     cmd,
		},
	}
	ifaceAddrs, err := r.tailscaleInterfaceAddrs()
	if err != nil {
		r.logf("enumerating %s addresses for cleanup failed: %v", interfaceName, err)
		return
	}
	// Unlike the live sweep's deletableAddrs, tailscaleAddrs keeps IPv6 too: a
	// previous instance may have left a ULA orphan even though this process never
	// brought IPv6 up. delAddress is idempotent, so a no-op v6 delete is harmless.
	var removed []netip.Prefix
	for p := range tailscaleAddrs(ifaceAddrs) {
		if err := r.delAddress(p); err != nil {
			r.logf("removing stale address %v from %s during cleanup failed: %v", p, interfaceName, err)
			continue
		}
		removed = append(removed, p)
	}
	if len(removed) > 0 {
		r.logf("removed %d stale Tailscale address(es) from %s during cleanup: %v", len(removed), interfaceName, removed)
	}
}

// Checks if the running openWRT system is using mwan3, based on the heuristic
// of the config file being present as well as a policy rule with a specific
// priority (2000 + 1 - first interface mwan3 manages) and non-zero mark.
func checkOpenWRTUsingMWAN3() (bool, error) {
	if getDistroFunc() != distro.OpenWrt {
		return false, nil
	}

	if _, err := os.Stat("/etc/config/mwan3"); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}

	rules, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		return false, err
	}
	for _, r := range rules {
		// We want to match on a rule like this:
		//    2001:	from all fwmark 0x100/0x3f00 lookup 1
		//
		// We don't match on the mask because it can vary, or the
		// table because I'm not sure if it can vary.
		if r.Priority >= 2001 && r.Priority <= 2004 && r.Mark != 0 {
			return true, nil
		}
	}

	return false, nil
}

func nlAddrOfPrefix(p netip.Prefix) *netlink.Addr {
	return &netlink.Addr{
		IPNet: netipx.PrefixIPNet(p),
	}
}
