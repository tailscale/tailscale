// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tailscale/netlink"
	"github.com/tailscale/wireguard-go/tun"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnserver"
	"tailscale.com/ipn/store"
	"tailscale.com/net/dns"
	"tailscale.com/net/netmon"
	"tailscale.com/net/packet"
	"tailscale.com/net/tstun"
	"tailscale.com/safesocket"
	"tailscale.com/tsconst"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"
)

const hostRouteTable = 5280
const hostRulePriority = 5270

var errHostOwnershipConflict = errors.New("host network ownership conflict")

type hostUnderlayDNSConfigurator interface {
	GetUnderlayConfig(string) (dns.OSConfig, error)
}

// HostOptions selects the opt-in Linux host integration. Its state must not be
// shared with a running daemon. The standard daemon path remains unchanged.
type HostOptions struct {
	StatePath  string
	StateDir   string
	Socket     string
	TunName    string
	DNSAddress string
	Logf       logger.Logf
	Port       uint16
	// PreserveOnFailure keeps crash recovery state unless the journal records
	// an orderly stop. Used by service cleanup hooks, not explicit cleanup.
	PreserveOnFailure bool
}

type hostNetwork struct {
	primary           *Server
	opts              HostOptions
	mu                sync.Mutex // serializes profile lifecycle, not DNS or packet handling
	profiles          *ProfileNetwork
	network           atomicNetwork
	routeMu           sync.Mutex
	routing           atomic.Pointer[hostRoutingState]
	routeEpoch        atomic.Uint64
	routeWake         chan struct{}
	routeCompletion   atomic.Pointer[hostRouteCompletion]
	routeRequested    atomic.Pointer[hostRouteRepairRequest]
	forceKernelRepair atomic.Bool
	repairPending     bool // routeMu; retained until the forced repair completes
	routes            map[string]netlink.Route
	identities        map[string]*hostIdentity
	identityRoutes    map[string]netlink.Route
	identityWanted    map[string]bool
	identityManifest  string
	lastFirewallCheck time.Time
	lastKernelCheck   time.Time
	routeInventory    map[hostRouteKey]netlink.Route // transient, only during a validated repair batch
	refreshFirewall   bool
	refreshKernel     bool
	underlayClaims    []netip.Prefix
	disableIPv6       bool
	addresses         map[string]map[netip.Prefix]bool
	addressLinks      map[string]int
	devicesMu         sync.Mutex
	devices           sync.Map // interface name to *hostTUN
	dns               dns.OSConfigurator
	base              dns.OSConfig
	transportDNS      atomic.Pointer[hostTransportDNSConfig]
	transportDNSNext  atomic.Uint64
	baseDNSEpoch      atomic.Uint64
	baseDNSCache      hostBaseDNSCache
	rules             []netlink.Rule
	dnsClose          func()
	lastDNS           dns.OSConfig
	haveDNS           bool
	firewalled        map[string]bool
	firewallTag       string
	firewallRules     []hostFirewallRule
	firewallChains    []hostFirewallChain
	firewallSnapshot  map[string]map[string][][]string // one inspection per table per repair pass
	sysctls           map[string][]byte
	recovery          *hostRecovery
	cleanupErr        error
	recoveredOwner    bool
	firewallRestore   func(string, string) error              // optional atomic restore test runner
	firewallCommand   func(string, ...string) ([]byte, error) // optional test command runner
	workers           sync.WaitGroup
	restoreAttempted  bool
	restoreNext       time.Time
	restoreState      map[ipn.ProfileID]*hostRestoreState
	hostErrors        map[ipn.ProfileID]string
	coordinatorError  error
	commandContext    context.Context // routeMu after initialization; cleanup uses a fresh context
}

type hostRestoreState struct {
	running bool
	blocked bool // reauthentication or approval requires an explicit user action
	next    time.Time
	delay   time.Duration
}

// Network publishes immutable membership snapshots without blocking traffic on
// a secondary's control-plane startup.
type atomicNetwork struct {
	mu sync.RWMutex
	n  *Network
	p  *ProfileNetwork
}

func (a *atomicNetwork) load() *Network {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.p != nil {
		return a.p.network.Load()
	}
	return a.n
}
func (a *atomicNetwork) store(n *Network) { a.mu.Lock(); a.n = n; a.p = nil; a.mu.Unlock() }

func (a *atomicNetwork) persistClaims(n *Network, snapshots []*ipnlocal.NetworkSnapshot) error {
	a.mu.RLock()
	p := a.p
	a.mu.RUnlock()
	if p == nil {
		return nil
	}
	return p.persistSnapshotClaims(n, snapshots)
}

func (a *atomicNetwork) bind(p *ProfileNetwork) { a.mu.Lock(); a.p = p; a.n = nil; a.mu.Unlock() }

// ServeHost runs a Linux host VPN and authenticated LocalAPI in one process.
// It creates only its own TUNs and routing table and restores OS DNS on exit.
func ServeHost(ctx context.Context, o HostOptions) error { return serveHost(ctx, o, nil) }

func serveHost(ctx context.Context, o HostOptions, configure func(*hostNetwork)) (err error) {
	if os.Geteuid() != 0 {
		return errors.New("experimental host networking requires root")
	}
	if o.Logf == nil {
		o.Logf = logger.Discard
	}
	if o.TunName == "" {
		o.TunName = "tailscale0"
	}
	if o.DNSAddress == "" {
		o.DNSAddress = "127.0.0.3:53"
	}
	address, err := netip.ParseAddrPort(o.DNSAddress)
	if err != nil || !address.Addr().IsLoopback() || address.Port() != 53 {
		return errors.New("host DNS must use a literal loopback address on port 53")
	}
	if o.StatePath == "" || o.StateDir == "" || o.Socket == "" {
		return errors.New("state, state directory and socket are required")
	}
	stopContext := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Bind the authenticated daemon socket before touching host network state.
	ln, err := safesocket.Listen(o.Socket)
	if err != nil {
		return err
	}
	defer ln.Close()
	h := &hostNetwork{opts: o, commandContext: ctx, routes: map[string]netlink.Route{}, addresses: map[string]map[netip.Prefix]bool{}}
	for _, path := range []string{"/proc/sys/net/ipv6/conf/all/disable_ipv6", "/proc/sys/net/ipv6/conf/default/disable_ipv6"} {
		if value, err := os.ReadFile(path); err != nil || strings.TrimSpace(string(value)) == "1" {
			h.disableIPv6 = true
		}
	}
	h.firewalled = map[string]bool{}
	h.addressLinks = map[string]int{}
	h.identities = map[string]*hostIdentity{}
	h.identityRoutes = map[string]netlink.Route{}
	h.routeWake = make(chan struct{}, 1)
	h.routeCompletion.Store(&hostRouteCompletion{done: make(chan struct{})})
	if configure != nil {
		configure(h)
	}
	defer func() {
		h.closeWithRecovery(errors.Is(err, errHostOwnershipConflict) || err != nil && h.recoveredOwner)
		err = errors.Join(err, h.cleanupErr)
	}()
	if err := h.loadIdentityAllocations(); err != nil {
		return err
	}
	if err := h.beginRecovery(); err != nil {
		return err
	}
	finishStopWatch := h.watchOrderlyStop(stopContext)
	defer func() { err = errors.Join(err, finishStopWatch()) }()
	dev, err := h.newTun(o.TunName)
	if err != nil {
		return err
	}
	defer dev.Close()
	st, err := store.New(o.Logf, o.StatePath)
	if err != nil {
		dev.Close()
		return err
	}
	s := &Server{Dir: o.StateDir, Store: st, Tun: dev, hostMode: true, hostOverlay: h.ownsTUN, Port: o.Port, Logf: o.Logf}
	s.systemResolver = &net.Resolver{PreferGo: true, Dial: h.dialTransportDNS}
	s.hostTunFactory = func(id ipn.ProfileID) (tun.Device, error) {
		sum := sha256.Sum256([]byte(id))
		return h.newTun(fmt.Sprintf("tsmp%x", sum[:4]))
	}
	s.hostPacketGuard = func(p *packet.Parsed, inbound bool) bool {
		if p.IPProto != ipproto.UDP {
			return true
		}
		n := h.network.load()
		if n == nil {
			return false
		}
		remote := p.Dst.Addr()
		if inbound {
			remote = p.Src.Addr()
		}
		return !n.ambiguousUDP(remote)
	}
	h.primary = s
	if err = s.Start(); err != nil {
		return err
	}
	defer s.Close()
	routingEvents := s.sys.Bus.Get().Client("multi-profile-host")
	eventbus.SubscribeFunc(routingEvents, func(event netmon.RuleDeleted) {
		if event.Priority >= hostIdentityPriority && event.Priority <= hostRulePriority {
			h.forceKernelRepair.Store(true)
			select {
			case h.routeWake <- struct{}{}:
			default:
			}
		}
	})
	defer routingEvents.Close()
	h.network.store(mustHostNetwork(nil, s))
	// Publish saved ownership before any coordinated routing or DNS is enabled.
	// Restore workers may authenticate independently of the primary.
	if err := h.loadSavedProfiles(ctx); err != nil {
		return err
	}
	if err = h.installRules(); err != nil {
		return err
	}
	if err := h.enableReplyMarks(); err != nil {
		return err
	}
	h.identityWanted = map[string]bool{}
	for _, identity := range h.identities {
		if err := h.installIdentityTable(identity); err != nil {
			return err
		}
	}
	if err := h.recovery.update(func(j *hostRecoveryJournal) bool {
		if j.DNS {
			return false
		}
		j.DNS = true
		return true
	}); err != nil {
		return err
	}
	h.dns, err = dns.NewOSConfigurator(o.Logf, s.sys.HealthTracker.Get(), s.sys.Bus.Get(), s.sys.PolicyClientOrDefault(), s.sys.ControlKnobs(), o.TunName)
	if err != nil {
		return err
	}
	h.base, _ = h.dns.GetBaseConfig()
	unregisterBaseDNS := s.netMon.RegisterChangeCallback(func(*netmon.ChangeDelta) { h.baseDNSEpoch.Add(1) })
	defer unregisterBaseDNS()
	transportDNS := &hostTransportDNSConfig{configurator: h.dns, base: h.base}
	if resolved, ok := h.dns.(hostUnderlayDNSConfigurator); ok {
		transportDNS.underlay = func() (dns.OSConfig, error) {
			state := s.netMon.InterfaceState()
			name := state.DefaultRouteInterface
			if name == "" || h.ownsTUN(state.Interface[name]) {
				return dns.OSConfig{}, errors.New("no default-route DNS underlay")
			}
			return resolved.GetUnderlayConfig(name)
		}
	}
	h.transportDNS.Store(transportDNS)
	// The direct backend must supply a safe resolver before we replace its file.
	// Resolved can look up the physical link once it has DNS, even if the
	// host is currently offline. Neither path uses our own application stub.
	if _, err := h.transportDNSServers(); err != nil {
		if transportDNS.underlay == nil || errors.Is(err, dns.ErrGetBaseConfigNotSupported) {
			return fmt.Errorf("host transport DNS: %w", err)
		}
		o.Logf("host transport DNS temporarily unavailable: %v", err)
	}
	if err = h.startDNS(ctx); err != nil {
		return err
	}
	s.lb.SetProfileNetworkHandler(h)
	srv := ipnserver.New(o.Logf, s.logid, s.sys.Bus.Get(), s.netMon)
	srv.SetLocalBackend(s.lb)
	errs := make(chan error, 1)
	done := make(chan struct{})
	var backgroundErr error
	go func() { defer close(done); backgroundErr = h.run(ctx); errs <- backgroundErr }()
	defer func() { cancel(); <-done }()
	go func() {
		select {
		case <-ctx.Done():
		case err := <-errs:
			if err != nil {
				o.Logf("host coordinator: %v", err)
			}
			cancel()
		}
	}()
	err = srv.Run(ctx, ln)
	cancel()
	<-done
	if backgroundErr != nil {
		return backgroundErr
	}
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
func mustHostNetwork(previous *Network, s *Server) *Network {
	n, err := newNetwork(previous, s)
	if err != nil {
		panic(err)
	}
	return n
}
func (h *hostNetwork) newTun(name string) (tun.Device, error) {
	if len(name) > 15 || strings.ContainsAny(name, " /:,\x00\n\r") {
		return nil, errors.New("invalid TUN name")
	}
	h.devicesMu.Lock()
	defer h.devicesMu.Unlock()
	if _, err := netlink.LinkByName(name); err == nil {
		return nil, fmt.Errorf("refusing to reuse existing interface %s", name)
	}
	dev, actualName, err := tstun.New(h.opts.Logf, name)
	if err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(actualName)
	if err != nil {
		dev.Close()
		return nil, err
	}
	native, ok := dev.(*tun.NativeTun)
	if !ok {
		dev.Close()
		return nil, errors.New("expected a native Linux host TUN")
	}
	owned := &hostTUN{NativeTun: native, host: h, name: actualName, index: iface.Index}
	h.devices.Store(actualName, owned)
	return owned, nil
}

type hostTUN struct {
	*tun.NativeTun
	host  *hostNetwork
	name  string
	index int
}

func (d *hostTUN) Close() error {
	err := d.NativeTun.Close()
	d.host.devices.CompareAndDelete(d.name, d)
	return err
}

func (h *hostNetwork) ownsTUN(iface netmon.Interface) bool {
	if iface.Interface == nil {
		return false
	}
	dev, ok := h.devices.Load(iface.Name)
	return ok && dev.(*hostTUN).index == iface.Index
}

func (h *hostNetwork) installRules() error {
	for _, family := range h.families() {
		existing, err := netlink.RuleList(family)
		if err != nil {
			return err
		}
		for _, r := range existing {
			r.Family = family
			if r.Table == hostRouteTable || r.Table == 52 || r.Priority == hostRulePriority || r.Priority == hostRulePriority-1 || r.Priority == hostIdentityPriority {
				if !h.ownsRecoveredRule(r) {
					return errors.New("another Tailscale routing instance is present")
				}
			}
		}
		for _, table := range []int{52, hostRouteTable} {
			routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
			if err != nil {
				return err
			}
			if len(routes) > 0 && !h.ownsRecoveredTable(table) {
				return errors.New("refusing to reuse a nonempty routing table")
			}
		}
	}
	if err := h.reserveRecoveryTable(hostRouteTable); err != nil {
		return err
	}
	for _, family := range h.families() {
		mask := 0xff0000
		bypass := netlink.NewRule()
		bypass.Family = family
		bypass.Priority = hostRulePriority - 1
		bypass.Mark = tsconst.LinuxBypassMarkNum
		bypass.Mask = mask
		bypass.Table = unix.RT_TABLE_MAIN
		lookup := netlink.NewRule()
		lookup.Family = family
		lookup.Priority = hostRulePriority
		lookup.Table = hostRouteTable
		for _, r := range []*netlink.Rule{bypass, lookup} {
			if err := h.addHostRule(*r); err != nil {
				return err
			}
		}
	}
	if h.routes == nil {
		h.routes = map[string]netlink.Route{}
	}
	for _, prefix := range []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"} {
		if h.disableIPv6 && strings.Contains(prefix, ":") {
			continue
		}
		r := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(netip.MustParsePrefix(prefix)), Type: unix.RTN_BLACKHOLE, Priority: 200}
		if err := h.replaceHostRoute(&r); err != nil {
			return err
		}
		h.routes[prefix+"#reserved"] = r
	}

	return nil
}
func (h *hostNetwork) ensureRules() error {
	current, err := h.inspectHostRouting()
	if err != nil {
		return err
	}
	for _, family := range h.families() {
		for _, desired := range h.rules {
			if desired.Family != family {
				continue
			}
			if !slices.ContainsFunc(current[family], func(actual netlink.Rule) bool { return hostRuleSame(desired, actual) }) {
				if err := netlink.RuleAdd(&desired); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (h *hostNetwork) run(ctx context.Context) error {
	delay := 250 * time.Millisecond
	lastError := ""
	for {
		h.tryRestore(ctx)
		err := h.reconcile()
		if errors.Is(err, errHostOwnershipConflict) {
			return err
		}
		if err != nil {
			if message := err.Error(); message != lastError {
				h.opts.Logf("host reconciliation will retry: %v", err)
				lastError = message
			}
			delay = min(5*time.Second, delay*2)
		} else {
			delay = 250 * time.Millisecond
			lastError = ""
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		case <-h.routeWake:
			if err != nil {
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
				}
			} else {
				timer.Stop()
			}
		}
	}
}

// loadSavedProfiles publishes ownership synchronously, without authenticating.
// The caller holds h.mu or is still in single-threaded initialization.
func (h *hostNetwork) loadSavedProfiles(ctx context.Context) error {
	if h.profiles != nil {
		return nil
	}
	// Even a primary-only selection needs durable filtering and subnet claims.
	// A fresh, unauthenticated backend has no identity to hold yet.
	prefs := h.primary.lb.Prefs()
	if h.primary.lb.CurrentProfile().ID() == "" || !prefs.Persist().Valid() || prefs.Persist().NodeID() == "" {
		return nil
	}
	p, err := h.primary.newProfileNetwork(ctx, true)
	if err != nil {
		return err
	}
	h.profiles = p
	h.network.bind(p)
	return nil
}

// connectProfile preserves the primary's saved selection before adding a
// requested member, including when its other members are still restoring.
// The caller holds h.mu.
func (h *hostNetwork) connectProfile(ctx context.Context, id ipn.ProfileID) error {
	if err := h.loadSavedProfiles(ctx); err != nil {
		return err
	}
	if h.profiles == nil {
		return errors.New("authenticate the primary profile before attaching saved profiles")
	}
	return h.profiles.Connect(ctx, id)
}

func (h *hostNetwork) tryRestore(ctx context.Context) {
	if !h.mu.TryLock() {
		return
	}
	defer h.mu.Unlock()
	if h.restoreAttempted || time.Now().Before(h.restoreNext) {
		return
	}
	if err := h.loadSavedProfiles(ctx); err != nil {
		h.opts.Logf("restore profiles: %v", err)
		h.restoreNext = time.Now().Add(5 * time.Second)
		return
	}
	if h.profiles == nil {
		return
	}
	p := h.profiles
	p.mu.Lock()
	var ids []ipn.ProfileID
	for id := range p.pending {
		ids = append(ids, id)
	}
	p.mu.Unlock()
	if len(ids) == 0 {
		h.restoreAttempted = true
		return
	}
	if h.restoreState == nil {
		h.restoreState = map[ipn.ProfileID]*hostRestoreState{}
	}
	for _, id := range ids {
		state := h.restoreState[id]
		if state == nil {
			state = &hostRestoreState{}
			h.restoreState[id] = state
		}
		if state.running || state.blocked || time.Now().Before(state.next) {
			continue
		}
		state.running = true
		h.workers.Go(func() {
			c, cancel := context.WithTimeout(ctx, 30*time.Second)
			err := p.Connect(c, id)
			cancel()
			h.mu.Lock()
			defer h.mu.Unlock()
			state.running = false
			if h.profiles != p {
				return
			}
			if err != nil {
				h.opts.Logf("restore profile %s: %v", id, err)
				p.mu.Lock()
				if p.pending[id] {
					p.restoreErrors[id] = err.Error()
				}
				p.mu.Unlock()
				state.blocked = errors.Is(err, errProfileNeedsReauth) || errors.Is(err, errProfileNeedsApproval) || errors.Is(err, errProfileIdentityChanged)
				if state.delay == 0 {
					state.delay = 5 * time.Second
				} else {
					state.delay = min(2*state.delay, 5*time.Minute)
				}
				state.next = time.Now().Add(state.delay)
			}
		})
	}
}

func (h *hostNetwork) reconcile() (err error) {
	h.routeMu.Lock()
	defer func() {
		if err != nil || !h.repairPending {
			h.coordinatorError = err
		}
		h.completeRouteAttempt()
		h.routeMu.Unlock()
	}()
	n := h.network.load()
	if n == nil {
		return nil
	}
	// Capture each member once. Routes, source exclusions, saved ownership
	// and OS DNS must all describe this same immutable input.
	snapshots := make([]*ipnlocal.NetworkSnapshot, len(n.members))
	states := make([]ipn.State, len(n.members))
	for i, member := range n.members {
		snapshots[i] = member.snapshot()
		states[i] = member.server.lb.State()
	}
	preferred := n.preferred.Load()
	input := hostRouteInput{network: n, snapshots: snapshots, states: states, preferred: preferred}
	// A failed attempt must not consume a forced repair. In particular, an
	// identity chain can be missing while its last successful inspection is
	// still recent. Keep retrying it with the worker's normal backoff.
	h.repairPending = h.forceKernelRepair.Swap(false) || h.repairPending
	h.refreshKernel = h.repairPending || time.Since(h.lastKernelCheck) >= time.Second
	h.refreshFirewall = h.repairPending || time.Since(h.lastFirewallCheck) >= 30*time.Second
	if state := h.routing.Load(); !h.refreshKernel && !h.refreshFirewall && h.routingStable(state, n) && state.input.equal(input) {
		return nil
	}
	h.routeInventory = make(map[hostRouteKey]netlink.Route)
	defer func() { h.routeInventory = nil }()
	// Refuse foreign replacements and additions before changing any owned
	// firewall, route, address or DNS state in this batch.
	if err := h.ensureRules(); err != nil {
		return err
	}
	h.identityWanted = map[string]bool{}
	if h.refreshFirewall {
		h.firewallSnapshot = map[string]map[string][][]string{}
		defer func() { h.firewallSnapshot = nil }()
		for _, bin := range h.firewallBinaries() {
			for _, table := range []string{"filter", "mangle"} {
				out, err := h.firewallOutput(bin, "-w", "-t", table, "-S")
				if err != nil {
					return err
				}
				h.firewallSnapshot[bin+"/"+table] = parseOwnedFirewallTable(out)
			}
		}
	}
	// Persist this exact ownership before activating any of its kernel routes
	// or DNS. A crash cannot make newly active private prefixes disappear from
	// the next cold-start inventory.
	if err := h.network.persistClaims(n, snapshots); err != nil {
		if errors.Is(err, errCompositionChanged) {
			return nil
		}
		return err
	}
	underlayClaims := h.underlaySourceClaims(n, snapshots)
	if h.refreshFirewall || !h.haveDNS || !slices.Equal(h.underlayClaims, underlayClaims) {
		if err := h.underlayReplyFirewall(underlayClaims); err != nil {
			return err
		}
		h.underlayClaims = underlayClaims
	}

	finish := h.beginRoutingUpdate(input)
	defer func() { finish(err == nil) }()
	if err := h.retireIdentityRules(n); err != nil {
		return err
	}
	// Collect claims before partitioning so kernel routing and IPRoute use
	// the same ownership order, including longest-prefix secondary claims.
	var claims []hostRouteClaim
	for _, pending := range n.pending {
		for _, prefix := range pending.claim.Routes {
			if !prefix.IsValid() || (h.disableIPv6 && prefix.Addr().Is6()) {
				continue
			}
			claims = append(claims, hostRouteClaim{prefix: prefix, priority: -1, route: netlink.Route{Table: hostRouteTable, Type: unix.RTN_BLACKHOLE, MTU: 1280, Priority: 10}})
		}
	}
	anyRunning := false
	h.hostErrors = map[ipn.ProfileID]string{}
	for index, m := range n.members {
		s := m.server
		snapshot := snapshots[index]
		name, err := s.Tun.Name()
		if err != nil {
			if s.shutdownCtx.Err() != nil {
				name = ""
			} else {
				return err
			}
		}
		link, err := netlink.LinkByName(name)
		linkAvailable := err == nil
		if linkAvailable {
			// Mark these devices as host-only: never bridge traffic between identities.
			if !h.firewalled[name] || h.refreshFirewall {
				if err := h.firewall(name); err != nil {
					return err
				}
				h.firewalled[name] = true
			}
			if err := netlink.LinkSetUp(link); err != nil {
				return err
			}
			_ = netlink.LinkSetMTU(link, 1280)
		}
		running := linkAvailable && snapshot != nil && snapshot.NetMap != nil && states[index] == ipn.Running && s.shutdownCtx.Err() == nil
		memberBlocked := false
		if !linkAvailable && s.shutdownCtx.Err() == nil {
			h.hostErrors[s.lb.CurrentProfile().ID()] = "profile TUN is unavailable; reconnect the profile"
		}
		if err := s.lb.ExperimentalHostNetworkError(); err != nil {
			memberBlocked = true
			running = false
			h.hostErrors[s.lb.CurrentProfile().ID()] = err.Error()
		}

		if linkAvailable && memberBlocked {
			if err := h.setMemberBlocked(name, true); err != nil {
				return err
			}
		}
		identity, err := h.ensureIdentity(s, name, linkAvailable && !memberBlocked)
		if errors.Is(err, errHostIdentitySlots) {
			memberBlocked = true
			running = false
			h.hostErrors[s.lb.CurrentProfile().ID()] = err.Error()
		} else if err != nil {
			return err
		}
		if linkAvailable {
			if err := h.setMemberBlocked(name, memberBlocked); err != nil {
				return err
			}
		}
		anyRunning = anyRunning || running
		var source4, source6 netip.Addr
		desired := map[netip.Prefix]bool{}
		if running {
			nm := snapshot.NetMap
			if nm != nil {
				for _, p := range nm.SelfNode.Addresses().All() {
					if h.disableIPv6 && p.Addr().Is6() {
						continue
					}
					desired[p] = true
					if p.Addr().Is4() {
						source4 = p.Addr()
					} else {
						source6 = p.Addr()
					}
				}
			}
		}
		if linkAvailable {
			old := h.addresses[name]
			if h.refreshKernel {
				actual, err := netlink.AddrList(link, netlink.FAMILY_ALL)
				if err != nil {
					return err
				}
				old = map[netip.Prefix]bool{}
				for _, addr := range actual {
					ip, ok := netip.AddrFromSlice(addr.IP)
					if !ok {
						continue
					}
					ip = ip.Unmap()
					bits, _ := addr.Mask.Size()
					prefix := netip.PrefixFrom(ip, bits)
					// Only manage our own assigned prefixes, not kernel link-local ones.
					if h.addresses[name][prefix] {
						old[prefix] = true
					}
				}
			}
			if h.addressLinks[name] != link.Attrs().Index {
				old = nil
				h.addressLinks[name] = link.Attrs().Index
			}
			if old == nil {
				old = map[netip.Prefix]bool{}
			}
			for p := range old {
				if !desired[p] {
					a := &netlink.Addr{IPNet: prefixIPNet(p)}
					if err := netlink.AddrDel(link, a); err != nil && !errors.Is(err, syscall.EADDRNOTAVAIL) {
						return err
					}
				}
			}
			for p := range desired {
				if !old[p] {
					a := &netlink.Addr{IPNet: prefixIPNet(p), Flags: unix.IFA_F_NODAD}
					if err := netlink.AddrAdd(link, a); err != nil && !errors.Is(err, syscall.EEXIST) {
						return err
					}
				}
			}
			h.addresses[name] = desired
		}
		var routes []netip.Prefix
		if snapshot != nil {
			routes = snapshot.Routes
		}
		for _, p := range routes {
			if h.disableIPv6 && p.Addr().Is6() {
				continue
			}
			r := netlink.Route{Table: hostRouteTable, Dst: prefixIPNet(p), MTU: 1280, Priority: 10}
			if linkAvailable {
				r.LinkIndex = link.Attrs().Index
			}
			if p.Addr().Is4() {
				r.Src = net.IP(source4.AsSlice())
			} else {
				r.Src = net.IP(source6.AsSlice())
			}
			if !running {
				r.Type = unix.RTN_BLACKHOLE
				r.LinkIndex = 0
				r.Src = nil
			}
			if identity != nil {
				owned := r
				owned.Table = identity.table
				if err := h.putIdentityRoute(owned); err != nil {
					return err
				}
			}
			priority := 2
			if index == 0 {
				priority = 1
			}
			if s == preferred {
				priority = 0
			}
			claims = append(claims, hostRouteClaim{prefix: p, route: r, priority: priority})
		}
	}
	wanted := partitionHostRoutes(claims)
	for key, r := range h.routes {
		if strings.HasSuffix(key, "#reserved") {
			wanted[key] = r
		}
	}
	if err := h.reconcileIdentityRoutes(n); err != nil {
		return err
	}
	// Device-independent guards survive deletion of a TUN and its active routes.
	for key, r := range maps.Clone(wanted) {
		if r.Type != unix.RTN_BLACKHOLE {
			fallback := r
			fallback.LinkIndex, fallback.Src, fallback.Type, fallback.Priority = 0, nil, unix.RTN_BLACKHOLE, 100
			wanted[key+"#guard"] = fallback
			if old, ok := h.routes[key+"#guard"]; !ok || !routeSame(old, fallback) || h.refreshKernel {
				if err := h.replaceHostRoute(&fallback); err != nil {
					return err
				}
				h.routes[key+"#guard"] = fallback
			}
		}
	}
	for key, r := range wanted {
		if old, ok := h.routes[key]; !ok || !routeSame(old, r) || h.refreshKernel {
			if err := h.replaceHostRoute(&r); err != nil {
				return err
			}
			h.routes[key] = r
		}
	}
	for key, r := range h.routes {
		if _, ok := wanted[key]; !ok {
			if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.ENODEV) {
				return err
			}
		}
	}
	h.routes = wanted
	addr, err := netip.ParseAddrPort(h.opts.DNSAddress)
	if err != nil {
		return err
	}
	acceptDNS, wantRunning := false, false
	if snapshots[0] != nil {
		acceptDNS, wantRunning = snapshots[0].DNSAccepted, snapshots[0].WantRunning
	}
	_, resolved := h.dns.(hostUnderlayDNSConfigurator)
	cfg := hostOSDNSConfig(addr.Addr(), n.hostDNSPoliciesFrom(n.policiesFrom(snapshots)), acceptDNS, anyRunning || len(n.pending) != 0 || wantRunning, h.dns.SupportsSplitDNS(), resolved)
	if !h.haveDNS || !h.lastDNS.Equal(cfg) {
		if err := h.dns.SetDNS(cfg); err != nil {
			return err
		}
		h.lastDNS = cfg
		h.haveDNS = true
	}
	if h.refreshKernel {
		h.lastKernelCheck = time.Now()
	}
	if h.refreshFirewall {
		h.lastFirewallCheck = time.Now()
	}
	h.repairPending = false
	return nil
}

// hostRouteClaim carries one profile's claim before overlapping destinations
// are partitioned. Preference wins first, then primary, then the most specific
// secondary route. Stable ties retain attachment order, matching Network.IPRoute.
type hostRouteClaim struct {
	prefix   netip.Prefix
	route    netlink.Route
	priority int
}

func partitionHostRoutes(claims []hostRouteClaim) map[string]netlink.Route {
	slices.SortStableFunc(claims, func(a, b hostRouteClaim) int {
		if a.priority != b.priority {
			return a.priority - b.priority
		}
		return b.prefix.Bits() - a.prefix.Bits()
	})
	var claimed netipx.IPSetBuilder
	var previous *netipx.IPSet
	var seen map[netip.Prefix]bool
	priority, bits := -1, -1
	wanted := map[string]netlink.Route{}
	for _, c := range claims {
		// Equal-length prefixes are disjoint or identical. Snapshot the earlier
		// groups once, and resolve duplicate claims in stable attachment order.
		// Rebuilding the accumulated set per peer would be quadratic.
		if c.priority != priority || c.prefix.Bits() != bits {
			previous, _ = claimed.IPSet()
			seen = map[netip.Prefix]bool{}
			priority, bits = c.priority, c.prefix.Bits()
		}
		if seen[c.prefix] {
			continue
		}
		seen[c.prefix] = true
		claimed.AddPrefix(c.prefix)
		if previous.ContainsPrefix(c.prefix) {
			continue
		}
		if !previous.OverlapsPrefix(c.prefix) {
			r := c.route
			r.Dst = prefixIPNet(c.prefix)
			wanted[c.prefix.String()] = r
			continue
		}
		var remaining netipx.IPSetBuilder
		remaining.AddPrefix(c.prefix)
		remaining.RemoveSet(previous)
		set, _ := remaining.IPSet()
		for _, p := range set.Prefixes() {
			r := c.route
			r.Dst = prefixIPNet(p)
			wanted[p.String()] = r
		}
	}
	return wanted
}

// With a split-capable OS resolver, leave unrelated DNS with the OS unless
// the primary tailnet explicitly owns default resolution.
func hostOSDNSConfig(address netip.Addr, policies []networkPolicy, accept, active, split, explicitRoot bool) dns.OSConfig {
	if !accept || !active {
		return dns.OSConfig{}
	}
	cfg := dns.OSConfig{Nameservers: []netip.Addr{address}}
	for _, p := range policies {
		for _, d := range p.search {
			// Resolved treats a search suffix as a routing domain too.
			// Publish it only if that exact zone already has a route.
			if slices.Contains(p.routes, d) && !slices.Contains(cfg.SearchDomains, d) {
				cfg.SearchDomains = append(cfg.SearchDomains, d)
			}
		}
	}
	if split && (!policies[0].defaultRoute || explicitRoot) {
		if policies[0].defaultRoute {
			cfg.MatchDomains = append(cfg.MatchDomains, ".")
		}
		for _, p := range policies {
			for _, d := range append(slices.Clone(p.routes), p.hosts...) {
				if !slices.Contains(cfg.MatchDomains, d) {
					cfg.MatchDomains = append(cfg.MatchDomains, d)
				}
			}
		}
	}
	if split && !policies[0].defaultRoute && len(cfg.MatchDomains) == 0 {
		return dns.OSConfig{}
	}
	return cfg
}

func prefixIPNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}
func routeSame(a, b netlink.Route) bool {
	return a.LinkIndex == b.LinkIndex && a.Type == b.Type && a.Src.Equal(b.Src) && a.Priority == b.Priority && a.MTU == b.MTU
}

type hostFirewallRule struct {
	bin   string
	args  []string
	table string
}

func firewallArgs(r hostFirewallRule, action string) []string {
	prefix := []string{"-w"}
	if r.table != "" {
		prefix = append(prefix, "-t", r.table)
	}
	return append(append(prefix, action), r.args...)
}

type hostRuleAbsent struct{}

func (hostRuleAbsent) Error() string { return "owned firewall rule absent" }
func (hostRuleAbsent) ExitCode() int { return 1 }

func (h *hostNetwork) checkOwnedFirewallRule(r hostFirewallRule) error {
	table := r.table
	if table == "" {
		table = "filter"
	}
	if snapshot := h.firewallSnapshot[r.bin+"/"+table]; snapshot != nil {
		for _, actual := range snapshot[r.args[0]] {
			if slices.Equal(canonicalOwnedRule(actual), canonicalOwnedRule(r.args)) {
				return nil
			}
		}
		return hostRuleAbsent{}
	}
	return h.runFirewall(r.bin, firewallArgs(r, "-C")...)
}

func (h *hostNetwork) installOwnedFirewallRule(r hostFirewallRule) error {
	if err := h.recordRecoveryFirewall(r); err != nil {
		return err
	}
	if err := h.checkOwnedFirewallRule(r); err != nil {
		var exited interface{ ExitCode() int }
		if !errors.As(err, &exited) || exited.ExitCode() != 1 {
			return err
		}
		if err := h.runFirewall(r.bin, firewallArgs(r, "-I")...); err != nil {
			return err
		}
		table := r.table
		if table == "" {
			table = "filter"
		}
		if snapshot := h.firewallSnapshot[r.bin+"/"+table]; snapshot != nil {
			snapshot[r.args[0]] = append([][]string{r.args}, snapshot[r.args[0]]...)
		}
	}
	if !slices.ContainsFunc(h.firewallRules, func(old hostFirewallRule) bool {
		return old.bin == r.bin && old.table == r.table && slices.Equal(old.args, r.args)
	}) {
		h.firewallRules = append(h.firewallRules, r)
	}
	return nil
}

func (h *hostNetwork) firewallContext() (context.Context, context.CancelFunc) {
	ctx := h.commandContext
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, 10*time.Second)
}

func (h *hostNetwork) firewallOutput(bin string, args ...string) ([]byte, error) {
	if h.firewallCommand != nil {
		return h.firewallCommand(bin, args...)
	}
	ctx, cancel := h.firewallContext()
	defer cancel()
	return exec.CommandContext(ctx, bin, args...).CombinedOutput()
}
func (h *hostNetwork) runFirewall(bin string, args ...string) error {
	output, err := h.firewallOutput(bin, args...)
	if err != nil {
		return fmt.Errorf("%s: %s: %w", bin, output, err)
	}
	return nil
}

// firewall manages rules marked with this coordinator's reserved ownership tag.
// Recover tagged rules left by an interrupted run, but never adopt or delete an
// untagged administrator's rule, even if its filtering behavior matches.
// routeMu serializes this ledger with reconciliation and cleanup.
func (h *hostNetwork) firewall(name string) error {
	if h.firewallTag == "" {
		h.firewallTag = "tailscale-multi-profile"
	}
	start := len(h.firewallRules)
	for _, bin := range h.firewallBinaries() {
		legacy := hostFirewallRule{bin: bin, args: []string{"INPUT", "-i", name, "-j", "ACCEPT", "-m", "comment", "--comment", h.firewallTag}}
		if h.checkOwnedFirewallRule(legacy) == nil {
			if err := h.runFirewall(bin, firewallArgs(legacy, "-D")...); err != nil {
				return err
			}
		}
		// Install forwarding guards before allowing input. Interfaces have no
		// assigned addresses or routes until the complete transaction succeeds.
		for _, rule := range [][]string{{"FORWARD", "-i", name, "-j", "DROP"}, {"FORWARD", "-o", name, "-j", "DROP"}} {
			rule = append(rule, "-m", "comment", "--comment", h.firewallTag)
			if err := h.installOwnedFirewallRule(hostFirewallRule{bin: bin, args: rule}); err != nil {
				return errors.Join(err, h.removeFirewallRules(start))
			}
		}
	}
	return nil
}

// setMemberBlocked prevents a profile with unsupported preferences or no
// identity slot from reaching host services, while retaining its route guards.
func (h *hostNetwork) setMemberBlocked(name string, blocked bool) error {
	for _, bin := range h.firewallBinaries() {
		for _, spec := range [][]string{{"INPUT", "-i", name, "-j", "DROP"}, {"OUTPUT", "-o", name, "-j", "DROP"}} {
			r := hostFirewallRule{bin: bin, args: append(spec, "-m", "comment", "--comment", "tailscale-multi-profile")}
			if blocked {
				known := slices.ContainsFunc(h.firewallRules, func(old hostFirewallRule) bool {
					return old.bin == r.bin && old.table == r.table && slices.Equal(old.args, r.args)
				})
				if known && !h.refreshFirewall {
					continue
				}
				if err := h.installOwnedFirewallRule(r); err != nil {
					return err
				}
				continue
			}
			for i := len(h.firewallRules) - 1; i >= 0; i-- {
				old := h.firewallRules[i]
				if old.bin == r.bin && old.table == r.table && slices.Equal(old.args, r.args) {
					if err := h.runFirewall(bin, firewallArgs(r, "-D")...); err != nil {
						return err
					}
					h.firewallRules = slices.Delete(h.firewallRules, i, i+1)
				}
			}
		}
	}
	return nil
}

// removeFirewallRules attempts every deletion even if one fails. Failed
// deletions stay in the ledger so shutdown can retry partial setup rollback.
func (h *hostNetwork) removeFirewallRules(start int) error {
	var errs []error
	for i := len(h.firewallRules) - 1; i >= start; i-- {
		r := h.firewallRules[i]
		if err := h.runFirewall(r.bin, firewallArgs(r, "-D")...); err != nil {
			errs = append(errs, err)
		} else {
			h.firewallRules = slices.Delete(h.firewallRules, i, i+1)
		}
	}
	return errors.Join(errs...)
}
func (h *hostNetwork) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.Method == "GET" {
		var status ProfileNetworkStatus
		var err error
		if h.profiles != nil {
			status, err = h.profiles.Status()
		} else {
			status = ProfileNetworkStatus{Primary: h.primary.lb.CurrentProfile().ID(), Preferred: h.primary.lb.CurrentProfile().ID(), Profiles: []ProfileNetworkMember{{Profile: *h.primary.lb.CurrentProfile().AsStruct(), State: h.primary.lb.State()}}}
		}
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		h.routeMu.Lock()
		status.HostErrors = maps.Clone(h.hostErrors)
		if h.coordinatorError != nil {
			status.HostError = h.coordinatorError.Error()
		}
		if n := h.network.load(); n != nil {
			status.LocalAddressConflicts, err = h.hostLocalAddressConflicts(n)
		}
		h.routeMu.Unlock()
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(status)
		return
	}
	var req struct {
		Command string        `json:"command"`
		Profile ipn.ProfileID `json:"profile"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var err error
	switch req.Command {
	case "connect":
		if state := h.restoreState[req.Profile]; state != nil {
			state.blocked = false
			state.next = time.Time{}
		}
		err = h.connectProfile(ctx, req.Profile)
	case "disconnect":
		if h.profiles == nil {
			break
		}
		// The primary-only manager still pins the host identity and publishes
		// durable ownership. Keep it until host shutdown, even after the final
		// active or unavailable secondary is explicitly detached.
		err = h.profiles.Disconnect(req.Profile)
	case "prefer":
		if h.profiles == nil {
			err = errors.New("connect a profile before choosing a preference")
		} else {
			err = h.profiles.SetPreferred(req.Profile)
		}
	default:
		http.Error(w, "unknown command", 400)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if h.profiles != nil {
		h.network.bind(h.profiles)
	} else {
		h.network.store(mustHostNetwork(h.network.load(), h.primary))
	}
	if err = h.reconcile(); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if h.profiles != nil {
		if err := h.profiles.persistClaims(); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
func (h *hostNetwork) close() { h.closeWithRecovery(false) }

func (h *hostNetwork) closeWithRecovery(preserve bool) {
	h.workers.Wait()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.profiles != nil {
		_ = h.profiles.Close()
	}
	if h.dnsClose != nil {
		h.dnsClose()
	}
	if h.recovery != nil {
		defer h.recovery.lock.Close()
		if preserve {
			// An ownership conflict can be outside the journal (for example an
			// occupied new table). Preserve all guards and DNS capture even if
			// ordinary cleanup would otherwise consider our reservation valid.
			return
		}
		h.routeMu.Lock()
		defer h.routeMu.Unlock()
		h.commandContext = nil // cleanup must outlive the canceled serving context
		h.cleanupErr = h.recovery.cleanup(h, false)
		if h.cleanupErr == nil {
			h.cleanupErr = os.Remove(h.recovery.path)
		}
		if h.cleanupErr != nil && h.opts.Logf != nil {
			h.opts.Logf("host recovery cleanup: %v", h.cleanupErr)
		}
		return
	}
	if h.dns != nil {
		_ = h.dns.Close()
	}
	h.routeMu.Lock()
	defer h.routeMu.Unlock()
	for _, r := range h.routes {
		_ = netlink.RouteDel(&r)
	}
	for _, r := range h.identityRoutes {
		_ = netlink.RouteDel(&r)
	}
	for i := len(h.rules) - 1; i >= 0; i-- {
		_ = netlink.RuleDel(&h.rules[i])
	}
	if err := h.removeFirewallRules(0); err != nil && h.opts.Logf != nil {
		h.opts.Logf("host firewall cleanup: %v", err)
	}
	for path, previous := range h.sysctls {
		_ = os.WriteFile(path, previous, 0600)
	}
	for _, chain := range h.firewallChains {
		if err := h.runFirewall(chain.bin, "-w", "-t", chain.table, "-X", chain.name); err != nil && h.opts.Logf != nil {
			h.opts.Logf("host chain cleanup: %v", err)
		}
	}
}

func (h *hostNetwork) families() []int {
	if h.disableIPv6 {
		return []int{unix.AF_INET}
	}
	return []int{unix.AF_INET, unix.AF_INET6}
}
func (h *hostNetwork) firewallBinaries() []string {
	if h.disableIPv6 {
		return []string{"iptables"}
	}
	return []string{"iptables", "ip6tables"}
}
