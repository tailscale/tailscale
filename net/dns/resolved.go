// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_resolved

package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
	"tailscale.com/health"
	"tailscale.com/net/tsaddr"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
	"tailscale.com/util/backoff"
	"tailscale.com/util/dnsname"
)

// DBus entities we talk to.
//
// DBus is an RPC bus. In particular, the bus we're talking to is the
// system-wide bus (there is also a per-user session bus for
// user-specific applications).
//
// Daemons connect to the bus, and advertise themselves under a
// well-known object name. That object exposes paths, and each path
// implements one or more interfaces that contain methods, properties,
// and signals.
//
// Clients connect to the bus and walk that same hierarchy to invoke
// RPCs, get/set properties, or listen for signals.
const (
	dbusResolvedObject                    = "org.freedesktop.resolve1"
	dbusResolvedPath      dbus.ObjectPath = "/org/freedesktop/resolve1"
	dbusResolvedInterface                 = "org.freedesktop.resolve1.Manager"
	dbusPath              dbus.ObjectPath = "/org/freedesktop/DBus"
	dbusInterface                         = "org.freedesktop.DBus"
	dbusOwnerSignal                       = "NameOwnerChanged" // broadcast when a well-known name's owning process changes.
)

type resolvedLinkNameserver struct {
	Family  int32
	Address []byte
}

type resolvedLinkDomain struct {
	Domain      string
	RoutingOnly bool
}

// resolvedGlobalNameserver matches the element type of the
// org.freedesktop.resolve1.Manager.DNS D-Bus property (signature a(iiay)).
// See https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html.
type resolvedGlobalNameserver struct {
	IfIndex int32
	Family  int32  // unix.AF_INET or unix.AF_INET6
	Address []byte // raw network-order IPv4 (4 bytes) or IPv6 (16 bytes) address
}

// resolvedGlobalDomain matches the element type of the
// org.freedesktop.resolve1.Manager.Domains D-Bus property (signature a(isb)).
// See https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html.
type resolvedGlobalDomain struct {
	IfIndex     int32
	Domain      string
	RoutingOnly bool
}

// changeRequest tracks latest OSConfig and related error responses to update.
type changeRequest struct {
	config OSConfig     // configs OSConfigs, one per each SetDNS call
	res    chan<- error // response channel
}

// resolvedManager is an OSConfigurator which uses the systemd-resolved DBus API.
type resolvedManager struct {
	ctx    context.Context
	cancel func() // terminate the context, for close

	logf   logger.Logf
	health *health.Tracker
	ifidx  int

	configCR chan changeRequest // tracks OSConfigs changes and error responses
}

func init() {
	optNewResolvedManager.Set(newResolvedManager)
}

func newResolvedManager(logf logger.Logf, health *health.Tracker, interfaceName string) (OSConfigurator, error) {
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	logf = logger.WithPrefix(logf, "dns: ")

	mgr := &resolvedManager{
		ctx:    ctx,
		cancel: cancel,

		logf:   logf,
		health: health,
		ifidx:  iface.Index,

		configCR: make(chan changeRequest),
	}

	go mgr.run(ctx)

	return mgr, nil
}

func (m *resolvedManager) SetDNS(config OSConfig) error {
	// NOTE: don't close this channel, since it's possible that the SetDNS
	// call will time out and return before the run loop answers, at which
	// point it will send on the now-closed channel.
	errc := make(chan error, 1)

	select {
	case <-m.ctx.Done():
		return m.ctx.Err()
	case m.configCR <- changeRequest{config, errc}:
	}

	select {
	case <-m.ctx.Done():
		return m.ctx.Err()
	case err := <-errc:
		if err != nil {
			m.logf("failed to configure resolved: %v", err)
		}
		return err
	}
}

func (m *resolvedManager) run(ctx context.Context) {
	var (
		conn     *dbus.Conn
		signals  chan *dbus.Signal
		rManager dbus.BusObject // rManager is the Resolved DBus connection
	)
	bo := backoff.NewBackoff("resolved-dbus", m.logf, 30*time.Second)
	needsReconnect := make(chan bool, 1)
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()

	// Reconnect the systemBus if disconnected.
	reconnect := func() error {
		var err error
		signals = make(chan *dbus.Signal, 16)
		conn, err = dbus.SystemBus()
		if err != nil {
			m.logf("dbus connection error: %v", err)
		} else {
			m.logf("[v1] dbus connected")
		}

		if err != nil {
			// Backoff increases time between reconnect attempts.
			go func() {
				bo.BackOff(ctx, err)
				needsReconnect <- true
			}()
			return err
		}

		rManager = conn.Object(dbusResolvedObject, dbus.ObjectPath(dbusResolvedPath))

		// Only receive the DBus signals we need to resync our config on
		// resolved restart. Failure to set filters isn't a fatal error,
		// we'll just receive all broadcast signals and have to ignore
		// them on our end.
		if err = conn.AddMatchSignal(dbus.WithMatchObjectPath(dbusPath), dbus.WithMatchInterface(dbusInterface), dbus.WithMatchMember(dbusOwnerSignal), dbus.WithMatchArg(0, dbusResolvedObject)); err != nil {
			m.logf("[v1] Setting DBus signal filter failed: %v", err)
		}
		conn.Signal(signals)

		// Reset backoff and set osConfigurationSetWarnable to healthy after a successful reconnect.
		bo.BackOff(ctx, nil)
		m.health.SetHealthy(osConfigurationSetWarnable)
		return nil
	}

	// Create initial systemBus connection.
	reconnect()

	lastConfig := OSConfig{}

	for {
		select {
		case <-ctx.Done():
			if rManager == nil {
				return
			}
			// RevertLink resets all per-interface settings on systemd-resolved to defaults.
			// When ctx goes away systemd-resolved auto reverts.
			// Keeping for potential use in future refactor.
			if call := rManager.CallWithContext(ctx, dbusResolvedInterface+".RevertLink", 0, m.ifidx); call.Err != nil {
				m.logf("[v1] RevertLink: %v", call.Err)
				return
			}
			return
		case configCR := <-m.configCR:
			// Track and update sync with latest config change.
			lastConfig = configCR.config

			if rManager == nil {
				configCR.res <- fmt.Errorf("resolved DBus does not have a connection")
				continue
			}
			err := m.setConfigOverDBus(ctx, rManager, configCR.config)
			configCR.res <- err
		case <-needsReconnect:
			if err := reconnect(); err != nil {
				m.logf("[v1] SystemBus reconnect error %T", err)
			}
			continue
		case signal, ok := <-signals:
			// If signal ends and is nil then program tries to reconnect.
			if !ok {
				if err := reconnect(); err != nil {
					m.logf("[v1] SystemBus reconnect error %T", err)
				}
				continue
			}
			if lastConfig.IsZero() {
				continue
			}
			if !m.isResolvedRestartSignal(signal) {
				continue
			}
			// The resolved bus name has a new owner, meaning resolved
			// restarted. Reprogram current config.
			m.logf("systemd-resolved restarted, syncing DNS config")
			err := m.setConfigOverDBus(ctx, rManager, lastConfig)
			// Set health while holding the lock, because this will
			// graciously serialize the resync's health outcome with a
			// concurrent SetDNS call.

			if err != nil {
				m.logf("failed to configure systemd-resolved: %v", err)
				m.health.SetUnhealthy(osConfigurationSetWarnable, health.Args{health.ArgError: err.Error()})
			} else {
				m.health.SetHealthy(osConfigurationSetWarnable)
			}
		}
	}
}

// isResolvedRestartSignal reports whether signal says that systemd-resolved
// has acquired a new D-Bus owner.
func (m *resolvedManager) isResolvedRestartSignal(signal *dbus.Signal) bool {
	// In theory the signal was filtered by DBus, but if AddMatchSignal in the
	// constructor failed, we may be getting other spam.
	if signal == nil {
		m.logf("[unexpected] received nil DBus signal")
		return false
	}
	if signal.Path != dbusPath || signal.Name != dbusInterface+"."+dbusOwnerSignal {
		return false
	}

	// signal.Body is a []any of 3 strings: bus name, previous owner, new owner.
	if len(signal.Body) != 3 {
		m.logf("[unexpected] DBus NameOwnerChanged len(Body) = %d, want 3", len(signal.Body))
		return false
	}
	if name, ok := signal.Body[0].(string); !ok || name != dbusResolvedObject {
		return false
	}
	newOwner, ok := signal.Body[2].(string)
	if !ok {
		m.logf("[unexpected] DBus NameOwnerChanged.new_owner is a %T, not a string", signal.Body[2])
		return false
	}
	return newOwner != ""
}

// setConfigOverDBus updates resolved DBus config and is only called from the run goroutine.
func (m *resolvedManager) setConfigOverDBus(ctx context.Context, rManager dbus.BusObject, config OSConfig) error {
	ctx, cancel := context.WithTimeout(ctx, reconfigTimeout)
	defer cancel()

	var linkNameservers = make([]resolvedLinkNameserver, len(config.Nameservers))
	for i, server := range config.Nameservers {
		ip := server.As16()
		if server.Is4() {
			linkNameservers[i] = resolvedLinkNameserver{
				Family:  unix.AF_INET,
				Address: ip[12:],
			}
		} else {
			linkNameservers[i] = resolvedLinkNameserver{
				Family:  unix.AF_INET6,
				Address: ip[:],
			}
		}
	}
	err := rManager.CallWithContext(
		ctx, dbusResolvedInterface+".SetLinkDNS", 0,
		m.ifidx, linkNameservers,
	).Store()
	if err != nil {
		return fmt.Errorf("setLinkDNS: %w", err)
	}
	linkDomains := make([]resolvedLinkDomain, 0, len(config.SearchDomains)+len(config.MatchDomains))
	seenDomains := map[dnsname.FQDN]bool{}
	for _, domain := range config.SearchDomains {
		if seenDomains[domain] {
			continue
		}
		seenDomains[domain] = true
		linkDomains = append(linkDomains, resolvedLinkDomain{
			Domain:      domain.WithTrailingDot(),
			RoutingOnly: false,
		})
	}
	for _, domain := range config.MatchDomains {
		if seenDomains[domain] {
			// Search domains act as both search and match in
			// resolved, so it's correct to skip.
			continue
		}
		seenDomains[domain] = true
		linkDomains = append(linkDomains, resolvedLinkDomain{
			Domain:      domain.WithTrailingDot(),
			RoutingOnly: true,
		})
	}
	if len(config.MatchDomains) == 0 && len(config.Nameservers) > 0 {
		// Caller requested full DNS interception, install a
		// routing-only root domain.
		linkDomains = append(linkDomains, resolvedLinkDomain{
			Domain:      ".",
			RoutingOnly: true,
		})
	}

	err = rManager.CallWithContext(
		ctx, dbusResolvedInterface+".SetLinkDomains", 0,
		m.ifidx, linkDomains,
	).Store()
	if isTooManyLinkDomainsErr(err) {
		// Issues 3188 and 21866: systemd-resolved limits the number of
		// domains per link. Trim out the *.arpa. entries and try again.
		trimmed := linkDomainsWithoutReverseDNS(linkDomains)
		m.logf("SetLinkDomains: %v; retrying with %d of %d domains, without reverse DNS zones", err, len(trimmed), len(linkDomains))
		err = rManager.CallWithContext(
			ctx, dbusResolvedInterface+".SetLinkDomains", 0,
			m.ifidx, trimmed,
		).Store()
	}
	if err != nil {
		return fmt.Errorf("setLinkDomains: %w", err)
	}

	if call := rManager.CallWithContext(ctx, dbusResolvedInterface+".SetLinkDefaultRoute", 0, m.ifidx, len(config.MatchDomains) == 0); call.Err != nil {
		if dbusErr, ok := call.Err.(dbus.Error); ok && dbusErr.Name == dbus.ErrMsgUnknownMethod.Name {
			// on some older systems like Kubuntu 18.04.6 with systemd 237 method SetLinkDefaultRoute is absent,
			// but otherwise it's working good
			m.logf("[v1] failed to set SetLinkDefaultRoute: %v", call.Err)
		} else {
			return fmt.Errorf("setLinkDefaultRoute: %w", call.Err)
		}
	}

	// Some best-effort setting of things, but resolved should do the
	// right thing if these fail (e.g. a really old resolved version
	// or something).

	// Disable LLMNR, we don't do multicast.
	if call := rManager.CallWithContext(ctx, dbusResolvedInterface+".SetLinkLLMNR", 0, m.ifidx, "no"); call.Err != nil {
		m.logf("[v1] failed to disable LLMNR: %v", call.Err)
	}

	// Disable mdns.
	if call := rManager.CallWithContext(ctx, dbusResolvedInterface+".SetLinkMulticastDNS", 0, m.ifidx, "no"); call.Err != nil {
		m.logf("[v1] failed to disable mdns: %v", call.Err)
	}

	// We don't support dnssec consistently right now, force it off to
	// avoid partial failures when we split DNS internally.
	if call := rManager.CallWithContext(ctx, dbusResolvedInterface+".SetLinkDNSSEC", 0, m.ifidx, "no"); call.Err != nil {
		m.logf("[v1] failed to disable DNSSEC: %v", call.Err)
	}

	if call := rManager.CallWithContext(ctx, dbusResolvedInterface+".SetLinkDNSOverTLS", 0, m.ifidx, "no"); call.Err != nil {
		m.logf("[v1] failed to disable DoT: %v", call.Err)
	}

	if call := rManager.CallWithContext(ctx, dbusResolvedInterface+".FlushCaches", 0); call.Err != nil {
		m.logf("failed to flush resolved DNS cache: %v", call.Err)
	}
	return nil
}

func (m *resolvedManager) SupportsSplitDNS() bool {
	return true
}

var (
	resolvedStubIP  = netip.MustParseAddr("127.0.0.53")
	resolvedStubIP2 = netip.MustParseAddr("127.0.0.54")
)

func (m *resolvedManager) GetBaseConfig() (OSConfig, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return OSConfig{}, err
	}
	rManager := conn.Object(dbusResolvedObject, dbusResolvedPath)

	parentCtx := m.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, reconfigTimeout)
	defer cancel()

	dnsProp, err := getResolvedProperty(ctx, rManager, "DNS")
	if err != nil {
		return OSConfig{}, fmt.Errorf("get resolved DNS property: %w", err)
	}
	nameservers, err := parseResolvedDNS(dnsProp.Value(), m.ifidx, ifaceNameByIndex)
	if err != nil {
		return OSConfig{}, err
	}

	var searchDomains []dnsname.FQDN
	if domProp, err := getResolvedProperty(ctx, rManager, "Domains"); err == nil {
		if doms, err := parseResolvedDomains(domProp.Value(), m.ifidx); err == nil {
			searchDomains = doms
		}
	}

	return OSConfig{
		Nameservers:   nameservers,
		SearchDomains: searchDomains,
	}, nil
}

func getResolvedProperty(ctx context.Context, obj dbus.BusObject, prop string) (dbus.Variant, error) {
	var v dbus.Variant
	err := obj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, dbusResolvedInterface, prop).Store(&v)
	return v, err
}

func ifaceNameByIndex(idx int) (string, error) {
	iface, err := net.InterfaceByIndex(idx)
	if err != nil {
		return "", err
	}
	return iface.Name, nil
}

// parseResolvedDNS decodes the org.freedesktop.resolve1.Manager.DNS D-Bus
// property value (signature a(iiay)), returning deduplicated non-Tailscale,
// non-stub nameserver IPs from links other than skipIfIdx.
//
// For IPv6 link-local addresses, it attaches the interface name zone via
// ifNameByIndex (skipping entries without a resolvable interface, since Linux
// requires a zone to send and Go's UDP reads report interface-name zones).
func parseResolvedDNS(raw any, skipIfIdx int, ifNameByIndex func(int) (string, error)) ([]netip.Addr, error) {
	var entries []resolvedGlobalNameserver
	if err := dbus.Store([]any{raw}, &entries); err != nil {
		return nil, fmt.Errorf("parse resolved DNS property: %w", err)
	}
	if ifNameByIndex == nil {
		ifNameByIndex = ifaceNameByIndex
	}
	var out []netip.Addr
	for _, e := range entries {
		if int(e.IfIndex) == skipIfIdx {
			continue
		}
		if e.Family != unix.AF_INET && e.Family != unix.AF_INET6 {
			continue
		}
		ip, ok := netip.AddrFromSlice(e.Address)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.IsValid() ||
			ip == tsaddr.TailscaleServiceIP() ||
			ip == tsaddr.TailscaleServiceIPv6() ||
			ip == resolvedStubIP ||
			ip == resolvedStubIP2 {
			continue
		}
		if ip.Is6() && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
			if e.IfIndex <= 0 {
				continue
			}
			zone, err := ifNameByIndex(int(e.IfIndex))
			if err != nil || zone == "" {
				continue
			}
			ip = ip.WithZone(zone)
		}
		if !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	return out, nil
}

// parseResolvedDomains decodes the org.freedesktop.resolve1.Manager.Domains
// D-Bus property value (signature a(isb)), returning deduplicated search
// domains (RoutingOnly == false) from links other than skipIfIdx.
func parseResolvedDomains(raw any, skipIfIdx int) ([]dnsname.FQDN, error) {
	var entries []resolvedGlobalDomain
	if err := dbus.Store([]any{raw}, &entries); err != nil {
		return nil, fmt.Errorf("parse resolved Domains property: %w", err)
	}
	var out []dnsname.FQDN
	for _, e := range entries {
		if int(e.IfIndex) == skipIfIdx || e.RoutingOnly {
			continue
		}
		fqdn, err := dnsname.ToFQDN(e.Domain)
		if err != nil {
			continue
		}
		if !slices.Contains(out, fqdn) {
			out = append(out, fqdn)
		}
	}
	return out, nil
}

// GetUnderlayConfig reads the live DNS servers of the specified physical link.
func (m *resolvedManager) GetUnderlayConfig(name string) (OSConfig, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return OSConfig{}, err
	}
	if iface.Index == m.ifidx || iface.Flags&net.FlagLoopback != 0 {
		return OSConfig{}, fmt.Errorf("invalid DNS underlay interface %q", name)
	}
	conn, err := dbus.SystemBus()
	if err != nil {
		return OSConfig{}, err
	}
	ctx, cancel := context.WithTimeout(m.ctx, time.Second)
	defer cancel()
	obj := conn.Object(dbusResolvedObject, dbusResolvedPath)
	var link dbus.ObjectPath
	if err := obj.CallWithContext(ctx, dbusResolvedInterface+".GetLink", 0, int32(iface.Index)).Store(&link); err != nil {
		return OSConfig{}, err
	}
	const getAll = "org.freedesktop.DBus.Properties.GetAll"
	var manager, underlay map[string]dbus.Variant
	if err := obj.CallWithContext(ctx, getAll, 0, dbusResolvedInterface).Store(&manager); err != nil {
		return OSConfig{}, err
	}
	if err := conn.Object(dbusResolvedObject, link).CallWithContext(ctx, getAll, 0, dbusResolvedObject+".Link").Store(&underlay); err != nil {
		return OSConfig{}, err
	}
	return resolvedUnderlayConfig(name, int32(iface.Index), manager, underlay)
}

type resolvedNameserverEx struct {
	IfIndex int32
	Family  int32
	Address []byte
	Port    uint16
	Name    string
}

func resolvedUnderlayConfig(name string, index int32, manager, link map[string]dbus.Variant) (OSConfig, error) {
	tls, ok := link["DNSOverTLS"].Value().(string)
	if !ok || tls == "" {
		tls, _ = manager["DNSOverTLS"].Value().(string)
	}
	if tls != "no" {
		return OSConfig{}, fmt.Errorf("%w: systemd-resolved underlay must use plaintext DNS (DNSOverTLS=%q)", ErrGetBaseConfigNotSupported, tls)
	}
	dnsEx, ok := manager["DNSEx"]
	if !ok {
		return OSConfig{}, fmt.Errorf("%w: systemd-resolved DNSEx is unavailable", ErrGetBaseConfigNotSupported)
	}
	var servers []resolvedNameserverEx
	if err := dbus.Store([]any{dnsEx.Value()}, &servers); err != nil {
		return OSConfig{}, fmt.Errorf("%w: reading systemd-resolved DNSEx: %v", ErrGetBaseConfigNotSupported, err)
	}
	var cfg OSConfig
	for _, server := range servers {
		if server.IfIndex == 0 {
			return OSConfig{}, fmt.Errorf("%w: system-wide systemd-resolved DNS servers", ErrGetBaseConfigNotSupported)
		}
		if server.IfIndex != index {
			continue
		}
		if server.Name != "" {
			return OSConfig{}, fmt.Errorf("%w: named systemd-resolved DNS endpoint", ErrGetBaseConfigNotSupported)
		}
		ip, ok := netip.AddrFromSlice(server.Address)
		if !ok || ip.IsLoopback() {
			continue
		}
		if ip.Is6() && ip.IsLinkLocalUnicast() {
			ip = ip.WithZone(name)
		}
		port := server.Port
		if port == 0 {
			port = 53
		}
		cfg.Resolvers = append(cfg.Resolvers, &dnstype.Resolver{Addr: netip.AddrPortFrom(ip, port).String()})
	}
	return cfg, nil
}

func (m *resolvedManager) Close() error {
	m.cancel() // stops the 'run' method goroutine
	return nil
}

// isTooManyLinkDomainsErr reports whether err is the error that
// systemd-resolved returns from SetLinkDomains when a link has more
// domains than it allows.
//
// The limit is 256 domains before systemd v258 and 1024 since. Older
// versions return the errno E2BIG. Newer versions, and distro
// backports of systemd commit 50138e36, return LimitsExceeded.
//
// The check uses the D-Bus error name because the E2BIG message
// comes from strerror and depends on the locale.
func isTooManyLinkDomainsErr(err error) bool {
	var dbusErr dbus.Error
	if !errors.As(err, &dbusErr) {
		return false
	}
	return dbusErr.Name == "System.Error.E2BIG" ||
		dbusErr.Name == "org.freedesktop.DBus.Error.LimitsExceeded"
}

// linkDomainsWithoutReverseDNS returns a copy of v without
// *.arpa. entries.
func linkDomainsWithoutReverseDNS(v []resolvedLinkDomain) (ret []resolvedLinkDomain) {
	for _, d := range v {
		if strings.HasSuffix(d.Domain, ".arpa.") {
			// Oh well. At least the rest will work.
			continue
		}
		ret = append(ret, d)
	}
	return ret
}
