// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package localservices registers the local services feature.
// A local service is a listener run by another program on this device,
// on a port that tailscaled assigns or that the program chooses,
// that the tailnet peers
// of the same user and those granted the app capability
// named like the service may reach, whatever ports the tailnet policy opens,
// and find.
package localservices

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/feature"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/localapi"
	"tailscale.com/net/packet"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/mak"
	"tailscale.com/util/rands"
	"tailscale.com/util/singleflight"
	"tailscale.com/util/syspolicy/pkey"
	"tailscale.com/util/syspolicy/policyclient"
)

// featureName is the name of the feature implemented by this package.
// It is also the [extension] name and the log prefix.
const featureName = "localservices"

const (
	// maxRegistrations is the most services that may be registered at once.
	maxRegistrations = 64
	// maxNameLen and maxDescriptionLen are the longest
	// service name and description, in bytes.
	maxNameLen        = 255
	maxDescriptionLen = 255

	// firstPort and lastPort bound the ports assigned to services.
	// They are the dynamic ports of RFC 6335.
	firstPort = 49152
	lastPort  = 65535
	// maxPortAttempts is the most ports tried for one registration.
	maxPortAttempts = 32

	// maxDecisions is the most access decisions cached at once.
	maxDecisions = 256
)

var (
	// reservationTimeout is how long a program has to activate
	// its registration. It is a variable for tests.
	reservationTimeout = 30 * time.Second

	// randomPort returns a port to try for a new registration.
	// It is a variable for tests.
	randomPort = func() uint16 {
		return uint16(firstPort + rand.IntN(lastPort-firstPort+1))
	}

	// probePort is [portIsFree]. It is a variable for tests.
	probePort = portIsFree
)

var (
	// errNotAllowed is returned when the [pkey.AllowLocalServices]
	// policy setting forbids local services.
	errNotAllowed = errors.New("local services are disabled by policy")
	// errNameTaken is returned when a service of the same name is registered.
	errNameTaken = errors.New("the service is already registered")
	// errPortTaken is returned when the port asked for
	// is held by the registration of another service.
	errPortTaken = errors.New("the port is registered for another service")
	// errUnavailable is returned when a valid registration cannot be made now.
	errUnavailable = errors.New("cannot register the service")
	// errNoReservation is returned when a registration to activate has ended.
	errNoReservation = errors.New("no such reservation")
	// errNotSelfAddr is returned when a registration is activated
	// with an address that is not a Tailscale address of this node.
	errNotSelfAddr = errors.New("not a Tailscale address of this device")
)

func init() {
	if !feature.Register(featureName) {
		return
	}
	ipnext.RegisterExtension(featureName, newExtension)
	localapi.Register("local-services/register", serveRegister)
	localapi.Register("local-services/activate", serveActivate)
	localapi.Register("local-services/release", serveRelease)
	localapi.Register("local-services/resolve", serveResolve)
	localapi.Register("local-services/peers", servePeers)
	ipnlocal.RegisterPeerAPIHandler(peerAPIPath, handlePeerAPILocalServices)
}

// extension is an [ipnext.Extension] that keeps the local services
// registered by other programs and features,
// and lets the tailnet peers that may use them reach and find them.
type extension struct {
	logf logger.Logf
	sb   ipnext.SafeBackend
	host ipnext.Host // from Init

	// active is the state read by the packet filter hook
	// and the PeerAPI handler.
	// It is nil when no registration is active.
	active atomic.Pointer[activeServices]

	mu               sync.Mutex
	shutDown         bool
	unregisterPolicy func()                   // or nil
	selfAddrs        []netip.Addr             // this node's Tailscale addresses
	blockIncoming    bool                     // whether the node blocks incoming connections
	registrations    map[string]*Registration // by service name

	// peerCache holds what the peers last answered to [extension.peers],
	// if anything, and peerRounds the round of questions
	// in progress for the node with the given ID.
	peerCache  atomic.Pointer[peerAnswers]
	peerRounds singleflight.Group[tailcfg.StableNodeID, peerRound]
}

// Registration is a local service registered with [extension.Reserve]
// or [extension.ReservePort].
// Its port is reserved for it from then on,
// but peers can only reach and find the service
// between [Registration.Activate] and the end of the registration.
type Registration struct {
	e           *extension
	id          string // random, identifies the registration to its owner
	name        string
	tcp, udp    bool
	description string
	done        chan struct{} // closed when the registration ends

	// port is the port of the service: the one its owner asked for,
	// or else the one assigned to it.
	// It is guarded by e.mu until [extension.reserve] returns,
	// as that tries one port after another when it assigns one,
	// and does not change afterwards.
	port uint16

	// The fields below are guarded by e.mu.

	active bool
	ended  bool
	expiry *time.Timer // ends the registration unless it is active by then
	// addrs are the addresses of this node that the owner listens on,
	// as given to [Registration.Activate].
	// It is nil if the owner listens on all of them.
	addrs []netip.Addr
}

// Port returns the port of the service.
func (r *Registration) Port() uint16 { return r.port }

// Done returns a channel that is closed when the registration ends,
// whether its owner or the extension ended it.
func (r *Registration) Done() <-chan struct{} { return r.done }

// Activate makes the service reachable and discoverable.
// Its owner calls it once it listens on the port of the registration,
// with the Tailscale addresses of this node that it listens on,
// or with none if it listens on all of them.
// A host without IPv6, for one, cannot listen on the IPv6 address.
// Peers are only let through to those addresses,
// for as long as they remain addresses of this node,
// and are told which they are.
// Calling it again replaces the addresses.
//
// It fails if the registration has ended,
// or if an address is not a Tailscale address of this node.
func (r *Registration) Activate(addrs ...netip.Addr) error {
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	if r.ended {
		return errNoReservation
	}
	var listens []netip.Addr
	for _, addr := range addrs {
		if !slices.Contains(r.e.selfAddrs, addr) {
			return fmt.Errorf("%v is %w", addr, errNotSelfAddr)
		}
		if !slices.Contains(listens, addr) {
			listens = append(listens, addr)
		}
	}
	r.addrs = listens
	r.active = true
	r.expiry.Stop()
	r.e.updateActiveLocked()
	return nil
}

// Close ends the registration, if it has not ended yet.
// The name can be registered again as soon as it returns.
func (r *Registration) Close() {
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	r.e.endLocked(r)
}

// expire ends the registration if it was not activated in time.
func (r *Registration) expire() {
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	if !r.active {
		r.e.endLocked(r)
	}
}

// activeService is an active registration, as the packet path sees it.
type activeService struct {
	name        string
	port        uint16
	tcp, udp    bool
	description string
	// addrs are the addresses of this node that the service
	// can be reached on. There is at least one.
	addrs []netip.Addr
}

// localServices returns the service as API entries, one per protocol.
func (s *activeService) localServices() []apitype.LocalService {
	var out []apitype.LocalService
	for _, proto := range []string{"tcp", "udp"} {
		if (proto == "tcp" && s.tcp) || (proto == "udp" && s.udp) {
			out = append(out, apitype.LocalService{
				Name:        s.name,
				Proto:       proto,
				Port:        s.port,
				Addrs:       s.addrs,
				Description: s.description,
			})
		}
	}
	return out
}

// activeServices is an immutable snapshot of the active registrations
// that can be reached on at least one address of this node,
// and of what the packet filter needs to match packets sent to them.
// A new one replaces it whenever something that
// the access decisions depend on may have changed.
type activeServices struct {
	// blockIncoming is whether the node blocks incoming connections,
	// in which case the services are neither reachable nor discoverable.
	blockIncoming bool
	byPort        map[uint16]*activeService
	services      []*activeService // ordered by name
	// decisions caches which sources may connect to which services.
	// It is the only mutable part of the snapshot.
	decisions decisionCache
}

// decisionKey identifies an address of a node and a service.
// The port stands for the service's name,
// as each port of a snapshot belongs to one service.
type decisionKey struct {
	src  netip.Addr
	port uint16
}

// decisionCache is a bounded cache of whether the nodes
// with the given addresses may connect to the services.
// It is read without locking.
// The decisions do not expire: a new snapshot, with an empty cache,
// replaces the one they belong to when they may have changed.
type decisionCache struct {
	m  syncs.AtomicValue[map[decisionKey]bool] // immutable, replaced on writes
	mu sync.Mutex                              // held to replace m
}

func (c *decisionCache) load(k decisionKey) (allow, ok bool) {
	allow, ok = c.m.Load()[k]
	return allow, ok
}

func (c *decisionCache) store(k decisionKey, allow bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.m.Load()
	m := make(map[decisionKey]bool, min(len(old)+1, maxDecisions))
	// Start over when full, rather than tracking what to evict.
	if _, replaces := old[k]; replaces || len(old) < maxDecisions {
		maps.Copy(m, old)
	}
	m[k] = allow
	c.m.Store(m)
}

// newExtension is the [ipnext.NewExtensionFn] for this feature.
func newExtension(logf logger.Logf, sb ipnext.SafeBackend) (ipnext.Extension, error) {
	return &extension{
		logf: logger.WithPrefix(logf, featureName+": "),
		sb:   sb,
	}, nil
}

// Name implements [ipnext.Extension].
func (e *extension) Name() string { return featureName }

// Init implements [ipnext.Extension].
func (e *extension) Init(h ipnext.Host) error {
	e.host = h
	h.Hooks().ProfileStateChange.Add(e.onProfileStateChange)
	h.Hooks().OnSelfChange.Add(e.onSelfChange)
	h.Hooks().OnPeerUpdate.Add(e.invalidateDecisions)
	h.Hooks().OnNetMapToggle.Add(func(*netmap.NetworkMap) { e.invalidateDecisions() })
	// The capabilities granted to peers come with the packet filter.
	h.Hooks().Filter.OnChange.Add(e.invalidateDecisions)
	h.Hooks().Filter.IngressAllowHooks.Add(e.ingressAllow)

	unregister, err := e.sb.Sys().PolicyClientOrDefault().RegisterChangeCallback("", e.onPolicyChange)
	if err != nil {
		return fmt.Errorf("registering policy change callback: %w", err)
	}
	e.mu.Lock()
	e.unregisterPolicy = unregister
	e.blockIncoming = blocksIncoming(h.Profiles().CurrentPrefs())
	e.mu.Unlock()
	e.onSelfChange(h.NodeBackend().Self())
	return nil
}

// Shutdown implements [ipnext.Extension].
func (e *extension) Shutdown() error {
	e.mu.Lock()
	e.shutDown = true
	unregisterPolicy := e.unregisterPolicy
	e.unregisterPolicy = nil
	e.endAllLocked()
	e.mu.Unlock()

	if unregisterPolicy != nil {
		unregisterPolicy()
	}
	return nil
}

// Reserve registers the named service for the given protocols,
// each "tcp" or "udp", and assigns it a port that nobody listens on.
// The caller listens on [Registration.Port] and then calls
// [Registration.Activate], within [reservationTimeout].
//
// While the registration is active, a tailnet peer may connect
// to the port on this node's Tailscale addresses,
// whatever ports the tailnet policy opens,
// if it belongs to the same user as this node and neither is tagged,
// or if the policy grants it the app capability named like the service.
// No peer may if the node blocks incoming connections.
//
// The registration ends when the caller closes it.
// It also ends, and is not restored,
// if it is not activated in time,
// when the node switches to another login profile,
// when policy forbids local services, or when tailscaled shuts down.
//
// Unlike programs that register over LocalAPI,
// the caller may use a name in a Tailscale domain.
func (e *extension) Reserve(name string, protos []string, description string) (*Registration, error) {
	return e.reserve(name, protos, description, 0, true)
}

// ReservePort is like [extension.Reserve], for a service
// that listens on a port of the caller's choosing.
// It fails if another service holds the port.
//
// The port is not probed: the caller is the one that listens on it,
// and normally does by the time it registers the service,
// so that nobody else can.
// If another program listens on the port instead,
// the peers that may use the service reach that program.
func (e *extension) ReservePort(name string, protos []string, description string, port uint16) (*Registration, error) {
	if port == 0 {
		return nil, errors.New("no port; want one from 1 to 65535")
	}
	return e.reserve(name, protos, description, port, true)
}

// reserve registers the named service on the given port,
// or on a port that it assigns if port is zero.
func (e *extension) reserve(name string, protos []string, description string, port uint16, allowTailscaleNames bool) (*Registration, error) {
	if err := validateName(name, allowTailscaleNames); err != nil {
		return nil, err
	}
	if len(protos) == 0 {
		return nil, errors.New("no protocols; want tcp, udp or both")
	}
	r := &Registration{
		e:           e,
		id:          rands.HexString(32),
		name:        name,
		description: description,
		done:        make(chan struct{}),
		port:        port,
	}
	for _, proto := range protos {
		switch proto {
		case "tcp":
			r.tcp = true
		case "udp":
			r.udp = true
		default:
			return nil, fmt.Errorf("invalid protocol %q; want tcp or udp", proto)
		}
	}
	if len(description) > maxDescriptionLen {
		return nil, fmt.Errorf("description is longer than %d bytes", maxDescriptionLen)
	}

	if err := e.add(r); err != nil {
		return nil, err
	}
	if port != 0 {
		return r, nil
	}
	// The ports are probed without e.mu, which the hooks
	// that LocalBackend calls with its mutex held also lock.
	// Until a port is found, r holds its name and the port being probed,
	// so that no other registration is given either.
	for range maxPortAttempts {
		port, err := e.nextPort(r)
		if err != nil {
			return nil, err
		}
		if port == 0 || !probePort(port, r.tcp, r.udp) {
			continue
		}
		// The registration may have been ended meanwhile.
		if err := e.endedErr(r); err != nil {
			return nil, err
		}
		return r, nil
	}
	r.Close()
	return nil, fmt.Errorf("%w: no free port found", errUnavailable)
}

// add registers r if it may be registered,
// and starts the time its owner has to activate it.
// If r has a port, which is then the one its owner asked for,
// no other registration may hold it.
func (e *extension) add(r *Registration) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.unavailableErrLocked(); err != nil {
		return err
	}
	if _, ok := e.registrations[r.name]; ok {
		return errNameTaken
	}
	if r.port != 0 && e.portReservedLocked(r.port) {
		return fmt.Errorf("%w: %d", errPortTaken, r.port)
	}
	if len(e.registrations) >= maxRegistrations {
		return fmt.Errorf("%w: too many local services; the limit is %d", errUnavailable, maxRegistrations)
	}
	r.expiry = time.AfterFunc(reservationTimeout, r.expire)
	mak.Set(&e.registrations, r.name, r)
	return nil
}

// unavailableErrLocked returns the error, if any,
// for which no service can be registered now.
func (e *extension) unavailableErrLocked() error {
	if e.shutDown {
		return fmt.Errorf("%w: tailscaled is shutting down", errUnavailable)
	}
	// Checked with e.mu held so that a concurrent policy change
	// either precedes the check, or ends the new registration.
	if !e.allowedByPolicy() {
		return errNotAllowed
	}
	return nil
}

// endedErr returns the error for [extension.reserve] to fail with
// if r was ended before it got its port,
// as a shutdown, a policy change or a profile switch do.
func (e *extension) endedErr(r *Registration) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.endedErrLocked(r)
}

func (e *extension) endedErrLocked(r *Registration) error {
	if !r.ended {
		return nil
	}
	if err := e.unavailableErrLocked(); err != nil {
		return err
	}
	return fmt.Errorf("%w: tailscaled ended the registration", errUnavailable)
}

// nextPort gives r another random port, for [extension.reserve] to probe,
// and returns it. It returns zero if the port it picked cannot be used,
// such as one that another registration holds.
// It fails if r has ended.
func (e *extension) nextPort(r *Registration) (uint16, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.endedErrLocked(r); err != nil {
		return 0, err
	}
	// Whatever the new port is, r no longer holds the last one.
	r.port = 0
	if port := randomPort(); port != 0 && !e.portReservedLocked(port) {
		r.port = port
	}
	return r.port, nil
}

// portReservedLocked reports whether a registration holds the port,
// be it one that is still probing it.
func (e *extension) portReservedLocked(port uint16) bool {
	for _, r := range e.registrations {
		if r.port == port {
			return true
		}
	}
	return false
}

// portIsFree reports whether nobody listens on the port
// with the given protocols, on any address.
// Another program may still take the port
// before the one it is assigned to listens on it;
// that one then fails to listen, and registers again.
func portIsFree(port uint16, tcp, udp bool) bool {
	// The wildcard address alone does not tell on every platform:
	// Windows lets it be bound while another socket
	// is bound to the port on a specific address.
	hosts := []string{""}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			// Link-local addresses need a zone, and no service listens on them.
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok && !ip.IsLinkLocalUnicast() {
				hosts = append(hosts, ip.Unmap().String())
			}
		}
	}
	for _, host := range hosts {
		addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
		if tcp {
			ln, err := net.Listen("tcp", addr)
			if err == nil {
				ln.Close()
			} else if host == "" || !isAddrNotAvailable(err) {
				return false
			}
		}
		if udp {
			pc, err := net.ListenPacket("udp", addr)
			if err == nil {
				pc.Close()
			} else if host == "" || !isAddrNotAvailable(err) {
				return false
			}
		}
	}
	return true
}

// byID returns the registration with the given ID, if it has not ended.
func (e *extension) byID(id string) (*Registration, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.registrations {
		if r.id == id {
			return r, nil
		}
	}
	return nil, errNoReservation
}

// activate activates the registration with the given ID,
// as [Registration.Activate] does.
func (e *extension) activate(id string, addrs ...netip.Addr) error {
	r, err := e.byID(id)
	if err != nil {
		return err
	}
	return r.Activate(addrs...)
}

// release ends the registration with the given ID,
// as [Registration.Close] does.
// It fails if there is none, such as when it has ended already.
func (e *extension) release(id string) error {
	r, err := e.byID(id)
	if err != nil {
		return err
	}
	r.Close()
	return nil
}

// endLocked ends r, unless it has ended already, and tells its owner.
func (e *extension) endLocked(r *Registration) {
	if r.ended {
		return
	}
	r.ended = true
	r.expiry.Stop()
	close(r.done)
	delete(e.registrations, r.name)
	if r.active {
		e.updateActiveLocked()
	}
}

// endAllLocked ends all registrations and tells their owners.
func (e *extension) endAllLocked() {
	for _, r := range e.registrations {
		r.ended = true
		r.expiry.Stop()
		close(r.done)
	}
	clear(e.registrations)
	e.updateActiveLocked()
}

// updateActiveLocked replaces e.active,
// and with it the cached access decisions.
func (e *extension) updateActiveLocked() {
	a := &activeServices{
		blockIncoming: e.blockIncoming,
		byPort:        make(map[uint16]*activeService),
	}
	for _, r := range e.registrations {
		if !r.active {
			continue
		}
		// The addresses the owner listens on are kept as given,
		// so that one that the node loses for a while, as it does
		// all of them without a network map, counts again afterwards.
		addrs := e.selfAddrs
		if r.addrs != nil {
			addrs = nil
			for _, addr := range r.addrs {
				if slices.Contains(e.selfAddrs, addr) {
					addrs = append(addrs, addr)
				}
			}
		}
		if len(addrs) == 0 {
			continue
		}
		s := &activeService{
			name:        r.name,
			port:        r.port,
			tcp:         r.tcp,
			udp:         r.udp,
			description: r.description,
			addrs:       addrs,
		}
		a.byPort[s.port] = s
		a.services = append(a.services, s)
	}
	if len(a.services) == 0 {
		e.active.Store(nil)
		return
	}
	slices.SortFunc(a.services, func(x, y *activeService) int {
		return strings.Compare(x.name, y.name)
	})
	e.active.Store(a)
}

// invalidateDecisions drops the cached access decisions.
// It is the [ipnext.Hooks.OnPeerUpdate] and [ipnext.FilterHooks.OnChange] hook,
// and is called with LocalBackend.mu held.
func (e *extension) invalidateDecisions() {
	if e.active.Load() == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.updateActiveLocked()
}

func (e *extension) allowedByPolicy() bool {
	allowed, _ := e.sb.Sys().PolicyClientOrDefault().GetBoolean(pkey.AllowLocalServices, true)
	return allowed
}

func (e *extension) onPolicyChange(policyclient.PolicyChange) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.allowedByPolicy() {
		e.endAllLocked()
	}
}

// blocksIncoming reports whether a node with the given prefs
// blocks incoming connections.
func blocksIncoming(prefs ipn.PrefsView) bool {
	return !prefs.Valid() || prefs.ShieldsUp()
}

func (e *extension) onProfileStateChange(_ ipn.LoginProfileView, prefs ipn.PrefsView, sameNode bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.blockIncoming = blocksIncoming(prefs)
	if !sameNode {
		e.peerCache.Store(nil)
		e.endAllLocked()
		return
	}
	e.updateActiveLocked()
}

func (e *extension) onSelfChange(self tailcfg.NodeView) {
	var addrs []netip.Addr
	if self.Valid() {
		for _, pfx := range self.Addresses().All() {
			if pfx.IsSingleIP() {
				addrs = append(addrs, pfx.Addr())
			}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.selfAddrs = addrs
	// Even if the addresses are the same:
	// the decisions depend on the node's user and tags too.
	e.updateActiveLocked()
}

// ingressAllow is the [ipnext.FilterHooks.IngressAllowHooks] hook.
// It accepts packets sent to an active service
// on one of this node's own Tailscale addresses that the service
// listens on, by a peer that may use it,
// unless the node blocks incoming connections.
// It runs on the packet path, for every packet that starts a flow
// that the packet filter does not accept, and must not block.
func (e *extension) ingressAllow(p packet.Parsed) (bool, string) {
	a := e.active.Load()
	// LocalBackend does not give the hooks to the filter it uses
	// when the node blocks incoming connections. Check anyway,
	// as the services must stay closed if that changes.
	if a == nil || a.blockIncoming {
		return false, ""
	}
	s, ok := a.byPort[p.Dst.Port()]
	if !ok {
		return false, ""
	}
	switch p.IPProto {
	case ipproto.TCP:
		ok = s.tcp
	case ipproto.UDP:
		ok = s.udp
	default:
		ok = false
	}
	if !ok {
		return false, ""
	}
	// The node may also receive packets for subnet routes,
	// 4via6 and other destinations that are not its own,
	// and the service need not listen on all of the node's addresses.
	if !slices.Contains(s.addrs, p.Dst.Addr()) {
		return false, ""
	}
	if !e.mayConnect(a, p.Src.Addr(), s) {
		return false, ""
	}
	return true, "local-service"
}

// mayConnect reports whether the sender of packets from src
// may connect to s, a service of a.
// It only locks when a has no decision for the two.
func (e *extension) mayConnect(a *activeServices, src netip.Addr, s *activeService) bool {
	k := decisionKey{src, s.port}
	if allow, ok := a.decisions.load(k); ok {
		return allow
	}
	allow, isNode := e.checkAccess(src, s.name)
	// Only the decisions for the addresses of nodes are kept.
	// There are as many of those as nodes, while the other sources,
	// such as the addresses a peer routes, are too many to remember,
	// and are quick to refuse.
	if isNode {
		// The decision goes to the snapshot loaded before making it,
		// and so is dropped with it if the nodes or the packet filter
		// have changed since.
		a.decisions.store(k, allow)
	}
	return allow
}

// checkAccess reports whether src is an address of a peer
// that may connect to the named service: one signed by Tailnet Lock
// that either belongs to the same user as this node
// or holds the app capability named like the service.
//
// It also reports whether src is an address of a node at all.
//
// It must not lock e.mu, which the hooks that LocalBackend calls
// with its mutex held do, as it is called on the packet path.
// The [ipnext.NodeBackend] methods it calls only lock
// the node backend's own mutex, which is not held across calls to others.
func (e *extension) checkAccess(src netip.Addr, name string) (allow, isNode bool) {
	nb := e.host.NodeBackend()
	// A peer may also send from the routes it advertises.
	// Those are not looked up: such a sender is not known to be the peer itself.
	id, ok := nb.NodeByAddr(src)
	if !ok {
		return false, false
	}
	peer, ok := nb.NodeByID(id)
	if !ok {
		return false, false
	}
	self := nb.Self()
	if !self.Valid() || peer.ID() == self.ID() || peer.UnsignedPeerAPIOnly() {
		return false, true
	}
	if sameUser(self, peer) {
		return true, true
	}
	return nb.PeerCaps(src).HasCapability(tailcfg.PeerCapability(name)), true
}

// sameUser reports whether peer is a node of the user that owns self.
// Tagged nodes belong to no user,
// and a node shared with or by another user is not treated as the user's own.
func sameUser(self, peer tailcfg.NodeView) bool {
	if !self.Valid() || !peer.Valid() || self.User() != peer.User() {
		return false
	}
	if self.IsTagged() || peer.IsTagged() {
		return false
	}
	if self.Sharer() != 0 || peer.Sharer() != 0 {
		return false
	}
	return !peer.Hostinfo().Valid() || !peer.Hostinfo().ShareeNode()
}

// servicesFor returns the active services that the peer
// with the given address may connect to, ordered by name.
// If name is not empty, it only returns the service of that name.
func (e *extension) servicesFor(src netip.Addr, name string) []apitype.LocalService {
	a := e.active.Load()
	if a == nil || a.blockIncoming {
		return nil
	}
	var out []apitype.LocalService
	for _, s := range a.services {
		if (name == "" || s.name == name) && e.mayConnect(a, src, s) {
			out = append(out, s.localServices()...)
		}
	}
	return out
}

// selfService returns the active service of the given name, if any.
func (e *extension) selfService(name string) []apitype.LocalService {
	a := e.active.Load()
	if a == nil {
		return nil
	}
	for _, s := range a.services {
		if s.name == name {
			return s.localServices()
		}
	}
	return nil
}

// tailscaleDomains are the domains whose capability names
// have meanings of their own.
var tailscaleDomains = []string{"tailscale.com", "tailscale.dev"}

// validateName reports whether name can be the name of a service,
// and so of an app capability: {domain}/{path},
// where the domain is at least two DNS labels separated by dots,
// without a trailing dot, the path is one or more DNS labels
// separated by slashes, and all of it is in lower case.
// A name so has one spelling only, and none of the characters
// that mean something to the places it is used in,
// such as the backslash in the name of a registry key.
// Names in the domains of Tailscale are only valid if allowTailscaleNames.
func validateName(name string, allowTailscaleNames bool) error {
	if len(name) > maxNameLen {
		return fmt.Errorf("invalid service name: longer than %d bytes", maxNameLen)
	}
	domain, path, ok := strings.Cut(name, "/")
	if !ok || domain == "" || path == "" {
		return fmt.Errorf("invalid service name %q: want {domain}/{path}", name)
	}
	if strings.Count(domain, ".") == 0 {
		return fmt.Errorf("invalid service name %q: the domain must have at least two labels", name)
	}
	for label := range strings.SplitSeq(domain, ".") {
		if err := validateLabel(label); err != nil {
			return fmt.Errorf("invalid service name %q: %w", name, err)
		}
	}
	for part := range strings.SplitSeq(path, "/") {
		if err := validateLabel(part); err != nil {
			return fmt.Errorf("invalid service name %q: %w", name, err)
		}
	}
	if allowTailscaleNames {
		return nil
	}
	for _, d := range tailscaleDomains {
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return fmt.Errorf("invalid service name %q: the domain %s is reserved", name, d)
		}
	}
	return nil
}

// validateLabel reports whether label is a DNS label in lower case:
// up to 63 letters, digits and hyphens,
// of which the first and the last are not hyphens.
func validateLabel(label string) error {
	if err := dnsname.ValidLabel(label); err != nil {
		return err
	}
	if strings.ContainsFunc(label, func(r rune) bool { return 'A' <= r && r <= 'Z' }) {
		return fmt.Errorf("%q is not in lower case", label)
	}
	return nil
}
