// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
)

// ProfileNetwork connects saved profiles concurrently, without switching the
// primary server's profile. Credentials stay in its original StateStore.
// It is experimental, Linux/userspace-only, and safe for concurrent use.
// Close it before closing the primary Server; closing the primary backend also
// stops its child runtimes. Explicit Disconnect releases DNS ownership, while
// Close preserves selection for restoration on the next application start.
type ProfileNetwork struct {
	ctx            context.Context
	cancel         context.CancelFunc
	mu             sync.Mutex
	primary        *Server
	release        func()
	children       map[ipn.ProfileID]*profileNetworkChild
	config         ipnlocal.ProfileNetworkConfig
	network        atomic.Pointer[Network]
	closed         bool
	connectWorkers sync.WaitGroup
	starting       map[ipn.ProfileID]*profileConnect
	pending        map[ipn.ProfileID]bool
	closeOnce      sync.Once
	closeErr       error
	restoreErrors  map[ipn.ProfileID]string
}
type profileConnect struct {
	cancel context.CancelFunc
	done   chan struct{} // closed only after stale runtime cleanup releases its lease
}
type profileNetworkChild struct {
	server  *Server
	runtime *ipnlocal.ProfileRuntime
}

// NewProfileNetwork attaches saved profiles by ID. With no secondary IDs it
// restores the saved selection, if any. It waits for attached profiles to run;
// failure closes only newly created runtimes and leaves the primary untouched.
func (s *Server) NewProfileNetwork(ctx context.Context, secondary ...ipn.ProfileID) (*ProfileNetwork, error) {
	return s.newProfileNetwork(ctx, false, secondary...)
}

func (s *Server) newProfileNetwork(ctx context.Context, partial bool, secondary ...ipn.ProfileID) (_ *ProfileNetwork, err error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("profile networks currently require Linux")
	}
	if s.Tun != nil && !s.hostMode {
		return nil, errors.New("profile networks require userspace networking")
	}
	if err := s.Start(); err != nil {
		return nil, err
	}
	if !partial {
		if err := waitProfileBackend(ctx, s); err != nil {
			return nil, err
		}
	}
	release, err := s.lb.HoldCurrentProfile()
	if err != nil {
		return nil, err
	}
	networkCtx, cancel := context.WithCancel(s.shutdownCtx)
	p := &ProfileNetwork{ctx: networkCtx, cancel: cancel, primary: s, release: release, children: make(map[ipn.ProfileID]*profileNetworkChild)}
	defer func() {
		if err != nil {
			_ = p.Close()
		}
	}()
	id := s.lb.CurrentProfile().ID()
	p.config = ipnlocal.ProfileNetworkConfig{Primary: id, Preferred: id}
	if len(secondary) == 0 {
		saved, err := s.lb.ProfileNetworkConfig()
		if err != nil {
			return nil, err
		}
		if saved.Primary != "" {
			if saved.Primary != id {
				return nil, errors.New("saved network belongs to another primary profile")
			}
			p.config = saved
			secondary = slices.Clone(saved.Secondary)
		}
	}
	p.config.Secondary = nil
	if partial {
		p.pending = map[ipn.ProfileID]bool{}
		p.restoreErrors = map[ipn.ProfileID]string{}
		for _, id := range secondary {
			p.pending[id] = true
		}
		if err := p.rebuild(); err != nil {
			return nil, err
		}
		if err := p.saveConfig(); err != nil {
			return nil, err
		}
		return p, nil
	}
	for _, id := range secondary {
		if _, ok := p.children[id]; ok {
			return nil, errors.New("duplicate secondary profile")
		}
		child, err := p.startProfile(ctx, id, p.config.Claims[id].Created)
		if err != nil {
			return nil, err
		}
		p.children[id] = child
		p.config.Secondary = append(p.config.Secondary, id)
	}
	if err := p.rebuild(); err != nil {
		return nil, err
	}
	if err := p.persistClaims(); err != nil {
		return nil, err
	}
	if err := p.saveConfig(); err != nil {
		return nil, err
	}
	return p, nil
}
func (p *ProfileNetwork) startProfile(ctx context.Context, id ipn.ProfileID, created time.Time) (*profileNetworkChild, error) {
	ctx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(p.ctx, cancel)
	defer cancel()
	defer stopCancel()
	r, err := p.primary.lb.AcquireProfile(id)
	if err != nil {
		return nil, err
	}
	if !created.IsZero() {
		matched := false
		for _, profile := range p.primary.lb.ListProfiles() {
			if profile.ID() == id {
				matched = created.Equal(profile.Created())
				break
			}
		}
		if !matched {
			_ = r.Close()
			return nil, errProfileIdentityChanged
		}
	}
	dir, err := p.primary.lb.ProfileMkdirAll(id, "network-runtime")
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	s := &Server{Dir: dir, Store: r, profileRuntime: r, profileVarRoot: p.primary.lb.TailscaleVarRoot(),
		Logf: p.primary.Logf, UserLogf: p.primary.UserLogf, SystemDial: p.primary.SystemDial}
	if p.primary.hostMode {
		s.hostMode = true
		s.hostOverlay = p.primary.hostOverlay
		s.systemResolver = p.primary.systemResolver
		s.hostPacketGuard = p.primary.hostPacketGuard
		s.Tun, err = p.primary.hostTunFactory(id)
		if err != nil {
			_ = r.Close()
			return nil, err
		}
	}
	// Parent shutdown may race attachment. Serialize startup and close so
	// Close never observes a partly initialized Server.
	var startup sync.Mutex
	startup.Lock()
	if err := r.SetCloseFunc(func() error {
		startup.Lock()
		defer startup.Unlock()
		if s.hostMode && s.Tun != nil {
			defer s.Tun.Close()
		}
		return s.Close()
	}); err != nil {
		startup.Unlock()
		if s.hostMode && s.Tun != nil {
			_ = s.Tun.Close()
		}
		_ = r.Close()
		return nil, err
	}
	err = s.Start()
	startup.Unlock()
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	if !s.hostMode || s.lb.ExperimentalHostNetworkError() == nil {
		if err := waitProfileBackend(ctx, s); err != nil {
			_ = r.Close()
			return nil, err
		}
	}
	if s.lb.CurrentProfile().ID() != id {
		_ = r.Close()
		return nil, errors.New("runtime selected a different profile")
	}
	return &profileNetworkChild{s, r}, nil
}
func (p *ProfileNetwork) rebuild() error {
	var servers []*Server
	for _, id := range p.config.Secondary {
		servers = append(servers, p.children[id].server)
	}
	previous := p.network.Load()
	n, err := newNetwork(previous, p.primary, servers...)
	if err != nil {
		return err
	}
	if previous == nil {
		claim, known := p.config.Claims[p.config.Primary]
		n.members[0].restoreClaim(claim, known)
	}
	preferred := p.primary
	if p.config.Preferred != p.config.Primary {
		child := p.children[p.config.Preferred]
		if child == nil {
			if !p.pending[p.config.Preferred] {
				return errors.New("preferred profile is not attached")
			}
		} else {
			preferred = child.server
		}
	}
	if err := n.SetPreferredServer(preferred); err != nil {
		return err
	}
	for id := range p.pending {
		claim, ok := p.config.Claims[id]
		if !ok {
			// An older catalog has no safe inventory of accepted subnets. Fail
			// closed until authentication discovers it, rather than guess ownership.
			claim.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		}
		if !claim.DNSKnown && claim.Magic == "" {
			// Legacy claims mixed native MagicDNS and arbitrary routes. Only the
			// authenticated catalog suffix supplies the missing provenance.
			for _, profile := range p.primary.lb.ListProfiles() {
				if profile.ID() != id || !claim.Created.IsZero() && !claim.Created.Equal(profile.Created()) {
					continue
				}
				for _, domain := range claim.Domains {
					if strings.EqualFold(strings.TrimSuffix(domain, "."), strings.TrimSuffix(profile.NetworkProfile().MagicDNSName, ".")) {
						claim.Magic = domain
					}
				}
			}
		}
		n.pending = append(n.pending, networkPendingClaim{id: id, claim: claim, unknown: !ok})
	}
	n.isCurrent = func() bool { return p.ctx.Err() == nil && p.network.Load() == n }
	p.network.Store(n)
	return nil
}

// Connect starts one saved profile. It does not reconnect other profiles.
func (p *ProfileNetwork) Connect(ctx context.Context, id ipn.ProfileID) error {
	p.mu.Lock()
	if p.closed || p.ctx.Err() != nil {
		p.mu.Unlock()
		return net.ErrClosed
	}
	if id == p.config.Primary || p.children[id] != nil {
		p.mu.Unlock()
		return nil
	}
	if p.starting[id] != nil {
		p.mu.Unlock()
		return errors.New("profile is already connecting")
	}
	if p.starting == nil {
		p.starting = map[ipn.ProfileID]*profileConnect{}
	}
	ctx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(p.ctx, cancel)
	attempt := &profileConnect{cancel: cancel, done: make(chan struct{})}
	p.starting[id] = attempt
	p.connectWorkers.Add(1)
	created := p.config.Claims[id].Created
	p.mu.Unlock()
	defer func() {
		stopCancel()
		cancel()
		p.mu.Lock()
		delete(p.starting, id)
		close(attempt.done)
		p.mu.Unlock()
		p.connectWorkers.Done()
	}()
	return p.connect(ctx, id, created)
}

func (p *ProfileNetwork) connect(ctx context.Context, id ipn.ProfileID, created time.Time) (err error) {
	// Control can take seconds to respond. Do not hold the membership lock
	// while authenticating, or delay another healthy secondary's restoration.
	child, err := p.startProfile(ctx, id, created)
	if err != nil {
		return err
	}
	attached := false
	defer func() {
		if !attached {
			_ = child.runtime.Close()
		}
	}()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	old := p.config
	wasPending := p.pending[id]
	delete(p.pending, id)
	delete(p.restoreErrors, id)
	p.children[id] = child
	p.config.Secondary = append(slices.Clone(p.config.Secondary), id)
	if snapshot := child.server.lb.NetworkSnapshotReader()(); snapshot != nil && snapshot.NetMap != nil {
		p.config.Claims = maps.Clone(p.config.Claims)
		if p.config.Claims == nil {
			p.config.Claims = map[ipn.ProfileID]ipnlocal.ProfileNetworkClaim{}
		}
		p.config.Claims[id] = profileClaim(snapshot, networkPolicyFromNetmap(snapshot.NetMap), child.server.lb.CurrentProfile())
	}
	if err = p.saveConfig(); err != nil {
		p.config = old
		delete(p.children, id)
		if wasPending {
			p.pending[id] = true
		}
		return err
	}
	attached = true
	return p.rebuild()
}

// Disconnect stops only the selected secondary, releases its state reservation,
// and removes its DNS ownership. Its saved login and preferences remain.
func (p *ProfileNetwork) Disconnect(id ipn.ProfileID) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return net.ErrClosed
	}
	if id == p.config.Primary {
		return errors.New("close the network before disconnecting its primary")
	}
	if attempt := p.starting[id]; attempt != nil {
		attempt.cancel()
		defer func() {
			p.mu.Unlock()
			<-attempt.done
			p.mu.Lock()
		}()
	}

	child := p.children[id]
	if child == nil {
		if !p.pending[id] {
			return nil
		}
		old, oldError := p.config, p.restoreErrors[id]
		p.config.Claims = maps.Clone(p.config.Claims)
		delete(p.config.Claims, id)
		delete(p.pending, id)
		delete(p.restoreErrors, id)
		if p.config.Preferred == id {
			p.config.Preferred = p.config.Primary
		}
		if err := p.saveConfig(); err != nil {
			p.pending[id] = true
			p.config = old
			if oldError != "" {
				p.restoreErrors[id] = oldError
			}
			return err
		}
		return p.rebuild()
	}
	old := p.config
	p.config.Claims = maps.Clone(p.config.Claims)
	delete(p.config.Claims, id)
	p.config.Secondary = slices.DeleteFunc(slices.Clone(p.config.Secondary), func(v ipn.ProfileID) bool { return v == id })
	if p.config.Preferred == id {
		p.config.Preferred = p.config.Primary
	}
	if err := p.saveConfig(); err != nil {
		p.config = old
		return err
	}
	delete(p.children, id)
	err := p.rebuild()
	stopErr := child.runtime.Close()
	return errors.Join(err, stopErr)
}

// SetPreferred chooses the attached profile used for conflicting literal IPs.
// It does not change DNS ownership or the primary profile's default DNS.
func (p *ProfileNetwork) SetPreferred(id ipn.ProfileID) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return net.ErrClosed
	}
	s := p.primary
	if id != p.config.Primary {
		child := p.children[id]
		if child == nil {
			return errors.New("preferred profile is not attached")
		}
		s = child.server
	}
	c := p.config
	c.Preferred = id
	oldConfig := p.config
	p.config = c
	if err := p.saveConfig(); err != nil {
		p.config = oldConfig
		return err
	}
	p.config = c
	return p.network.Load().SetPreferredServer(s)
}

// ProfileClient returns the LocalAPI client scoped to an attached profile.
// Profile switching, deletion, logout and auth reset are blocked while attached.
func (p *ProfileNetwork) ProfileClient(id ipn.ProfileID) (*local.Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if id == p.config.Primary {
		return p.primary.LocalClient()
	}
	if child := p.children[id]; child != nil {
		return child.server.LocalClient()
	}
	return nil, errors.New("profile is not attached")
}
func (p *ProfileNetwork) source() (*Network, error) {
	// A slow secondary attachment must not block primary DNS or new dials.
	if p.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	return p.network.Load(), nil
}

// Dial connects through the attached profile network.
func (p *ProfileNetwork) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	n, err := p.source()
	if err != nil {
		return nil, err
	}
	return n.Dial(ctx, network, address)
}

// LookupIP resolves using the attached profiles' DNS ownership.
func (p *ProfileNetwork) LookupIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	n, err := p.source()
	if err != nil {
		return nil, err
	}
	return n.LookupIP(ctx, network, host)
}

// QueryDNS queries the DNS resolver of the owning attached profile.
func (p *ProfileNetwork) QueryDNS(ctx context.Context, name string, qtype dnsmessage.Type) ([]byte, error) {
	n, err := p.source()
	if err != nil {
		return nil, err
	}
	return n.QueryDNS(ctx, name, qtype)
}

// Close stops secondaries and releases the primary identity hold. It keeps the
// saved selection, allowing NewProfileNetwork to restore it after a restart.
func (p *ProfileNetwork) Close() error {
	p.closeOnce.Do(func() {
		p.cancel()
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		p.connectWorkers.Wait()
		var errs []error
		for _, child := range p.children {
			errs = append(errs, child.runtime.Close())
		}
		p.release()
		p.closeErr = errors.Join(errs...)
	})
	return p.closeErr
}

// ProfileNetworkStatus exposes profile state and potential address conflicts.
// It deliberately excludes preferences, private keys and authentication inputs.
type ProfileNetworkStatus struct {
	Primary               ipn.ProfileID                        `json:"primary"`
	Preferred             ipn.ProfileID                        `json:"preferred"`
	Profiles              []ProfileNetworkMember               `json:"profiles"`
	LocalAddressConflicts []ProfileNetworkLocalAddressConflict `json:"localAddressConflicts,omitempty"`
	HostError             string                               `json:"hostError,omitempty"`
	HostErrors            map[ipn.ProfileID]string             `json:"hostErrors,omitempty"`
	RestoreErrors         map[ipn.ProfileID]string             `json:"restoreErrors,omitempty"`
	Overlaps              []NetworkOverlap                     `json:"overlaps"`
}

// ProfileNetworkLocalAddressConflict describes a host-mode route claim that
// intersects an address assigned to a profile on this host. LocalProfiles keep
// local delivery regardless of RouteProfile's coordinated routing preference.
type ProfileNetworkLocalAddressConflict struct {
	Address         netip.Addr      `json:"address"`
	LocalProfiles   []ipn.ProfileID `json:"localProfiles,omitempty"`
	LocalInterfaces []string        `json:"localInterfaces"`
	RouteProfile    ipn.ProfileID   `json:"routeProfile"`
}

// ProfileNetworkMember contains public profile metadata and its runtime state.
type ProfileNetworkMember struct {
	Profile ipn.LoginProfile `json:"profile"`
	State   ipn.State        `json:"state"`
}

// Status returns attached profiles, preference, and potential address overlaps.
func (p *ProfileNetwork) Status() (ProfileNetworkStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return ProfileNetworkStatus{}, net.ErrClosed
	}
	s := ProfileNetworkStatus{Primary: p.config.Primary, Preferred: p.config.Preferred, Overlaps: p.network.Load().Overlaps()}
	s.Profiles = append(s.Profiles, ProfileNetworkMember{*p.primary.lb.CurrentProfile().AsStruct(), p.primary.lb.State()})
	for _, id := range p.config.Secondary {
		child := p.children[id]
		s.Profiles = append(s.Profiles, ProfileNetworkMember{*child.server.lb.CurrentProfile().AsStruct(), child.server.lb.State()})
	}
	pending := make([]ipn.ProfileID, 0, len(p.pending))
	for id := range p.pending {
		pending = append(pending, id)
	}
	slices.Sort(pending)
	profiles := p.primary.lb.ListProfiles()
	for _, id := range pending {
		metadata := ipn.LoginProfile{ID: id}
		for _, profile := range profiles {
			if profile.ID() == id && (p.config.Claims[id].Created.IsZero() || p.config.Claims[id].Created.Equal(profile.Created())) {
				metadata = *profile.AsStruct()
				break
			}
		}
		s.Profiles = append(s.Profiles, ProfileNetworkMember{Profile: metadata, State: ipn.Starting})
	}
	s.RestoreErrors = maps.Clone(p.restoreErrors)
	return s, nil
}

// saveConfig preserves pending selections while healthy runtimes come online.
func (p *ProfileNetwork) saveConfig() error {
	c := p.config
	c.Secondary = slices.Clone(c.Secondary)
	for id := range p.pending {
		c.Secondary = append(c.Secondary, id)
	}
	return p.primary.lb.SaveProfileNetworkConfig(c)
}

// persistClaims refreshes restart guards only when public ownership changes.
func (p *ProfileNetwork) persistClaims() error {
	n := p.network.Load()
	snapshots := make([]*ipnlocal.NetworkSnapshot, len(n.members))
	for i, m := range n.members {
		snapshots[i] = m.snapshot()
	}
	return p.persistSnapshotClaims(n, snapshots)
}

func (p *ProfileNetwork) persistSnapshotClaims(n *Network, snapshots []*ipnlocal.NetworkSnapshot) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.network.Load() != n {
		return errCompositionChanged
	}
	claims := maps.Clone(p.config.Claims)
	if claims == nil {
		claims = map[ipn.ProfileID]ipnlocal.ProfileNetworkClaim{}
	}
	changed := false
	for i, m := range n.members {
		snapshot := snapshots[i]
		if snapshot == nil || snapshot.NetMap == nil {
			continue
		}
		m.mu.Lock()
		m.updatePolicy(snapshot)
		policy := m.policy
		m.mu.Unlock()
		profile := m.server.lb.CurrentProfile()
		id := profile.ID()
		claim := profileClaim(snapshot, policy, profile)
		previous := claims[id]
		if !profileClaimsEqual(previous, claim) {
			changed = true
			claims[id] = claim
		}
	}
	if !changed {
		return nil
	}
	old := p.config.Claims
	p.config.Claims = claims
	if err := p.saveConfig(); err != nil {
		p.config.Claims = old
		return err
	}
	return nil
}

func profileClaimsEqual(a, b ipnlocal.ProfileNetworkClaim) bool {
	return a.Created.Equal(b.Created) && a.Magic == b.Magic &&
		a.DefaultDNS == b.DefaultDNS && a.DNSKnown == b.DNSKnown &&
		slices.Equal(a.Routes, b.Routes) && slices.Equal(a.Domains, b.Domains) &&
		slices.Equal(a.Hosts, b.Hosts) && slices.Equal(a.Search, b.Search)
}

func profileClaim(snapshot *ipnlocal.NetworkSnapshot, policy networkPolicy, profile ipn.LoginProfileView) ipnlocal.ProfileNetworkClaim {
	if !snapshot.DNSAccepted {
		policy = networkPolicy{}
	}
	claim := ipnlocal.ProfileNetworkClaim{Created: profile.Created(), Routes: snapshot.Routes, Magic: string(policy.magic), DefaultDNS: policy.defaultRoute, DNSKnown: true}
	for _, domain := range policy.routes {
		claim.Domains = append(claim.Domains, domain.WithTrailingDot())
	}
	for _, host := range policy.hosts {
		claim.Hosts = append(claim.Hosts, host.WithTrailingDot())
	}
	for _, domain := range policy.search {
		claim.Search = append(claim.Search, domain.WithTrailingDot())
	}
	slices.Sort(claim.Domains)
	slices.Sort(claim.Hosts)
	return claim
}

var (
	errProfileIdentityChanged = errors.New("disconnect the unavailable profile before attaching a different login")
	errProfileNeedsReauth     = errors.New("profile requires reauthentication")
	errProfileNeedsApproval   = errors.New("profile requires machine approval")
)

// A saved backend starts in NoState before processing its initial control map.
// Wait on its native state notifications without Up's serve-config reset.
func waitProfileBackend(ctx context.Context, s *Server) error {
	ctx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(s.shutdownCtx, cancel)
	defer cancel()
	defer stopCancel()
	var ready bool
	var result error
	s.lb.WatchNotifications(ctx, ipn.NotifyInitialState, nil, func(n *ipn.Notify) bool {
		if n.ErrMessage != nil {
			result = errors.New(*n.ErrMessage)
			return false
		}
		if n.State != nil {
			if *n.State == ipn.Running {
				ready = true
				return false
			}
			if *n.State == ipn.NeedsLogin {
				result = errProfileNeedsReauth
				return false
			}
			if *n.State == ipn.NeedsMachineAuth {
				result = errProfileNeedsApproval
				return false
			}
		}
		return true
	})
	if ready {
		return nil
	}
	if result != nil {
		return result
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.New("profile backend stopped before becoming ready")
}
