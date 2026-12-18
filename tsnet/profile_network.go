// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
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
// It is experimental, Linux or Android userspace-only, and safe for concurrent use.
// Close it before closing the primary Server; closing the primary backend also
// stops its child runtimes. Explicit Disconnect releases DNS ownership, while
// Close preserves selection for restoration on the next application start.
type ProfileNetwork struct {
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	primary  *Server
	release  func()
	children map[ipn.ProfileID]*profileNetworkChild
	pending  map[ipn.ProfileID]*profileConnect
	config   ipnlocal.ProfileNetworkConfig
	network  atomic.Pointer[Network]
	closed   bool
	dnsStats vpnDNSCounters
	// configure, if set, runs on each secondary backend before it starts.
	configure  func(ipn.LoginProfileView, *ipnlocal.LocalBackend) error
	onboarding map[ipn.ProfileID]*ProfileOnboarding
}
type profileConnect struct {
	cancel  context.CancelFunc
	done    chan struct{}
	child   *profileNetworkChild
	created time.Time
	err     error
}

type profileNetworkChild struct {
	server  *Server
	runtime *ipnlocal.ProfileRuntime
}

// NewProfileNetwork attaches saved profiles by ID. With no secondary IDs it
// restores the saved selection, if any. It waits for attached profiles to run;
// failure closes only newly created runtimes and leaves the primary untouched.
func (s *Server) NewProfileNetwork(ctx context.Context, secondary ...ipn.ProfileID) (*ProfileNetwork, error) {
	return s.newProfileNetwork(ctx, nil, secondary...)
}

func (s *Server) newProfileNetwork(ctx context.Context, configure func(ipn.LoginProfileView, *ipnlocal.LocalBackend) error, secondary ...ipn.ProfileID) (_ *ProfileNetwork, err error) {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		return nil, errors.New("profile networks currently require Linux or Android")
	}
	if s.Tun != nil {
		return nil, errors.New("profile networks require userspace networking")
	}
	if err := s.Start(); err != nil {
		return nil, err
	}
	if err := waitProfileBackend(ctx, s); err != nil {
		return nil, err
	}
	release, err := s.lb.HoldCurrentProfile()
	if err != nil {
		return nil, err
	}
	networkCtx, cancel := context.WithCancel(s.shutdownCtx)
	p := &ProfileNetwork{ctx: networkCtx, cancel: cancel, primary: s, release: release, children: make(map[ipn.ProfileID]*profileNetworkChild), pending: make(map[ipn.ProfileID]*profileConnect), configure: configure, onboarding: make(map[ipn.ProfileID]*ProfileOnboarding)}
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
			p.config = saved
			secondary = slices.Clone(saved.Secondary)
		}
	}
	p.config.Secondary = nil
	for _, id := range secondary {
		if slices.Contains(p.config.Secondary, id) {
			return nil, errors.New("duplicate secondary profile")
		}
		if claims, known := p.config.Claims[id]; s.appProfile && known {
			// Restore known claims immediately. The runtime may still be
			// obtaining a map or need a new login. If it cannot even
			// start, keep a claim-only member until explicit removal.
			child, err := p.startRuntime(id, claims.Created)
			if err == nil {
				p.children[id] = child
			}
		} else {
			// Without prior claims, wait for a map rather than publishing
			// a partial composition with unknown ownership.
			child, err := p.startProfile(ctx, id)
			if err != nil {
				return nil, err
			}
			p.children[id] = child
		}
		p.config.Secondary = append(p.config.Secondary, id)
	}
	if err := p.publish(); err != nil {
		return nil, err
	}
	return p, nil
}
func (p *ProfileNetwork) startProfile(ctx context.Context, id ipn.ProfileID) (*profileNetworkChild, error) {
	ctx, cancel := context.WithCancel(ctx)
	stopCancel := context.AfterFunc(p.ctx, cancel)
	defer cancel()
	defer stopCancel()
	child, err := p.startRuntime(id, time.Time{})
	if err != nil {
		return nil, err
	}
	if err := waitProfileBackend(ctx, child.server); err != nil {
		_ = child.runtime.Close()
		return nil, err
	}
	return child, nil
}

func (p *ProfileNetwork) profileView(id ipn.ProfileID) (ipn.LoginProfileView, error) {
	for _, v := range p.primary.lb.ListProfiles() {
		if v.ID() == id {
			return v, nil
		}
	}
	return ipn.LoginProfileView{}, errors.New("profile not found")
}

// matchesSavedProfile guards against reusing a cached claim for a new login
// allocated the same short profile ID. p.mu is held after publication.
func (p *ProfileNetwork) matchesSavedProfile(v ipn.LoginProfileView) bool {
	created := p.config.Claims[v.ID()].Created
	return created.IsZero() || created.Equal(v.Created())
}

// startRuntime starts a saved profile's backend without waiting for it to run.
func (p *ProfileNetwork) startRuntime(id ipn.ProfileID, created time.Time) (*profileNetworkChild, error) {
	r, err := p.primary.lb.AcquireProfile(id)
	if err != nil {
		return nil, err
	}
	view, err := p.profileView(id)
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	if !created.IsZero() && !created.Equal(view.Created()) {
		_ = r.Close()
		return nil, errors.New("disconnect the unavailable profile before attaching a different login")
	}
	configure := func(lb *ipnlocal.LocalBackend) error {
		if p.primary.appProfile {
			if err := vpnUnsupportedPrefs(lb.Prefs()); err != nil {
				return err
			}
		}
		if p.configure != nil {
			return p.configure(view, lb)
		}
		return nil
	}
	dir, err := p.primary.lb.ProfileMkdirAll(id, "network-runtime")
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	s := &Server{Dir: dir, Store: r, profileRuntime: r, profileVarRoot: p.primary.lb.TailscaleVarRoot(),
		appProfile: p.primary.appProfile, Logf: p.primary.Logf, UserLogf: p.primary.UserLogf, SystemDial: p.primary.SystemDial, configureBackend: configure}
	if s.appProfile && p.primary.Logf != nil {
		// The app shares one diagnostic sink across independent engines. Label
		// children by local ID, never by login name, and keep IDs out of the
		// format string. The app decides which events are safe to retain.
		logf := p.primary.Logf
		s.Logf = func(format string, args ...any) {
			logf("[profile %s] "+format, append([]any{id}, args...)...)
		}
		s.UserLogf = s.Logf
	}
	// Parent shutdown may race attachment. Serialize startup and close so
	// Close never observes a partly initialized Server.
	var startup sync.Mutex
	startup.Lock()
	if err := r.SetCloseFunc(func() error {
		startup.Lock()
		defer startup.Unlock()
		return s.Close()
	}); err != nil {
		startup.Unlock()
		_ = r.Close()
		return nil, err
	}
	err = s.Start()
	startup.Unlock()
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	if s.lb.CurrentProfile().ID() != id {
		_ = r.Close()
		return nil, errors.New("runtime selected a different profile")
	}
	return &profileNetworkChild{s, r}, nil
}

// publish saves the new composition and publishes it together. Unchanged
// runtimes share their ownership cache with readers of the previous snapshot.
func (p *ProfileNetwork) publish() error {
	if p.ctx.Err() != nil {
		return net.ErrClosed
	}
	n := new(Network)
	previous := p.network.Load()
	add := func(id ipn.ProfileID, s *Server) {
		if previous != nil {
			for _, m := range previous.members {
				if m.profileID() == id && m.server == s {
					n.members = append(n.members, m)
					return
				}
			}
		}
		n.members = append(n.members, memberWithClaims(id, s, p.config.Claims[id]))
	}
	add(p.config.Primary, p.primary)
	for _, id := range p.config.Secondary {
		var s *Server
		if child := p.children[id]; child != nil {
			s = child.server
		}
		add(id, s)
	}
	for _, m := range n.members {
		if m.profileID() == p.config.Preferred {
			n.preferred.Store(m)
			break
		}
	}
	if n.preferred.Load() == nil {
		return errors.New("preferred profile is not attached")
	}
	// Snapshot known ownership even if a member stops before the next query.
	n.Overlaps()
	c := p.config
	if p.primary.appProfile {
		c.Claims = n.secondaryClaims()
	} else {
		n.policies()
	}
	if err := p.primary.lb.SaveProfileNetworkConfig(c); err != nil {
		return err
	}
	p.config = c
	p.network.Store(n)
	return nil
}

func (n *Network) secondaryClaims() map[ipn.ProfileID]ipnlocal.ProfileNetworkClaims {
	n.policies()
	if len(n.members) <= 1 {
		return nil
	}
	claims := make(map[ipn.ProfileID]ipnlocal.ProfileNetworkClaims, len(n.members)-1)
	for _, m := range n.members[1:] {
		claims[m.profileID()] = m.claims()
	}
	return claims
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
	if attempt := p.pending[id]; attempt != nil {
		p.mu.Unlock()
		select {
		case <-attempt.done:
			return attempt.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopCancel := context.AfterFunc(p.ctx, cancel)
	defer stopCancel()
	attempt := &profileConnect{cancel: cancel, done: make(chan struct{}), created: p.config.Claims[id].Created}
	p.pending[id] = attempt
	p.mu.Unlock()

	attempt.err = p.connect(ctx, id, attempt)
	p.mu.Lock()
	delete(p.pending, id)
	close(attempt.done)
	p.mu.Unlock()
	return attempt.err
}

func (p *ProfileNetwork) connect(ctx context.Context, id ipn.ProfileID, attempt *profileConnect) (err error) {
	child, err := p.startRuntime(id, attempt.created)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = child.runtime.Close()
		}
	}()
	p.mu.Lock()
	attempt.child = child
	p.mu.Unlock()
	if err := waitProfileBackend(ctx, child.server); err != nil {
		return err
	}
	if child.server.appProfile {
		if err := vpnPrefsError(child.server); err != nil {
			return err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	old := p.config
	p.children[id] = child
	if !slices.Contains(p.config.Secondary, id) {
		p.config.Secondary = append(slices.Clone(p.config.Secondary), id)
	}
	err = p.publish()
	if err != nil {
		p.config = old
		delete(p.children, id)
	}
	return err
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
	child := p.children[id]
	attempt := p.pending[id]
	if child == nil && attempt != nil {
		attempt.cancel()
	}
	if !slices.Contains(p.config.Secondary, id) {
		if attempt != nil {
			p.mu.Unlock()
			<-attempt.done
			p.mu.Lock()
		}
		return nil
	}
	old := p.config
	p.config.Secondary = slices.DeleteFunc(slices.Clone(p.config.Secondary), func(v ipn.ProfileID) bool { return v == id })
	if p.config.Preferred == id {
		p.config.Preferred = p.config.Primary
	}
	if err := p.publish(); err != nil {
		p.config = old
		return err
	}
	delete(p.children, id)
	if child != nil {
		return child.runtime.Close()
	}
	if attempt != nil {
		p.mu.Unlock()
		<-attempt.done
		p.mu.Lock()
	}
	return nil
}

// SetPreferred chooses the attached profile used for conflicting literal IPs.
// It does not change DNS ownership or the primary profile's default DNS.
func (p *ProfileNetwork) SetPreferred(id ipn.ProfileID) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return net.ErrClosed
	}
	n := p.network.Load()
	for _, m := range n.members {
		if m.profileID() != id {
			continue
		}
		c := p.config
		c.Preferred = id
		if err := p.primary.lb.SaveProfileNetworkConfig(c); err != nil {
			return err
		}
		p.config = c
		n.preferred.Store(m)
		return nil
	}
	return errors.New("preferred profile is not attached")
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
		if p.primary.localClient == nil {
			return nil, errors.New("app owns the primary LocalAPI client")
		}
		return p.primary.LocalClient()
	}
	if child := p.children[id]; child != nil {
		return child.server.LocalClient()
	}
	if slices.Contains(p.config.Secondary, id) {
		return nil, errors.New("selected profile is unavailable")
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
	return p.dial(ctx, network, address, nil)
}

func (p *ProfileNetwork) dial(ctx context.Context, network, address string, selected func(*networkMember)) (net.Conn, error) {
	n, err := p.source()
	if err != nil {
		return nil, err
	}
	if p.primary.appProfile {
		if err := p.validateVPN(); err != nil {
			return nil, err
		}
	}
	c, err := n.dial(ctx, network, address, selected)
	if err == nil && (p.ctx.Err() != nil || n != p.network.Load()) {
		c.Close()
		return nil, errCompositionChanged
	}
	return c, err
}

// LookupIP resolves using the attached profiles' DNS ownership.
func (p *ProfileNetwork) LookupIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	n, err := p.source()
	if err != nil {
		return nil, err
	}
	_, ips, err := n.lookupIP(ctx, network, host)
	if err == nil && (p.ctx.Err() != nil || n != p.network.Load()) {
		err = errCompositionChanged
	}
	if err != nil {
		return nil, err
	}
	return ips, nil
}

// QueryDNS queries the DNS resolver of the owning attached profile.
func (p *ProfileNetwork) QueryDNS(ctx context.Context, name string, qtype dnsmessage.Type) ([]byte, error) {
	n, err := p.source()
	if err != nil {
		return nil, err
	}
	bs, err := n.QueryDNS(ctx, name, qtype)
	if err == nil && (p.ctx.Err() != nil || n != p.network.Load()) {
		return nil, errCompositionChanged
	}
	return bs, err
}

var errCompositionChanged = errors.New("tailnet composition changed during query")

// Close stops secondaries and releases the primary identity hold. It keeps the
// saved selection, allowing NewProfileNetwork to restore it after a restart.
func (p *ProfileNetwork) Close() error {
	p.cancel()
	p.mu.Lock()
	logins := make([]*ProfileOnboarding, 0, len(p.onboarding))
	for _, o := range p.onboarding {
		logins = append(logins, o)
	}
	pending := make([]*profileConnect, 0, len(p.pending))
	for _, attempt := range p.pending {
		pending = append(pending, attempt)
	}
	p.mu.Unlock()
	for _, attempt := range pending {
		<-attempt.done
	}
	// Canceled logins remove their unauthenticated profiles before release.
	for _, o := range logins {
		<-o.done
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	var errs []error
	for _, child := range p.children {
		errs = append(errs, child.runtime.Close())
	}
	p.release()
	return errors.Join(errs...)
}

// ProfileNetworkStatus exposes profile state and potential address conflicts.
// It deliberately excludes preferences, private keys and authentication inputs.
type ProfileNetworkStatus struct {
	Primary   ipn.ProfileID          `json:"primary"`
	Preferred ipn.ProfileID          `json:"preferred"`
	Profiles  []ProfileNetworkMember `json:"profiles"`
	Overlaps  []NetworkOverlap       `json:"overlaps"`
}

// ProfileNetworkMember contains public profile metadata and its runtime state.
type ProfileNetworkMember struct {
	Profile ipn.LoginProfile `json:"profile"`
	State   ipn.State        `json:"state"`
	// Addresses are this identity's own Tailscale addresses.
	Addresses      []netip.Addr `json:"addresses,omitempty"`
	MagicDNSSuffix string       `json:"magicDNSSuffix,omitempty"`
	Tailnet        string       `json:"tailnet,omitempty"`
	// Error describes why an attached app profile is quarantined.
	Error string `json:"error,omitempty"`
}

func profileMember(lb *ipnlocal.LocalBackend) ProfileNetworkMember {
	// Account metadata must not wait for WireGuard/magicsock status, which can
	// stall an Android screen during a handover. The control map owns these fields.
	m := ProfileNetworkMember{Profile: *lb.CurrentProfile().AsStruct(), State: lb.State()}
	if nm := lb.NetMapNoPeers(); nm != nil {
		m.MagicDNSSuffix, m.Tailnet = nm.MagicDNSSuffix(), nm.Domain
		for _, addr := range nm.GetAddresses().All() {
			if addr.IsSingleIP() {
				m.Addresses = append(m.Addresses, addr.Addr())
			}
		}
	}
	return m
}

// Status returns attached profiles, preference, and potential address overlaps.
func (p *ProfileNetwork) Status() (ProfileNetworkStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return ProfileNetworkStatus{}, net.ErrClosed
	}
	n := p.network.Load()
	s := ProfileNetworkStatus{Primary: p.config.Primary, Preferred: p.config.Preferred, Overlaps: n.Overlaps()}
	s.Profiles = append(s.Profiles, profileMember(p.primary.lb))
	for _, id := range p.config.Secondary {
		if p.children[id] == nil {
			lp := ipn.LoginProfile{ID: id}
			if v, err := p.profileView(id); err == nil && p.matchesSavedProfile(v) {
				lp = *v.AsStruct()
			}
			s.Profiles = append(s.Profiles, ProfileNetworkMember{Profile: lp, Error: "saved profile unavailable; reconnect or disconnect it"})
			continue
		}
		child := p.children[id].server
		member := profileMember(child.lb)
		if child.appProfile {
			switch {
			case member.State == ipn.NeedsLogin:
				member.Error = "saved profile requires sign-in"
			case member.State == ipn.NeedsMachineAuth:
				member.Error = "saved profile requires machine approval"
			default:
				if err := vpnPrefsError(child); err != nil {
					member.Error = err.Error()
				}
			}
		}
		s.Profiles = append(s.Profiles, member)
	}
	if p.primary.appProfile {
		c := p.config
		c.Claims = n.secondaryClaims()
		if !reflect.DeepEqual(c.Claims, p.config.Claims) {
			if err := p.primary.lb.SaveProfileNetworkConfig(c); err != nil {
				return s, err
			}
			p.config = c
		}
	}
	return s, nil
}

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
			if *n.State == ipn.NeedsLogin && s.appProfile && s.profileRuntime != nil {
				result = errors.New("saved profile requires sign-in")
				return false
			}
			if *n.State == ipn.NeedsMachineAuth {
				result = errors.New("profile requires machine approval")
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
