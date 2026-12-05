// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"tailscale.com/ipn"
)

// ProfileOnboardingPhase describes an interactive secondary login.
type ProfileOnboardingPhase string

const (
	OnboardingStarting      ProfileOnboardingPhase = "starting"
	OnboardingNeedsLogin    ProfileOnboardingPhase = "needs-login"
	OnboardingNeedsApproval ProfileOnboardingPhase = "needs-approval"
	OnboardingAttached      ProfileOnboardingPhase = "attached"
	OnboardingFailed        ProfileOnboardingPhase = "failed"
	OnboardingCanceled      ProfileOnboardingPhase = "canceled"
)

// ProfileOnboardingState is a snapshot of an interactive login. AuthURL is a
// one-time login link for the user's browser; do not log it.
type ProfileOnboardingState struct {
	Phase   ProfileOnboardingPhase `json:"phase"`
	Profile ipn.ProfileID          `json:"profile"`
	AuthURL string                 `json:"authURL,omitempty"`
	Error   string                 `json:"error,omitempty"`
}

// ProfileOnboarding logs a new account into its own runtime while the primary
// keeps running with its profile, node and default DNS. On success the profile
// is saved and attached as a secondary. It never shares the primary's node key
// or switches the primary's selected profile.
type ProfileOnboarding struct {
	p      *ProfileNetwork
	cancel context.CancelCauseFunc
	done   chan struct{}
	mu     sync.Mutex
	state  ProfileOnboardingState
}

// errDuplicateAccount means a login matched an already saved account.
var errDuplicateAccount = errors.New("this account is already saved")

// errOnboardingCanceled is the cause when the user abandons a login.
var errOnboardingCanceled = errors.New("login canceled")
var errOnboardingTimedOut = errors.New("login timed out")

// OnboardingTimeout bounds how long an unfinished login keeps its runtime.
const OnboardingTimeout = 15 * time.Minute

// BeginLogin creates a new saved profile using controlURL (the primary's
// control server if empty) and starts its interactive login. The returned
// onboarding reports the browser URL; the profile attaches once it runs.
// Abandoned or failed logins remove the unauthenticated profile.
func (p *ProfileNetwork) BeginLogin(controlURL string) (*ProfileOnboarding, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	id, err := p.primary.lb.CreateRuntimeProfile(controlURL)
	if err != nil {
		return nil, err
	}
	child, err := p.startRuntime(id, time.Time{})
	if err != nil {
		_ = p.primary.lb.DeleteProfile(id)
		return nil, err
	}
	ctx, cancel := context.WithCancelCause(p.ctx)
	ctx, stopTimeout := context.WithTimeoutCause(ctx, OnboardingTimeout, errOnboardingTimedOut)
	o := &ProfileOnboarding{p: p, cancel: cancel, done: make(chan struct{}), state: ProfileOnboardingState{Phase: OnboardingStarting, Profile: id}}
	p.onboarding[id] = o
	go func() {
		defer stopTimeout()
		o.run(ctx, child)
	}()
	return o, nil
}

// Onboarding returns in-progress and recently finished logins.
func (p *ProfileNetwork) Onboarding() []ProfileOnboardingState {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []ProfileOnboardingState
	for _, o := range p.onboarding {
		out = append(out, o.State())
	}
	slices.SortFunc(out, func(a, b ProfileOnboardingState) int { return compareString(string(a.Profile), string(b.Profile)) })
	return out
}

// OnboardingFor returns the login for a profile created by BeginLogin.
func (p *ProfileNetwork) OnboardingFor(id ipn.ProfileID) *ProfileOnboarding {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.onboarding[id]
}

// DismissOnboarding forgets a finished login's state.
func (p *ProfileNetwork) DismissOnboarding(id ipn.ProfileID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if o := p.onboarding[id]; o != nil {
		select {
		case <-o.done:
			delete(p.onboarding, id)
		default:
		}
	}
}

func compareString(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// State returns a snapshot.
func (o *ProfileOnboarding) State() ProfileOnboardingState {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.state
}

// Done is closed once the login attached, failed or was canceled.
func (o *ProfileOnboarding) Done() <-chan struct{} { return o.done }

// Cancel abandons an unfinished login and removes its unauthenticated profile.
// It has no effect after the profile attached; use Disconnect then.
func (o *ProfileOnboarding) Cancel() {
	o.cancel(errOnboardingCanceled)
	<-o.done
}

func (o *ProfileOnboarding) set(f func(*ProfileOnboardingState)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	f(&o.state)
}

func (o *ProfileOnboarding) run(ctx context.Context, child *profileNetworkChild) {
	defer close(o.done)
	id := o.state.Profile
	err := o.login(ctx, child)
	remove := true
	if err == nil {
		err = o.p.attachOnboarded(ctx, id, child)
		if err == nil {
			o.set(func(s *ProfileOnboardingState) { s.Phase, s.AuthURL = OnboardingAttached, "" })
			return
		}
		// A completed login stays saved if the network closed meanwhile; only
		// a duplicate of an existing account is removed.
		remove = errors.Is(err, errDuplicateAccount) || errors.Is(err, errOnboardingCanceled) || errors.Is(err, errOnboardingTimedOut)
	}
	if remove {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cleanupErr := child.server.lb.DiscardTemporaryProfile(cleanupCtx)
		cancel()
		if cleanupErr != nil {
			remove = false
			err = errors.Join(err, errors.New("temporary node expiry failed; profile retained for cleanup"))
		}
	}
	err = errors.Join(err, child.runtime.Close())
	if remove {
		err = errors.Join(err, o.p.primary.lb.DeleteProfile(id))
	}
	phase := OnboardingFailed
	if errors.Is(err, errOnboardingCanceled) {
		phase = OnboardingCanceled
	}
	o.set(func(s *ProfileOnboardingState) { s.Phase, s.AuthURL, s.Error = phase, "", err.Error() })
}

// login drives the child's interactive login until it runs.
func (o *ProfileOnboarding) login(ctx context.Context, child *profileNetworkChild) error {
	lb := child.server.lb
	var loginStarted bool
	var result error
	running := false
	lb.WatchNotifications(ctx, ipn.NotifyInitialState, nil, func(n *ipn.Notify) bool {
		if n.BrowseToURL != nil && *n.BrowseToURL != "" {
			url := *n.BrowseToURL
			o.set(func(s *ProfileOnboardingState) { s.Phase, s.AuthURL = OnboardingNeedsLogin, url })
		}
		if n.State == nil {
			return true
		}
		switch *n.State {
		case ipn.NeedsLogin:
			if !loginStarted {
				loginStarted = true
				if err := lb.StartLoginInteractive(ctx); err != nil {
					result = fmt.Errorf("starting login: %w", err)
					return false
				}
			}
		case ipn.NeedsMachineAuth:
			o.set(func(s *ProfileOnboardingState) { s.Phase, s.AuthURL = OnboardingNeedsApproval, "" })
		case ipn.Running:
			running = true
			return false
		}
		return true
	})
	if running {
		return nil
	}
	if result != nil {
		return result
	}
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return errors.New("profile backend stopped before login completed")
}

// attachOnboarded adds a newly authenticated profile as a secondary, unless
// it duplicates an account that is already saved.
func (p *ProfileNetwork) attachOnboarded(ctx context.Context, id ipn.ProfileID, child *profileNetworkChild) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	cause := context.Cause(ctx)
	if errors.Is(cause, errOnboardingCanceled) || errors.Is(cause, errOnboardingTimedOut) {
		return cause
	}
	if p.closed || p.ctx.Err() != nil {
		return net.ErrClosed
	}
	if slices.Contains(p.config.Secondary, id) {
		return errors.New("disconnect the unavailable profile before attaching a different login")
	}
	me := child.server.lb.CurrentProfile()
	if me.ID() != id || me.NodeID() == "" {
		return errors.New("login did not save the new profile")
	}
	for _, other := range p.primary.lb.ListProfiles() {
		if other.ID() != id && other.ControlURL() == me.ControlURL() && other.UserProfile().ID() == me.UserProfile().ID() {
			return fmt.Errorf("%w as %q", errDuplicateAccount, other.Name())
		}
	}
	old := p.config
	p.config.Secondary = append(slices.Clone(p.config.Secondary), id)
	p.children[id] = child
	if err := p.publish(); err != nil {
		delete(p.children, id)
		p.config = old
		return err
	}
	return nil
}
