// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"errors"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
)

// NewAppProfileNetwork composes an app-owned, fully userspace backend with its
// saved profiles. The app retains ownership of the primary backend and system;
// lifetime must be canceled before destroying them. This does not install OS routes.
// Experimental: only Linux fixtures and Android apps are supported.
//
// Unauthenticated profiles left by an interrupted [ProfileNetwork.BeginLogin]
// are removed before the saved selection is restored.
func NewAppProfileNetwork(ctx, lifetime context.Context, backend *ipnlocal.LocalBackend, sys *tsd.System, opts AppProfileOptions, secondary ...ipn.ProfileID) (*ProfileNetwork, error) {
	if backend == nil || sys == nil || !sys.IsNetstack() {
		return nil, errors.New("app profile network requires a fully userspace primary")
	}
	if _, err := backend.DeleteUnauthenticatedProfiles(); err != nil {
		return nil, err
	}
	stack, _ := sys.Netstack.GetOK()
	ns, ok := stack.(interface{ DisableInboundTransit() })
	if !ok {
		return nil, errors.New("app profile network requires a primary netstack")
	}
	ns.DisableInboundTransit()
	s := &Server{lb: backend, sys: sys, dialer: sys.Dialer.Get(), shutdownCtx: lifetime, appProfile: true, Logf: opts.Logf, UserLogf: opts.Logf}
	if s.UserLogf == nil {
		s.UserLogf = logger.Discard
	}
	// The app already started this backend and retains ownership of it.
	s.startDone = make(chan struct{})
	close(s.startDone)
	return s.newProfileNetwork(ctx, opts.ConfigureBackend, secondary...)
}

// AppProfileOptions configures secondary runtimes of an app profile network.
type AppProfileOptions struct {
	// Logf optionally receives diagnostics from secondary runtimes. They never
	// create an independent uploader. Leave nil to discard these diagnostics.
	// Each message is prefixed with its local profile ID, not its login name.
	// The app must filter messages according to its diagnostic/privacy policy.
	Logf logger.Logf

	// ConfigureBackend runs on each secondary backend, including one created
	// for login, after creation and before start. Apps use it to install
	// profile-scoped platform adapters such as Taildrop storage, which must not
	// be shared with the primary. An error stops that profile from starting.
	ConfigureBackend func(ipn.LoginProfileView, *ipnlocal.LocalBackend) error
}
