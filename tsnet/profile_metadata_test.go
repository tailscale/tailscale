// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"sync/atomic"
	"testing"

	"tailscale.com/control/controlclient"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/wgengine"
)

type metadataEngine struct {
	wgengine.Engine
	calls atomic.Int32
}

func (e *metadataEngine) UpdateStatus(*ipnstate.StatusBuilder) { e.calls.Add(1) }

func TestProfileNetworkMetadataDoesNotQueryEngine(t *testing.T) {
	sys := tsd.NewSystem()
	sys.Set(new(mem.Store))
	engine, err := wgengine.NewFakeUserspaceEngine(logger.Discard, sys.Set, sys.HealthTracker.Get(), sys.UserMetricsRegistry(), sys.Bus.Get())
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	observed := &metadataEngine{Engine: engine}
	sys.Set(observed)
	lb, err := ipnlocal.NewLocalBackend(logger.Discard, logid.PublicID{}, sys, controlclient.LocalBackendStartKeyOSNeutral)
	if err != nil {
		t.Fatal(err)
	}
	defer lb.Shutdown()
	before := observed.calls.Load()
	profileMember(lb)
	if got := observed.calls.Load(); got != before {
		t.Fatalf("account metadata queried WireGuard status %d times", got-before)
	}
}
