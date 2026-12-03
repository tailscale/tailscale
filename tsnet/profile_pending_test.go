// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/tstest"
)

func TestProfileNetworkProtectsPendingSelection(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux saved profile fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, home := startControl(t)
	workURL, _ := startControl(t)
	homePeer, _, _ := startServer(t, ctx, homeURL, "home-subnet")
	primary, homeID, workID, _, _, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	p, err = primary.newProfileNetwork(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !p.pending[workID] {
		t.Fatal("fixture did not restore a pending selection")
	}
	if err := primary.lb.DeleteProfile(workID); !errors.Is(err, ipnlocal.ErrProfileInUse) {
		t.Fatal("deleted pending selected account", err)
	}
	// Selection ownership does not consume its runtime's writer lease.
	lease, err := primary.lb.AcquireProfile(workID)
	if err != nil {
		t.Fatal("selection prevented runtime restoration", err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := primary.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true}); err != nil {
		t.Fatal(err)
	}
	route := netip.MustParsePrefix("10.91.0.0/16")
	home.SetSubnetRoutes(homePeer.lb.NodeKey(), []netip.Prefix{route})
	if err := tstest.WaitFor(5*time.Second, func() error {
		if err := p.persistClaims(); err != nil {
			return err
		}
		if !slices.Contains(p.config.Claims[homeID].Routes, route) {
			return errors.New("healthy primary ownership not updated")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.Disconnect(workID); err != nil {
		t.Fatal(err)
	}
	if err := primary.lb.DeleteProfile(workID); err != nil {
		t.Fatal("explicit detach did not release selection", err)
	}
	if err := p.persistClaims(); err != nil {
		t.Fatal("detached profile blocked remaining ownership", err)
	}
}
