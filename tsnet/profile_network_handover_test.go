// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/net/netmon"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
)

// Each app runtime has its own monitor and bus. Waking only the borrowed
// primary leaves children on Android's ten-minute fallback polling interval.
func TestProfileNetworkNotifiesEveryMonitor(t *testing.T) {
	makeServer := func() (*Server, <-chan struct{}) {
		sys := tsd.NewSystem()
		mon, err := netmon.New(sys.Bus.Get(), logger.Discard)
		if err != nil {
			t.Fatal(err)
		}
		sys.NetMon.Set(mon)
		t.Cleanup(func() { mon.Close(); sys.Bus.Get().Close() })
		changed := make(chan struct{}, 1)
		mon.RegisterChangeCallback(func(*netmon.ChangeDelta) {
			select {
			case changed <- struct{}{}:
			default:
			}
		})
		mon.Start()
		return &Server{sys: sys, shutdownCtx: context.Background()}, changed
	}
	primary, primaryChanged := makeServer()
	child, childChanged := makeServer()
	login, loginChanged := makeServer()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	p := &ProfileNetwork{
		ctx: context.Background(), primary: primary,
		children: map[ipn.ProfileID]*profileNetworkChild{"work": {server: child}, "stopped": {server: &Server{shutdownCtx: canceled}}},
		pending:  map[ipn.ProfileID]*profileConnect{"login": {child: &profileNetworkChild{server: login}}, "starting": {}},
	}
	if !p.NotifyNetworkChange() {
		t.Fatal("live composition did not own the primary notification")
	}
	for name, ch := range map[string]<-chan struct{}{"primary": primaryChanged, "secondary": childChanged, "onboarding": loginChanged} {
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s monitor was not notified", name)
		}
	}
	primary.shutdownCtx = canceled
	if p.NotifyNetworkChange() {
		t.Fatal("shutting-down primary was claimed by the composition")
	}
	p.closed = true
	// No access to engines or their monitors after membership is closed.
	p.primary = nil
	if p.NotifyNetworkChange() || p.Rebind() {
		t.Fatal("closed composition claimed the primary refresh")
	}
}
