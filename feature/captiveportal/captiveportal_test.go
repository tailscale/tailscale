// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package captiveportal

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/eventbus/eventbustest"
)

type fakeBackend struct {
	ipnext.SafeBackend
	sys *tsd.System
}

func (b fakeBackend) Sys() *tsd.System { return b.sys }

// fakeHost is an [ipnext.Host] that only provides hooks and the current
// prefs, and counts the detections that ask it for a NodeBackend.
type fakeHost struct {
	ipnext.Host
	ipnext.ProfileServices
	hooks       ipnext.Hooks
	wantRunning atomic.Bool
	detections  atomic.Int64
}

type fakeNodeBackend struct{ ipnext.NodeBackend }

func (fakeNodeBackend) DERPMap() *tailcfg.DERPMap { return nil }

func (h *fakeHost) Hooks() *ipnext.Hooks             { return &h.hooks }
func (h *fakeHost) Profiles() ipnext.ProfileServices { return h }

func (h *fakeHost) CurrentPrefs() ipn.PrefsView {
	return (&ipn.Prefs{WantRunning: h.wantRunning.Load()}).View()
}

func (h *fakeHost) NodeBackend() ipnext.NodeBackend {
	h.detections.Add(1)
	return fakeNodeBackend{}
}

func (h *fakeHost) setWantRunning(e *Extension, wantRunning bool) {
	h.wantRunning.Store(wantRunning)
	e.onProfileStateChange(ipn.LoginProfileView{}, h.CurrentPrefs(), true)
}

var testWarnable = health.Register(&health.Warnable{
	Code: "test-captiveportal",
	Text: health.StaticMessage("unrelated to connectivity"),
})

func TestMaybeDetectCaptivePortal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bus := eventbustest.NewBus(t)
		sys := tsd.NewSystemWithBus(bus)
		// An empty Monitor has no interfaces up, so detection
		// finds nothing without using the network.
		sys.Set(new(netmon.Monitor))
		ht := sys.HealthTracker.Get()
		ht.SetIPNState("Running", true)
		networkChanged := eventbus.Publish[netmon.ChangeDelta](bus.Client("test"))

		ext, err := newExtension(t.Logf, fakeBackend{sys: sys})
		if err != nil {
			t.Fatal(err)
		}
		e := ext.(*Extension)
		defer e.Shutdown()
		h := new(fakeHost)
		h.wantRunning.Store(true)

		// check verifies how many detections ran since the last check.
		check := func(step string, want int64) {
			t.Helper()
			synctest.Wait() // for the eventbus subscribers
			e.maybeDetectOp.Wait()
			if got := h.detections.Swap(0); got != want {
				t.Errorf("%s: ran %d detections; want %d", step, got, want)
			}
		}

		ht.SetUnhealthy(captivePortalWarnable, nil)
		if err := e.Init(h); err != nil {
			t.Fatal(err)
		}
		check("Init", 0)
		if ht.IsUnhealthy(captivePortalWarnable) {
			t.Error("warning remained after Init")
		}

		ht.SetUDP4Unbound(true) // impacts connectivity
		check("connectivity impacted", 1)

		ht.SetUnhealthy(testWarnable, nil)
		e.onHealthChange(health.Change{ControlHealthChanged: true})
		h.setWantRunning(e, true)
		check("unrelated changes", 0)

		networkChanged.Publish(netmon.ChangeDelta{})
		check("minor network change", 0)
		networkChanged.Publish(netmon.ChangeDelta{RebindLikelyRequired: true})
		check("network change", 1)

		ht.SetUDP4Unbound(false)
		check("connectivity recovered", 0)
		ht.SetUDP4Unbound(true)
		check("connectivity impacted again", 1)

		ht.SetUnhealthy(captivePortalWarnable, nil)
		h.setWantRunning(e, false)
		check("WantRunning cleared", 0)
		if ht.IsUnhealthy(captivePortalWarnable) {
			t.Error("warning remained after clearing WantRunning")
		}
		h.setWantRunning(e, true)
		check("WantRunning set", 1)

		ht.SetUDP4Unbound(false)
		check("connectivity recovered", 0)
		ht.SetUDP4Unbound(true)
		time.Sleep(captivePortalDetectionDelay / 2)
		ht.SetUDP4Unbound(false)
		check("connectivity recovered during the delay", 0)
	})
}
