// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package captiveportal

import (
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/tsd"
	"tailscale.com/util/eventbus/eventbustest"
)

type fakeBackend struct {
	ipnext.SafeBackend
	sys *tsd.System
}

func (b fakeBackend) Sys() *tsd.System { return b.sys }

// fakeHost is an [ipnext.Host] that only provides hooks and the current prefs.
type fakeHost struct {
	ipnext.Host
	ipnext.ProfileServices
	hooks ipnext.Hooks
	prefs ipn.Prefs
}

func (h *fakeHost) Hooks() *ipnext.Hooks             { return &h.hooks }
func (h *fakeHost) Profiles() ipnext.ProfileServices { return h }
func (h *fakeHost) CurrentPrefs() ipn.PrefsView      { return h.prefs.View() }

func (h *fakeHost) setWantRunning(e *Extension, wantRunning bool) {
	h.prefs.WantRunning = wantRunning
	e.onProfileStateChange(ipn.LoginProfileView{}, h.prefs.View(), true)
}

func TestMaybeDetectCaptivePortal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sys := tsd.NewSystemWithBus(eventbustest.NewBus(t))
		ht := sys.HealthTracker.Get()
		ht.SetIPNState("Running", true)
		ext, err := newExtension(t.Logf, fakeBackend{sys: sys})
		if err != nil {
			t.Fatal(err)
		}
		e := ext.(*Extension)
		defer e.Shutdown()
		wait := func() {
			synctest.Wait() // for the health.Change subscriber
			e.maybeDetectOp.Wait()
		}

		// Init runs a check, which drops a warning that shouldn't be there.
		ht.SetUnhealthy(captivePortalWarnable, nil)
		h := &fakeHost{prefs: ipn.Prefs{WantRunning: true}}
		if err := e.Init(h); err != nil {
			t.Fatal(err)
		}
		wait()
		if ht.IsUnhealthy(captivePortalWarnable) {
			t.Error("warning remained after Init")
		}

		// Connectivity recovers while check waits to run detection,
		// so it doesn't run it. It would panic without a NodeBackend.
		ht.SetAnyInterfaceUp(false)
		time.Sleep(health.NetworkStatusWarnable.TimeToVisible + captivePortalDetectionDelay/2)
		ht.SetAnyInterfaceUp(true)
		wait()

		// A change to control health has no Warnable.
		e.onHealthChange(health.Change{ControlHealthChanged: true})
		wait()

		// A change to the warning itself doesn't cause a check.
		ht.SetUnhealthy(captivePortalWarnable, nil)
		wait()
		if !ht.IsUnhealthy(captivePortalWarnable) {
			t.Error("warning dropped by its own change")
		}

		// Clearing WantRunning drops the warning.
		h.setWantRunning(e, false)
		wait()
		if ht.IsUnhealthy(captivePortalWarnable) {
			t.Error("warning remained after clearing WantRunning")
		}
	})
}
