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
	"tailscale.com/ipn/ipnauth"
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

// fakeHost is an [ipnext.Host] that only provides hooks, the current prefs
// and an empty [ipnext.NodeBackend].
type fakeHost struct {
	ipnext.Host
	ipnext.ProfileServices
	hooks       ipnext.Hooks
	wantRunning atomic.Bool
	peers       []tailcfg.NodeView
	noRouteAll  bool     // whether peers' subnet routes aren't accepted
	audited     []string // "ACTION: details" of each audit record
	auditErr    error    // if non-nil, returned by the audit logger
}

func (h *fakeHost) AuditLogger() ipnauth.AuditLogFunc {
	return func(action tailcfg.ClientAuditAction, details string) error {
		h.audited = append(h.audited, string(action)+": "+details)
		return h.auditErr
	}
}

type fakeNodeBackend struct {
	ipnext.NodeBackend
	peers []tailcfg.NodeView
}

func (fakeNodeBackend) DERPMap() *tailcfg.DERPMap { return nil }

func (nb fakeNodeBackend) AppendMatchingPeers(base []tailcfg.NodeView, pred func(tailcfg.NodeView) bool) []tailcfg.NodeView {
	for _, p := range nb.peers {
		if pred(p) {
			base = append(base, p)
		}
	}
	return base
}

func (h *fakeHost) Hooks() *ipnext.Hooks             { return &h.hooks }
func (h *fakeHost) Profiles() ipnext.ProfileServices { return h }

func (h *fakeHost) CurrentPrefs() ipn.PrefsView {
	return (&ipn.Prefs{WantRunning: h.wantRunning.Load(), RouteAll: !h.noRouteAll}).View()
}

func (h *fakeHost) NodeBackend() ipnext.NodeBackend { return fakeNodeBackend{peers: h.peers} }

func (h *fakeHost) setWantRunning(e *Extension, wantRunning bool) {
	h.wantRunning.Store(wantRunning)
	e.onProfileStateChange(ipn.LoginProfileView{}, h.CurrentPrefs(), true)
}

var testWarnable = health.Register(&health.Warnable{
	Code: "test-captiveportal",
	Text: health.StaticMessage("unrelated to connectivity"),
})

// testEnv is an initialized [Extension] and the fakes around it.
type testEnv struct {
	e              *Extension
	h              *fakeHost
	ht             *health.Tracker
	networkChanged *eventbus.Publisher[netmon.ChangeDelta]
	detections     atomic.Int64 // since the previous step
	onDetection    func()       // if non-nil, called during each detection
}

func newTestEnv(t *testing.T) *testEnv {
	bus := eventbustest.NewBus(t)
	sys := tsd.NewSystemWithBus(bus)
	// An empty Monitor has no interfaces up, so detection
	// finds nothing without using the network.
	sys.Set(new(netmon.Monitor))
	ht := sys.HealthTracker.Get()
	ht.SetIPNState("Running", true)

	ext, err := newExtension(t.Logf, fakeBackend{sys: sys})
	if err != nil {
		t.Fatal(err)
	}
	e := ext.(*Extension)
	t.Cleanup(func() { e.Shutdown() })
	h := new(fakeHost)
	h.wantRunning.Store(true)
	env := &testEnv{
		e:              e,
		h:              h,
		ht:             ht,
		networkChanged: eventbus.Publish[netmon.ChangeDelta](bus.Client("test")),
	}
	e.onDetectionForTest = func() {
		env.detections.Add(1)
		if env.onDetection != nil {
			env.onDetection()
		}
	}
	if err := e.Init(h); err != nil {
		t.Fatal(err)
	}
	return env
}

// action is something that happens to the [Extension] in a test.
type action interface {
	do(*testEnv)
}

type (
	impactConnectivity  struct{}
	recoverConnectivity struct{}
	changeHealth        struct{} // unrelated to connectivity
	changeControlHealth struct{}
	changeNetwork       struct{ major bool }
	setWantRunning      bool
	sleep               time.Duration
	findCaptivePortal   struct{}
	shutDown            struct{}
	shutDownOnDetection struct{} // during the next detection
)

func (impactConnectivity) do(env *testEnv)  { env.ht.SetUDP4Unbound(true) }
func (recoverConnectivity) do(env *testEnv) { env.ht.SetUDP4Unbound(false) }
func (changeHealth) do(env *testEnv)        { env.ht.SetUnhealthy(testWarnable, nil) }
func (findCaptivePortal) do(env *testEnv) {
	env.e.reportCaptivePortal(true, "http://portal.example.com/")
}
func (v setWantRunning) do(env *testEnv) { env.h.setWantRunning(env.e, bool(v)) }
func (d sleep) do(*testEnv)              { time.Sleep(time.Duration(d)) }

func (changeControlHealth) do(env *testEnv) {
	env.e.onHealthChange(health.Change{ControlHealthChanged: true})
}

func (a changeNetwork) do(env *testEnv) {
	env.networkChanged.Publish(netmon.ChangeDelta{RebindLikelyRequired: a.major})
}

func (shutDown) do(env *testEnv) { env.e.Shutdown() }

func (shutDownOnDetection) do(env *testEnv) {
	env.onDetection = func() { env.e.Shutdown() }
}

func TestMaybeDetectCaptivePortal(t *testing.T) {
	type step struct {
		action
		wantDetections int64 // since the previous step
		wantWarning    bool
	}
	tests := []struct {
		name  string
		steps []step
	}{
		{
			name: "healthy",
			steps: []step{
				{action: changeHealth{}, wantDetections: 0},
				{action: changeNetwork{major: true}, wantDetections: 0},
				{action: sleep(time.Hour), wantDetections: 0},
			},
		},
		{
			name: "unrelated-changes",
			steps: []step{
				{action: impactConnectivity{}, wantDetections: 1},
				{action: changeHealth{}, wantDetections: 0},
				{action: changeControlHealth{}, wantDetections: 0},
				{action: setWantRunning(true), wantDetections: 0},
				{action: changeNetwork{major: false}, wantDetections: 0},
			},
		},
		{
			name: "network-change",
			steps: []step{
				{action: impactConnectivity{}, wantDetections: 1},
				{action: changeNetwork{major: true}, wantDetections: 1},
			},
		},
		{
			name: "retries",
			steps: []step{
				{action: impactConnectivity{}, wantDetections: 1},
				{action: sleep(2 * time.Second), wantDetections: 1},
				{action: sleep(4*time.Second - 1), wantDetections: 0},
				{action: sleep(1), wantDetections: 1},
				{action: sleep((8 + 16 + 32) * time.Second), wantDetections: 3},
				{action: sleep(maxRetryInterval - 1), wantDetections: 0},
				{action: sleep(1), wantDetections: 1},
			},
		},
		{
			name: "no-retries-after-recovery",
			steps: []step{
				{action: impactConnectivity{}, wantDetections: 1},
				{action: recoverConnectivity{}, wantDetections: 0},
				{action: sleep(time.Hour), wantDetections: 0},
				{action: impactConnectivity{}, wantDetections: 1},
			},
		},
		{
			name: "network-change-restarts-retries",
			steps: []step{
				{action: impactConnectivity{}, wantDetections: 1},
				{action: sleep(2 * time.Second), wantDetections: 1},
				{action: changeNetwork{major: true}, wantDetections: 1},
				{action: sleep(2 * time.Second), wantDetections: 1},
			},
		},
		{
			name: "health-change-while-found",
			steps: []step{
				{action: impactConnectivity{}, wantDetections: 1},
				{action: findCaptivePortal{}, wantDetections: 0, wantWarning: true},
				{action: changeHealth{}, wantDetections: 1},
			},
		},
		{
			name: "want-running",
			steps: []step{
				{action: impactConnectivity{}, wantDetections: 1},
				{action: findCaptivePortal{}, wantDetections: 0, wantWarning: true},
				{action: setWantRunning(false), wantDetections: 0},
				{action: setWantRunning(true), wantDetections: 1},
			},
		},
		{
			name: "shutdown",
			steps: []step{
				{action: shutDown{}, wantDetections: 0},
				{action: impactConnectivity{}, wantDetections: 0},
				{action: setWantRunning(true), wantDetections: 0},
			},
		},
		{
			name: "shutdown-during-detection",
			steps: []step{
				{action: shutDownOnDetection{}, wantDetections: 0},
				{action: impactConnectivity{}, wantDetections: 1},
				{action: sleep(time.Hour), wantDetections: 0},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				env := newTestEnv(t)
				for i, s := range tt.steps {
					s.do(env)
					synctest.Wait() // for the eventbus subscribers
					env.e.maybeDetectOp.Wait()
					if got := env.detections.Swap(0); got != s.wantDetections {
						t.Errorf("step %d, %T(%+v): ran %d detections; want %d", i, s.action, s.action, got, s.wantDetections)
					}
					if got := env.ht.IsUnhealthy(captivePortalWarnable); got != s.wantWarning {
						t.Errorf("step %d, %T(%+v): warning = %v; want %v", i, s.action, s.action, got, s.wantWarning)
					}
				}
			})
		})
	}
}
