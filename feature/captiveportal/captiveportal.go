// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package captiveportal provides optional captive portal detection,
// warning the user via the health tracker when their network requires
// a browser login before traffic can flow.
package captiveportal

import (
	"context"
	"sync/atomic"
	"time"

	"tailscale.com/feature"
	_ "tailscale.com/feature/captiveportal/netcheckhook" // install the netcheck probe hook too
	"tailscale.com/health"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/net/captivedetection"
	"tailscale.com/net/netmon"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
	"tailscale.com/util/clientmetric"
	"tailscale.com/util/coalescedop"
	"tailscale.com/util/eventbus"
)

const featureName = "captiveportal"

func init() {
	if !feature.Register(featureName) {
		return
	}
	ipnext.RegisterExtension(featureName, newExtension)
}

var metricCaptivePortalDetected = clientmetric.NewCounter("captiveportal_detected")

// captivePortalDetectionDelay is the duration to wait in an unhealthy state with connectivity broken
// before running captive portal detection.
const captivePortalDetectionDelay = 2 * time.Second

// captivePortalWarnable is a Warnable which is set to an unhealthy state when a captive portal is detected.
var captivePortalWarnable = health.Register(&health.Warnable{
	Code:  "captive-portal-detected",
	Title: "Captive portal detected",
	// High severity, because captive portals block all traffic and require user intervention.
	Severity:            health.SeverityHigh,
	Text:                health.StaticMessage("This network requires you to log in using your web browser."),
	ImpactsConnectivity: true,
	PrimaryAction: func(args health.Args) *health.UnhealthyStateAction {
		if args[argPortalURL] == "" {
			return nil
		}
		return &health.UnhealthyStateAction{URL: args[argPortalURL], Label: "Open login page"}
	},
})

// argPortalURL provides captivePortalWarnable with the URL to log in to the captive portal.
const argPortalURL health.Arg = "portal-url"

// Extension is the captive portal detection extension.
// There is one per [ipnext.Host] (and hence per LocalBackend).
type Extension struct {
	logf   logger.Logf
	sb     ipnext.SafeBackend
	host   ipnext.Host // from Init
	health *health.Tracker
	ec     *eventbus.Client

	// ctx is canceled by cancel on Shutdown.
	ctx    context.Context
	cancel context.CancelFunc

	// maybeDetectOp serializes and coalesces calls
	// to [Extension.maybeDetectCaptivePortal].
	maybeDetectOp *coalescedop.CoalescedOp

	// captiveDetectionDue is whether captive portal detection has not run
	// since connectivity became impacted or the network last changed.
	captiveDetectionDue atomic.Bool
}

func newExtension(logf logger.Logf, sb ipnext.SafeBackend) (ipnext.Extension, error) {
	ctx, cancel := context.WithCancel(context.Background())
	e := &Extension{
		logf:   logf,
		sb:     sb,
		health: sb.Sys().HealthTracker.Get(),
		ctx:    ctx,
		cancel: cancel,
	}
	e.maybeDetectOp = coalescedop.New(e.maybeDetectCaptivePortal)
	e.captiveDetectionDue.Store(true)
	return e, nil
}

func (e *Extension) Name() string { return featureName }

func (e *Extension) Init(h ipnext.Host) error {
	e.host = h
	h.Hooks().ProfileStateChange.Add(e.onProfileStateChange)
	e.ec = e.sb.Sys().Bus.Get().Client("captiveportal")
	eventbus.SubscribeFunc(e.ec, e.onHealthChange)
	eventbus.SubscribeFunc(e.ec, e.onNetworkChange)
	e.maybeDetectOp.Do() // non-blocking
	return nil
}

func (e *Extension) Shutdown() error {
	e.cancel()
	if e.ec != nil {
		e.ec.Close()
	}
	return nil
}

// onProfileStateChange is called when the current profile or its prefs,
// including WantRunning, change. It is called with LocalBackend's mutex held,
// so it must not call back into LocalBackend.
func (e *Extension) onProfileStateChange(ipn.LoginProfileView, ipn.PrefsView, bool) {
	e.maybeDetectOp.Do() // non-blocking; coalesced
}

// onHealthChange is called (via the eventbus) whenever the node's health
// state changes.
func (e *Extension) onHealthChange(health.Change) {
	e.maybeDetectOp.Do() // non-blocking; coalesced
}

// onNetworkChange is called (via the eventbus) whenever the network changes.
func (e *Extension) onNetworkChange(delta netmon.ChangeDelta) {
	if delta.RebindLikelyRequired {
		e.captiveDetectionDue.Store(true)
		e.maybeDetectOp.Do() // non-blocking; coalesced
	}
}

// isConnectivityImpacted reports whether state has a warning,
// other than the [captivePortalWarnable], that impacts connectivity.
func isConnectivityImpacted(state *health.State) bool {
	for _, w := range state.Warnings {
		if w.ImpactsConnectivity && w.WarnableCode != captivePortalWarnable.Code {
			return true
		}
	}
	return false
}

// wantCaptiveDetection reports whether captive portal detection
// is enabled and connectivity appears to be impacted.
func (e *Extension) wantCaptiveDetection() bool {
	return e.captiveDetectionEnabled() && isConnectivityImpacted(e.health.CurrentState())
}

// maybeDetectCaptivePortal runs captive portal detection
// if it is due and connectivity has been impacted for
// [captivePortalDetectionDelay], and updates the [captivePortalWarnable]
// accordingly.
func (e *Extension) maybeDetectCaptivePortal() {
	if e.wantCaptiveDetection() && e.captiveDetectionDue.Load() {
		select {
		case <-e.ctx.Done():
			return
		case <-time.After(captivePortalDetectionDelay):
		}
	}
	if !e.wantCaptiveDetection() {
		// If connectivity is not impacted, we know for sure
		// we're not behind a captive portal.
		e.health.SetHealthy(captivePortalWarnable)
		// Detect again the next time it is.
		e.captiveDetectionDue.Store(true)
		return
	}
	if !e.captiveDetectionDue.Swap(false) {
		return
	}

	e.logf("health: connectivity impacted; running captive portal detection")
	if found, portalURL := e.detectCaptivePortal(e.ctx); found {
		if !e.health.IsUnhealthy(captivePortalWarnable) {
			metricCaptivePortalDetected.Add(1)
		}
		e.health.SetUnhealthy(captivePortalWarnable, health.Args{argPortalURL: portalURL})
	} else {
		e.health.SetHealthy(captivePortalWarnable)
	}
}

// captiveDetectionEnabled reports whether captive portal detection is
// enabled. It is enabled by default, but can be disabled via a control knob.
// It is also only enabled when the user explicitly wants the backend to be
// running.
func (e *Extension) captiveDetectionEnabled() bool {
	return !e.sb.Sys().ControlKnobs().DisableCaptivePortalDetection.Load() &&
		e.host.Profiles().CurrentPrefs().WantRunning()
}

// detectCaptivePortal reports whether a captive portal is detected
// and, if so, the URL to log in to it.
func (e *Extension) detectCaptivePortal(ctx context.Context) (found bool, portalURL string) {
	d := captivedetection.NewDetector(e.logf)
	dm := e.host.NodeBackend().DERPMap()
	var preferredDERP tailcfg.DERPRegionID
	if mc, ok := e.sb.Sys().MagicSock.GetOK(); ok {
		if report := mc.GetLastNetcheckReport(ctx); report != nil {
			preferredDERP = report.PreferredDERP
		}
	}
	netMon := e.sb.Sys().NetMon.Get()
	return d.Detect(ctx, netMon, dm, preferredDERP)
}
