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
	"tailscale.com/syncs"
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

// Captive portal detection is retried while connectivity remains impacted,
// after minRetryInterval at first and then doubling up to maxRetryInterval.
const (
	minRetryInterval = 2 * time.Second
	maxRetryInterval = 60 * time.Second
)

// captivePortalWarnable is a Warnable which is set to an unhealthy state when a captive portal is detected.
var captivePortalWarnable = health.Register(&health.Warnable{
	Code:  "captive-portal-detected",
	Title: "Captive portal detected",
	// High severity, because captive portals block all traffic and require user intervention.
	Severity: health.SeverityHigh,
	Text: func(args health.Args) string {
		const text = "This network requires you to log in using your web browser."
		switch args[argPortalAccess] {
		case portalAccessAvailable:
			return text + " You can open the login page without disconnecting Tailscale."
		case portalAccessActive:
			return text + " While you log in, websites you open may be reached outside of Tailscale."
		}
		return text
	},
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

// argPortalAccess tells captivePortalWarnable's consumers whether the login
// page can be opened as is. It is unset if it can't, such as when an exit
// node is in the way and has to be turned off first. See [portalAccess].
const argPortalAccess health.Arg = "portal-access"

// Values of [argPortalAccess].
const (
	// portalAccessAvailable means that the login page's host
	// is reached outside the tunnel.
	portalAccessAvailable = "available"
	// portalAccessActive means that the captive portal is being visited,
	// so other hosts that logging in may involve are reached that way too.
	portalAccessActive = "active"
)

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

	// captiveDetectionDue is whether captive portal detection
	// should run the next time connectivity is found impacted.
	captiveDetectionDue atomic.Bool

	// captivePortalDetected is whether the last detection found
	// a captive portal and connectivity has been impacted since.
	captivePortalDetected atomic.Bool

	// retryTimer calls [Extension.retryCaptiveDetection].
	// It is running from the first detection after connectivity
	// became impacted until connectivity is no longer impacted.
	retryTimer *time.Timer

	// retryInterval is the delay before the next retry,
	// or zero if detection has not run since it was last reset.
	retryInterval syncs.AtomicValue[time.Duration]

	// access lets this machine reach a detected captive portal.
	access portalAccess

	// warningMu guards the fields below and serializes
	// updates to the [captivePortalWarnable].
	warningMu syncs.Mutex
	warned    bool   // whether the warning is set
	portalURL string // of the login page, if warned

	onDetectionForTest func() // called at the start of each detection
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
	e.access.e = e
	e.access.visitOp = coalescedop.New(e.access.updateVisit)
	e.captiveDetectionDue.Store(true)
	return e, nil
}

func (e *Extension) Name() string { return featureName }

func (e *Extension) Init(h ipnext.Host) error {
	e.host = h
	e.retryTimer = time.AfterFunc(minRetryInterval, e.retryCaptiveDetection)
	e.retryTimer.Stop()
	h.Hooks().ProfileStateChange.Add(e.onProfileStateChange)
	e.ec = e.sb.Sys().Bus.Get().Client("captiveportal")
	eventbus.SubscribeFunc(e.ec, e.onHealthChange)
	eventbus.SubscribeFunc(e.ec, e.onNetworkChange)
	e.maybeDetectOp.Do() // non-blocking
	return nil
}

func (e *Extension) Shutdown() error {
	e.cancel()
	e.access.end()
	if e.retryTimer != nil {
		e.retryTimer.Stop()
	}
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
// state changes. It ignores changes to the [captivePortalWarnable],
// which are made by [Extension.maybeDetectCaptivePortal] itself.
func (e *Extension) onHealthChange(c health.Change) {
	if c.Warnable == captivePortalWarnable {
		return
	}
	if e.captivePortalDetected.Load() {
		// The health change can mean that the user has logged in,
		// even if connectivity is still impacted.
		e.captiveDetectionDue.Store(true)
	}
	e.maybeDetectOp.Do() // non-blocking; coalesced
}

// onNetworkChange is called (via the eventbus) whenever the network changes.
func (e *Extension) onNetworkChange(delta netmon.ChangeDelta) {
	if delta.RebindLikelyRequired {
		e.resetCaptiveDetection()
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
// if it is due and connectivity is impacted,
// and updates the [captivePortalWarnable] accordingly.
func (e *Extension) maybeDetectCaptivePortal() {
	if e.ctx.Err() != nil {
		return
	}
	if !e.wantCaptiveDetection() {
		// Detection is disabled or connectivity isn't impacted,
		// so there is no captive portal to report.
		e.reportCaptivePortal(false, "")
		e.resetCaptiveDetection()
		return
	}
	if !e.captiveDetectionDue.Swap(false) {
		return
	}

	e.retryTimer.Stop()
	e.logf("health: connectivity impacted; running captive portal detection")
	found, portalURL := e.detectCaptivePortal(e.ctx)
	if e.ctx.Err() != nil {
		return
	}
	e.reportCaptivePortal(found, portalURL)
	e.scheduleCaptiveDetectionRetry()
}

// resetCaptiveDetection makes detection due now,
// rather than at the next retry, and restarts
// the retry schedule.
func (e *Extension) resetCaptiveDetection() {
	e.retryTimer.Stop()
	e.retryInterval.Store(0)
	e.captiveDetectionDue.Store(true)
}

func (e *Extension) retryCaptiveDetection() {
	e.captiveDetectionDue.Store(true)
	e.maybeDetectOp.Do() // non-blocking; coalesced
}

// scheduleCaptiveDetectionRetry schedules the next retry,
// doubling the delay since the previous one.
func (e *Extension) scheduleCaptiveDetectionRetry() {
	d := 2 * e.retryInterval.Load()
	d = min(max(d, minRetryInterval), maxRetryInterval)
	e.retryInterval.Store(d)
	e.retryTimer.Reset(d)
}

// reportCaptivePortal updates the [captivePortalWarnable]
// to reflect whether a captive portal was found and,
// if so, the URL to log in to it.
func (e *Extension) reportCaptivePortal(found bool, portalURL string) {
	if !found {
		if e.captivePortalDetected.Swap(false) {
			e.setWarning(false, "")
			e.access.end()
		}
		return
	}
	if !e.captivePortalDetected.Swap(true) {
		metricCaptivePortalDetected.Add(1)
	}
	e.access.setPortal(e.ctx, portalURL)
	e.setWarning(true, portalURL)
}

// setWarning sets or clears the [captivePortalWarnable].
func (e *Extension) setWarning(warned bool, portalURL string) {
	e.warningMu.Lock()
	defer e.warningMu.Unlock()
	e.warned, e.portalURL = warned, portalURL
	if !warned {
		e.health.SetHealthy(captivePortalWarnable)
		return
	}
	e.updateWarningLocked()
}

// updateWarning updates the [captivePortalWarnable], if set,
// with the current state of access to the captive portal.
func (e *Extension) updateWarning() {
	e.warningMu.Lock()
	defer e.warningMu.Unlock()
	if e.warned {
		e.updateWarningLocked()
	}
}

func (e *Extension) updateWarningLocked() {
	args := health.Args{argPortalURL: e.portalURL}
	if state := e.access.state(); state != "" {
		args[argPortalAccess] = state
	}
	e.health.SetUnhealthy(captivePortalWarnable, args)
}

// captiveDetectionEnabled reports whether captive portal detection is enabled.
// It is enabled by default, but can be disabled via a control knob.
// It is also only enabled when the user explicitly wants the backend to be running.
func (e *Extension) captiveDetectionEnabled() bool {
	return !e.sb.Sys().ControlKnobs().DisableCaptivePortalDetection.Load() &&
		e.host.Profiles().CurrentPrefs().WantRunning()
}

// detectCaptivePortal reports whether a captive portal is detected
// and, if so, the URL to log in to it.
func (e *Extension) detectCaptivePortal(ctx context.Context) (found bool, portalURL string) {
	if e.onDetectionForTest != nil {
		e.onDetectionForTest()
	}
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
