// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/ipn"
	"tailscale.com/syncs"
)

// pauseOrResumePollersLocked suspends the periodic work of other packages while
// the state is Stopped, so that a phone with its screen off is not kept awake.
func (b *LocalBackend) pauseOrResumePollersLocked() {
	syncs.RequiresMutex(&b.mu)
	if b.shutdownCalled {
		return // Shutdown has stopped the metrics for good
	}
	b.sys.NetMon.Get().SetPollPaused(b.state == ipn.Stopped)
	if buildfeatures.HasRuntimeMetrics {
		if f, ok := HookSetRuntimeMetricsEnabled.GetOk(); ok {
			f(b.wantRuntimeMetricsLocked())
		}
	}
}

func (b *LocalBackend) wantRuntimeMetricsLocked() bool {
	syncs.RequiresMutex(&b.mu)
	return b.state != ipn.Stopped && b.ControlKnobs().EmitRuntimeMetrics.Load()
}
