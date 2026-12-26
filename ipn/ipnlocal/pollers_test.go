// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"testing"

	"tailscale.com/feature/buildfeatures"
	"tailscale.com/ipn"
)

func TestPauseRuntimeMetrics(t *testing.T) {
	if !buildfeatures.HasRuntimeMetrics {
		t.Skip("built without runtime metrics")
	}
	var enabled bool
	t.Cleanup(HookSetRuntimeMetricsEnabled.SetForTest(func(v bool) { enabled = v }))

	b := newTestLocalBackend(t)
	enter := func(s ipn.State) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.enterStateLocked(s)
	}

	b.ControlKnobs().EmitRuntimeMetrics.Store(true)
	for _, s := range []ipn.State{ipn.Starting, ipn.Stopped, ipn.Starting, ipn.Stopped} {
		enter(s)
		if want := s != ipn.Stopped; enabled != want {
			t.Errorf("%v: metrics enabled = %v, want %v", s, enabled, want)
		}
	}
	// A netmap that arrives while stopped does not turn them on.
	b.ForTest().ApplyNetMap(nil)
	if enabled {
		t.Error("a netmap enabled the metrics while stopped")
	}
	b.ControlKnobs().EmitRuntimeMetrics.Store(false)
	enter(ipn.Starting)
	if enabled {
		t.Error("metrics enabled without the node attribute")
	}
}
