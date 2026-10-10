// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard

package magicsock

import (
	"sync/atomic"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/util/clientmetric"
)

// stageMetricsEnabled reports whether stage timers and wake counters are
// enabled, per the recorded implementation sequence (docs/peerguard-design.md,
// "Lane event loops"): pipeline splits are judged on wake counts and
// packets-per-wake in trickle mode, not only on throughput. The knob is read
// at datapath construction (never package init: envknob forbids init-time
// checks in debug builds). Off by default; the disabled-path cost is one
// atomic load per executor turn.
func stageMetricsEnabled() bool {
	return envknob.Bool("TS_DEBUG_PEERGUARD_STAGE_METRICS")
}

type laneStage uint8

const (
	stageTX laneStage = iota
	stageRX
	stageCount
)

// liveStageStats records per-lane wake counts, packets served per wake and
// turn durations. It exists to measure the wake economy: the binding term in
// the retained profiles is wake count x packets-per-wake, not queue-op cost.
// Counters are process-wide (one datapath per process), so daemon metric
// scrapes observe them without extra plumbing.
type liveStageStats struct {
	enabled   atomic.Bool
	wakes     [stageCount]atomic.Uint64
	packets   [stageCount]atomic.Uint64
	turnNanos [stageCount]atomic.Uint64
	turns     [stageCount]atomic.Uint64
}

var (
	metricStageWakes = [stageCount]*clientmetric.Metric{
		clientmetric.NewCounter("peerguard_stage_wakes_tx"),
		clientmetric.NewCounter("peerguard_stage_wakes_rx"),
	}
	metricStagePackets = [stageCount]*clientmetric.Metric{
		clientmetric.NewCounter("peerguard_stage_packets_tx"),
		clientmetric.NewCounter("peerguard_stage_packets_rx"),
	}
	metricStageTurnNanos = [stageCount]*clientmetric.Metric{
		clientmetric.NewCounter("peerguard_stage_turn_nanos_tx"),
		clientmetric.NewCounter("peerguard_stage_turn_nanos_rx"),
	}
	metricStageTurns = [stageCount]*clientmetric.Metric{
		clientmetric.NewCounter("peerguard_stage_turns_tx"),
		clientmetric.NewCounter("peerguard_stage_turns_rx"),
	}
)

// record counts one lane wake serving the given packets, so packets-per-wake
// (the wake-economy metric) is directly derivable from daemon counters.
func (s *liveStageStats) record(lane laneStage, packets uint64) {
	if !s.enabled.Load() {
		return
	}
	s.wakes[lane].Add(1)
	s.packets[lane].Add(packets)
	metricStageWakes[lane].Add(1)
	metricStagePackets[lane].Add(int64(packets))
}

// recordTurn additionally accumulates the turn duration, so average turn cost
// and packets-per-wake can be derived per lane. Recording runs on the lane
// goroutine itself; only aggregate counters are shared.
func (s *liveStageStats) recordTurn(lane laneStage, packets uint64, d time.Duration) {
	if !s.enabled.Load() {
		return
	}
	s.record(lane, packets)
	s.turnNanos[lane].Add(uint64(d))
	s.turns[lane].Add(1)
	metricStageTurnNanos[lane].Add(int64(d))
	metricStageTurns[lane].Add(1)
}
