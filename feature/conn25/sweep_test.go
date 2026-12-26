// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime"
	"tailscale.com/types/logger"
	"tailscale.com/types/views"
)

func TestFlowSweeperSleepsWhileEmpty(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ft := NewFlowTable(0)
		go ft.StartExpiredSweeper(ctx)

		var removed int
		addFlow := func() {
			nop := func(*packet.Parsed) {}
			ft.NewFlow(FlowData{
				FromTun:  TupleAndAction{Action: nop},
				FromWG:   TupleAndAction{Action: nop},
				OnRemove: func() { removed++ },
			})
		}
		sweepsIn := func(d time.Duration) int64 {
			synctest.Wait()
			before := ft.sweeps.Load()
			time.Sleep(d)
			synctest.Wait()
			return ft.sweeps.Load() - before
		}

		if got := sweepsIn(10 * time.Hour); got != 0 {
			t.Errorf("never used: %d sweeps in 10 hours, want 0", got)
		}
		for range 2 { // the sweeper has to wake up again each time
			addFlow()
			// Idle for more than 5 minutes at the second sweep, after 6 minutes.
			if got := sweepsIn(DefaultFlowIdleTimeout + DefaultFlowSweepInterval); got != 2 {
				t.Errorf("one flow: %d sweeps until it expired, want 2", got)
			}
			if got := sweepsIn(10 * time.Hour); got != 0 {
				t.Errorf("empty again: %d sweeps in 10 hours, want 0", got)
			}
		}
		if removed != 2 {
			t.Errorf("%d flows removed, want 2", removed)
		}
	})
}

// tickCountClock counts the ticks of its tickers.
type tickCountClock struct {
	tstime.StdClock
	ctx   context.Context
	ticks atomic.Int64
}

func (c *tickCountClock) NewTicker(d time.Duration) (tstime.TickerController, <-chan time.Time) {
	t := time.NewTicker(d)
	ch := make(chan time.Time)
	go func() {
		for {
			select {
			case tick := <-t.C:
				c.ticks.Add(1)
				ch <- tick
			case <-c.ctx.Done():
				return
			}
		}
	}()
	return t, ch
}

func TestTransitIPSweeperSleepsWhileEmpty(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c := newConn25(logger.Discard)
		c.reconfig(&config{
			isConfigured: true,
			ipSets:       ipSets{v4Transit: mustIPSetFromPrefix("0.0.0.0/15")},
		})
		clock := &tickCountClock{ctx: ctx}
		c.connector.clock = clock
		c.connector.startExpirySweeper(ctx)

		ticksIn := func(d time.Duration) int64 {
			synctest.Wait()
			before := clock.ticks.Load()
			time.Sleep(d)
			synctest.Wait()
			return clock.ticks.Load() - before
		}
		if got := ticksIn(10 * time.Hour); got != 0 {
			t.Errorf("no connector: %d ticks in 10 hours, want 0", got)
		}
		for range 2 {
			node := (&tailcfg.Node{ID: 1}).View()
			peer := netip.MustParseAddr("100.101.101.101")
			res := c.connector.handleTransitIPRequest(node, peer, netip.Addr{}, TransitIPRequest{
				TransitIP:     netip.MustParseAddr("0.0.0.1"),
				DestinationIP: netip.MustParseAddr("203.0.113.1"),
			}, views.Slice[tailcfg.ProtoPortRange]{})
			if res.Code != OK {
				t.Fatalf("handleTransitIPRequest: %+v", res)
			}
			if got := ticksIn(connectorTransitIPExpiry + time.Minute); got != 12 {
				t.Errorf("one mapping: %d ticks until it expired, want 12", got)
			}
			if !c.connector.isExpiryQueueEmpty() {
				t.Error("the mapping did not expire")
			}
			if got := ticksIn(10 * time.Hour); got != 0 {
				t.Errorf("empty again: %d ticks in 10 hours, want 0", got)
			}
		}
	})
}
