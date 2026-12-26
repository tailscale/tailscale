// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package conn25

import (
	"testing"

	"tailscale.com/net/fastpath"
	"tailscale.com/net/fastpath/fastpathtest"
	"tailscale.com/net/tstun"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
)

// TestFastPathBlocked checks that no packet bypasses the tun hooks from before a
// config is stored until after it is gone.
func TestFastPathBlocked(t *testing.T) {
	fp := fastpathtest.New()
	tun := tstun.Wrap(logger.Discard, tstun.NewFake(), new(usermetric.Registry), eventbustest.NewBus(t))
	defer tun.Close()
	tun.SetFastPath(fp)
	fp.SetBlock(fastpath.NoKey, false)

	c := newConn25(logger.Discard)
	c.setPacketObserver = func(on bool, store func()) {
		tun.SetFastPathObserver(fastpath.Conn25, on, func() {
			if fp.Blocked()&fastpath.Conn25 == 0 {
				t.Error("not blocked while the config changes")
			}
			store()
		})
	}
	if !fp.Learn(fp.Gen(), "flow") {
		t.Fatal("not learned")
	}
	c.reconfig(&config{isConfigured: true, ipSets: emptyIPSets()})
	if fp.Blocked() != fastpath.Conn25 || fp.Fast("flow") {
		t.Errorf("configured: blocked = %v, fast = %v", fp.Blocked(), fp.Fast("flow"))
	}
	c.reconfig(&config{})
	if fp.Blocked() != 0 {
		t.Errorf("not configured: blocked = %v", fp.Blocked())
	}
}
