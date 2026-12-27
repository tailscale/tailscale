// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package fastpathtest

import (
	"sync/atomic"
	"testing"

	"tailscale.com/net/fastpath"
)

// TestDisable checks that offload ends for good.
func TestDisable(t *testing.T) {
	c := New()
	c.SetBlock(fastpath.NoKey, false)
	gen := c.Gen()
	if !c.Learn(gen, "f") {
		t.Fatal("not learned")
	}
	var calls atomic.Int32
	second := make(chan bool)
	c.OnDisable(func() { calls.Add(1); <-second }) // the funcs do not wait for each other
	c.OnDisable(func() { calls.Add(1); close(second) })
	c.Disable()
	c.Disable()
	if got := calls.Load(); got != 2 {
		t.Errorf("%d calls of 2 OnDisable funcs, want 2", got)
	}
	if got := c.Gen(); got != 0 {
		t.Errorf("Gen = %d after Disable, want 0", got)
	}
	if c.Fast("f") || c.Learn(gen, "f") {
		t.Error("a flow is fast after Disable")
	}
}
