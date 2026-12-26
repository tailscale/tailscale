// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlclient

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/tstime"
)

// countedConn counts itself as open until it is closed.
type countedConn struct {
	net.Conn
	closed func()
}

func (c *countedConn) Close() error {
	c.closed()
	return c.Conn.Close()
}

// TestPauseClosesConnection checks that nothing keeps the server connected while
// the client is paused, and that the long poll comes back at once after it.
func TestPauseClosesConnection(t *testing.T) {
	tc := new(testcontrol.Server)
	d := newDirectForTestControl(t, tc)

	var dials, open atomic.Int32
	base := d.dialer
	d.dialer = &tsdial.Dialer{} // for the Noise client only
	d.dialer.SetNetMon(netmon.NewStatic())
	d.dialer.SetSystemDialerForTest(func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := base.SystemDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		dials.Add(1)
		open.Add(1)
		return &countedConn{c, sync.OnceFunc(func() { open.Add(-1) })}, nil
	})

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := d.TryLogin(ctx, LoginDefault); err != nil {
		t.Fatalf("TryLogin: %v", err)
	}

	c := &Auto{
		direct:     d,
		clock:      tstime.StdClock{},
		logf:       t.Logf,
		loggedIn:   true,
		updateCh:   make(chan struct{}, 1),
		authDone:   make(chan struct{}),
		mapDone:    make(chan struct{}),
		updateDone: make(chan struct{}),
	}
	c.authCtx, c.authCancel = context.WithCancel(context.Background())
	c.mapCtx, c.mapCancel = context.WithCancel(context.Background())
	c.start()
	defer c.Shutdown()

	await := func(what string, cond func() bool) {
		t.Helper()
		if err := tstest.WaitFor(10*time.Second, func() error {
			if !cond() {
				return context.DeadlineExceeded
			}
			return nil
		}); err != nil {
			t.Fatalf("%s: %d open connections, %d polls, %d dials", what, open.Load(), tc.InServeMap(), dials.Load())
		}
	}
	for i := range int32(2) {
		start := time.Now()
		await("running", func() bool { return tc.InServeMap() == 1 && open.Load() == 1 })
		if d := time.Since(start); i > 0 && d > 2*time.Second {
			t.Errorf("the long poll came back after %v", d)
		}
		c.SetPaused(true)
		await("paused", func() bool { return tc.InServeMap() == 0 && open.Load() == 0 })
		time.Sleep(3 * time.Second)
		if got, want := dials.Load(), i+1; got != want || open.Load() != 0 {
			t.Fatalf("paused: %d dials, want %d; %d open connections, want 0", got, want, open.Load())
		}
		if i == 0 {
			c.SetPaused(false)
		}
	}

	// A logout during the pause works and leaves no connection behind.
	if err := c.Logout(ctx); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if got := dials.Load(); got != 3 {
		t.Errorf("after the logout: %d dials, want 3", got)
	}
	await("after the logout", func() bool { return open.Load() == 0 })
}
