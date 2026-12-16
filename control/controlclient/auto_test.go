// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package controlclient

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/health"
	"tailscale.com/net/dnscache"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus/eventbustest"
)

func TestMapRoutineBackoffCanBePaused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		c := &Auto{
			logf:      t.Logf,
			direct:    &Direct{hostinfo: new(tailcfg.Hostinfo)},
			loggedIn:  true,
			mapCtx:    ctx,
			mapCancel: cancel,
			mapDone:   make(chan struct{}),
		}
		defer func() {
			// Cancel directly so cleanup can acquire c.mu even if the
			// backoff incorrectly holds it.
			cancel()
			c.mu.Lock()
			c.closed = true
			c.cancelMapCtxLocked()
			c.cancelAuthCtxLocked()
			for _, ch := range c.unpauseWaiters {
				ch <- false
			}
			c.mu.Unlock()
			<-c.mapDone
		}()

		// The missing server noise key makes PollNetMap fail before any
		// network I/O. Wait until mapRoutine is sleeping in backoff.
		go c.mapRoutine()
		synctest.Wait()

		// A blocked Mutex.Lock is not durably blocked in synctest, so
		// check availability before calling SetPaused.
		if !c.mu.TryLock() {
			t.Fatal("mapRoutine holds the client mutex during backoff")
		}
		c.mu.Unlock()

		start := time.Now()
		c.SetPaused(true)
		synctest.Wait()
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("pausing during backoff advanced time by %v", elapsed)
		}
		c.mu.Lock()
		numWaiters := len(c.unpauseWaiters)
		c.mu.Unlock()
		if numWaiters != 1 {
			t.Fatalf("got %d unpause waiters; want mapRoutine waiting to unpause", numWaiters)
		}
	})
}

type userProfileUpdateObserver struct{}

func (userProfileUpdateObserver) SetControlClientStatus(Client, Status) {}

func (userProfileUpdateObserver) UpdateUserProfiles(map[tailcfg.UserID]tailcfg.UserProfileView) bool {
	return true
}

func TestMapRoutineStateUpdateUserProfilesConcurrentCancelMapCtx(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := &Auto{
		logf:      func(string, ...any) {},
		observer:  userProfileUpdateObserver{},
		mapCtx:    ctx,
		mapCancel: cancel,
		loggedIn:  true,
		inMapPoll: true,
	}
	mrs := mapRoutineState{c: c}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			<-start
			for range 2000 {
				c.mu.Lock()
				c.cancelMapCtxLocked()
				c.mu.Unlock()
			}
		})
	}
	for range 4 {
		wg.Go(func() {
			<-start
			for range 2000 {
				mrs.UpdateUserProfiles(nil)
			}
		})
	}

	close(start)
	wg.Wait()

	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := c.observerQueue.Wait(waitCtx); err != nil {
		t.Fatal(err)
	}
	c.observerQueue.Shutdown()
	c.mapCancel()
}

func TestWaitRetryAfter(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		retryAfter  time.Duration
		cancelAfter time.Duration
		want        time.Duration
	}{
		{
			name:        "returns_on_context_cancellation",
			retryAfter:  time.Minute,
			cancelAfter: time.Second,
			want:        time.Second,
		},
		{
			name:       "returns_on_specified_retry_time",
			retryAfter: time.Minute,
			want:       time.Minute,
		},
		{
			name:       "does_not_exceed_max_wait_time",
			retryAfter: maxRetryWindow + 1,
			want:       maxRetryWindow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				if tt.cancelAfter != 0 {
					time.AfterFunc(tt.cancelAfter, cancel)
				}

				c := &Auto{
					clock: tstime.StdClock{},
					logf:  t.Logf,
				}
				start := time.Now()
				c.waitRetryAfter(ctx, "test", &rateLimitError{retryAfter: tt.retryAfter})
				if got := time.Since(start); got != tt.want {
					t.Errorf("waitRetryAfter; got = %v, want %v", got, tt.want)
				}
			})
		})
	}
}

// TestAuthRoutineCanceledLoginNotReportedToHealth verifies that a login
// attempt that fails after it was canceled, such as when the client is
// paused, is not reported as a login error.
func TestAuthRoutineCanceledLoginNotReportedToHealth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ht := health.NewTracker(eventbustest.NewBus(t))
		ht.SetIPNState("Starting", true)

		// Each login attempt blocks until it receives its result.
		loginErr := make(chan error)
		ctx, cancel := context.WithCancel(t.Context())
		c := &Auto{
			logf: t.Logf,
			direct: &Direct{
				logf:     t.Logf,
				health:   ht,
				hostinfo: new(tailcfg.Hostinfo),
				getMachinePrivKey: func() (key.MachinePrivate, error) {
					return key.MachinePrivate{}, <-loginErr
				},
			},
			loginGoal:  &LoginGoal{},
			authCtx:    ctx,
			authCancel: cancel,
			authDone:   make(chan struct{}),
		}
		defer func() {
			c.mu.Lock()
			c.closed = true
			c.cancelAuthCtxLocked()
			c.mu.Unlock()
			close(loginErr)
			<-c.authDone
		}()
		go c.authRoutine()
		synctest.Wait()

		c.mu.Lock()
		c.cancelAuthCtxLocked()
		c.mu.Unlock()
		loginErr <- errors.New("canceled attempt")
		synctest.Wait()
		if ht.IsUnhealthy(health.LoginStateWarnable) {
			t.Error("canceled login attempt was reported to health")
		}

		loginErr <- errors.New("failed attempt")
		synctest.Wait()
		if !ht.IsUnhealthy(health.LoginStateWarnable) {
			t.Error("failed login attempt was not reported to health")
		}
	})
}

func TestAutoCheckHealth(t *testing.T) {
	t.Run("healthy-leaves-map-poll-untouched", func(t *testing.T) {
		authCtx, authCancel := context.WithCancel(context.Background())
		mapCtx, mapCancel := context.WithCancel(context.Background())
		defer authCancel()
		defer mapCancel()

		c := &Auto{
			logf:       t.Logf,
			direct:     &Direct{logf: t.Logf, dnsCache: &dnscache.Resolver{}},
			loggedIn:   true,
			inMapPoll:  true,
			authCtx:    authCtx,
			authCancel: authCancel,
			mapCtx:     mapCtx,
			mapCancel:  mapCancel,
		}

		c.CheckHealth()

		if authCtx.Err() != nil {
			t.Errorf("healthy authCtx canceled: %v", authCtx.Err())
		}
		if mapCtx.Err() != nil {
			t.Errorf("healthy mapCtx canceled: %v", mapCtx.Err())
		}
	})

	t.Run("unhealthy-wakes-backing-off-routines", func(t *testing.T) {
		authCtx, authCancel := context.WithCancel(context.Background())
		mapCtx, mapCancel := context.WithCancel(context.Background())
		c := &Auto{
			logf:       t.Logf,
			direct:     &Direct{logf: t.Logf, dnsCache: &dnscache.Resolver{}},
			loggedIn:   true,
			inMapPoll:  false,
			loginGoal:  &LoginGoal{},
			authCtx:    authCtx,
			authCancel: authCancel,
			mapCtx:     mapCtx,
			mapCancel:  mapCancel,
		}

		c.CheckHealth()

		if !errors.Is(authCtx.Err(), context.Canceled) {
			t.Errorf("unhealthy authCtx err = %v; want context.Canceled", authCtx.Err())
		}
		if !errors.Is(mapCtx.Err(), context.Canceled) {
			t.Errorf("unhealthy mapCtx err = %v; want context.Canceled", mapCtx.Err())
		}
	})
}
