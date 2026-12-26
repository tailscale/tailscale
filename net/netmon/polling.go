// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows && !darwin

package netmon

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/types/logger"
)

func newPollingMon(logf logger.Logf, m *Monitor) (osMon, error) {
	return &pollingMon{
		logf: logf,
		m:    m,
		stop: make(chan struct{}),

		pauseChange: make(chan struct{}, 1),
	}, nil
}

// pollingMon is a bad but portable implementation of the link monitor
// that works by polling the interface state every 10 seconds, in lieu
// of anything to subscribe to.
type pollingMon struct {
	logf logger.Logf
	m    *Monitor

	closeOnce sync.Once
	stop      chan struct{}

	paused      atomic.Bool
	pauseChange chan struct{} // buffered 1; readable after a change of paused
}

// setPaused stops or restarts the polling. A restart does not poll at once: on
// Android the state would differ by our own tun device, which looks like a
// major link change and makes magicsock rebind on each resume.
func (pm *pollingMon) setPaused(v bool) {
	if pm.paused.Swap(v) == v {
		return
	}
	select {
	case pm.pauseChange <- struct{}{}:
	default:
	}
}

func (pm *pollingMon) Close() error {
	pm.closeOnce.Do(func() {
		close(pm.stop)
	})
	return nil
}

func (pm *pollingMon) isCloudRun() bool {
	// https: //cloud.google.com/run/docs/reference/container-contract#env-vars
	if os.Getenv("K_REVISION") == "" || os.Getenv("K_CONFIGURATION") == "" ||
		os.Getenv("K_SERVICE") == "" || os.Getenv("PORT") == "" {
		return false
	}
	vers, err := os.ReadFile("/proc/version")
	if err != nil {
		pm.logf("Failed to read /proc/version: %v", err)
		return false
	}
	return string(bytes.TrimSpace(vers)) == "Linux version 4.4.0 #1 SMP Sun Jan 10 15:06:54 PST 2016"
}

// interval returns the time between two polls.
func (pm *pollingMon) interval() time.Duration {
	if runtime.GOOS == "android" {
		// We'll have Android notify the link monitor to wake up earlier,
		// so this can go very slowly there, to save battery.
		// https://github.com/tailscale/tailscale/issues/1427
		return 10 * time.Minute
	}
	if pm.isCloudRun() {
		// Cloud Run routes never change at runtime. the containers are killed within
		// 15 minutes by default, set the interval long enough to be effectively infinite.
		pm.logf("monitor polling: Cloud Run detected, reduce polling interval to 24h")
		return 24 * time.Hour
	}
	return 10 * time.Second
}

func (pm *pollingMon) Receive() (message, error) {
	d := pm.interval()
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		if pm.paused.Load() {
			timer.Stop()
		}
		select {
		case <-pm.pauseChange:
			if !pm.paused.Load() {
				timer.Reset(d)
			}
		case <-timer.C:
			return unspecifiedMessage{}, nil
		case <-pm.stop:
			return nil, errors.New("stopped")
		}
	}
}
