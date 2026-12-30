// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package driveimpl

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"tailscale.com/drive"
)

func TestUserServerCloseTerminatesChildProcess(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skipf("can't determine current user: %v", err)
	}

	tests := []struct {
		name      string
		termGrace time.Duration
		script    func(pidFile string) string
	}{
		{
			name: "same_process_group",
			script: func(pidFile string) string {
				return fmt.Sprintf(`#!/bin/sh
sleep 60 </dev/null >/dev/null 2>&1 &
child=$!
printf '%%s\n' "$child" > %q
printf 'tok|127.0.0.1:1\n'
wait "$child"
`, pidFile)
			},
		},
		{
			name: "wrapper_forwards_sigterm",
			script: func(pidFile string) string {
				// Simulates a wrapper such as sudo (with use_pty) or su that
				// spawns serve-taildrive in its own session and relies on
				// receiving SIGTERM to terminate its child.
				return fmt.Sprintf(`#!/bin/sh
trap 'kill -TERM "$child" 2>/dev/null; wait "$child" 2>/dev/null; exit 0' TERM
if command -v setsid >/dev/null 2>&1; then
	setsid sleep 60 </dev/null >/dev/null 2>&1 &
else
	sleep 60 </dev/null >/dev/null 2>&1 &
fi
child=$!
printf '%%s\n' "$child" > %q
printf 'tok|127.0.0.1:1\n'
wait "$child"
`, pidFile)
			},
		},
		{
			name:      "sigkill_escalation",
			termGrace: 100 * time.Millisecond,
			script: func(pidFile string) string {
				// Child ignores SIGTERM; Close must escalate to SIGKILL on the
				// process group after the grace period.
				return fmt.Sprintf(`#!/bin/sh
trap '' TERM
(trap '' TERM; exec sleep 60 </dev/null >/dev/null 2>&1) &
child=$!
printf '%%s\n' "$child" > %q
printf 'tok|127.0.0.1:1\n'
wait "$child"
`, pidFile)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pidFile := filepath.Join(dir, "child.pid")
			wrapper := filepath.Join(dir, "wrapper.sh")
			if err := os.WriteFile(wrapper, []byte(tc.script(pidFile)), 0o755); err != nil {
				t.Fatalf("write wrapper: %v", err)
			}

			srv := &userServer{
				logf:       t.Logf,
				username:   u.Username,
				executable: wrapper,
				termGrace:  tc.termGrace,
				shares: []*drive.Share{
					{Name: "test", Path: dir, As: u.Username},
				},
			}
			go srv.runLoop()
			t.Cleanup(func() {
				_ = srv.Close()
			})

			// Wait until the server has reported its address and recorded the child PID.
			var childPID int
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				srv.mu.RLock()
				addr := srv.tokenAndAddr
				srv.mu.RUnlock()
				if addr != "" {
					if data, err := os.ReadFile(pidFile); err == nil {
						if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 0 {
							childPID = pid
							break
						}
					}
				}
				time.Sleep(20 * time.Millisecond)
			}
			if childPID == 0 {
				t.Fatal("timed out waiting for userServer child process to start")
			}
			t.Cleanup(func() {
				_ = syscall.Kill(childPID, syscall.SIGKILL)
			})

			if err := syscall.Kill(childPID, 0); err != nil {
				t.Fatalf("expected child pid %d to be running before Close: %v", childPID, err)
			}

			if err := srv.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			// Verify that the spawned child process terminates promptly after Close.
			waitDeadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(waitDeadline) {
				err := syscall.Kill(childPID, 0)
				if errors.Is(err, syscall.ESRCH) {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Fatalf("child pid %d is still alive after userServer.Close()", childPID)
		})
	}
}
