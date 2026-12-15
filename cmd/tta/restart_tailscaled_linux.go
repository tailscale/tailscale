// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func init() {
	restartTailscaled = restartTailscaledLinux
	stopTailscaled = stopTailscaledLinux
}

// restartTailscaledLinux finds the tailscaled process by walking /proc and
// sends it SIGKILL. On gokrazy, the supervisor will restart tailscaled within
// a few seconds. The PID of the process that was killed is returned.
func restartTailscaledLinux() (int, error) {
	proc, err := findTailscaled()
	if err != nil {
		return 0, err
	}
	if err := proc.Kill(); err != nil {
		return 0, fmt.Errorf("killing tailscaled pid %d: %w", proc.Pid, err)
	}
	return proc.Pid, nil
}

// stopTailscaledLinux finds the tailscaled process by walking /proc, sends it
// SIGTERM and waits for it to exit. Gokrazy doesn't restart a process that
// exits successfully. The PID of the process that was stopped is returned.
func stopTailscaledLinux(ctx context.Context) (int, error) {
	proc, err := findTailscaled()
	if err != nil {
		return 0, err
	}
	pid := proc.Pid
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		return 0, fmt.Errorf("terminating tailscaled pid %d: %w", pid, err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		err := proc.Signal(syscall.Signal(0)) // signal 0 to check for process existence
		if errors.Is(err, os.ErrProcessDone) {
			return pid, nil
		}
		if err != nil {
			return 0, fmt.Errorf("checking tailscaled pid %d: %w", pid, err)
		}
		select {
		case <-ctx.Done():
			return 0, fmt.Errorf("tailscaled pid %d still running after SIGTERM: %w", pid, ctx.Err())
		case <-ticker.C:
		}
	}
}

func findTailscaled() (*os.Process, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		comm, err := os.ReadFile("/proc/" + e.Name() + "/comm")
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(comm)) != "tailscaled" {
			continue
		}
		return os.FindProcess(pid)
	}
	return nil, fmt.Errorf("tailscaled process not found in /proc")
}
