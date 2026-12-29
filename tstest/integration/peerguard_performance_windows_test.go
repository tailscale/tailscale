// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard && windows

package integration

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func peerGuardPerfClock(t testing.TB) float64 {
	t.Helper()
	// Windows FILETIME reports process kernel+user CPU time in 100ns ticks.
	return 1e7
}

func peerGuardPerfCPU(t testing.TB, pids ...int) uint64 {
	t.Helper()
	var totalTicks uint64
	for _, pid := range pids {
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
		if err != nil {
			t.Fatalf("OpenProcess(%d): %v", pid, err)
		}
		var creation, exit, kernel, user windows.Filetime
		err = windows.GetProcessTimes(h, &creation, &exit, &kernel, &user)
		windows.CloseHandle(h)
		if err != nil {
			t.Fatalf("GetProcessTimes(%d): %v", pid, err)
		}
		kTicks := (uint64(kernel.HighDateTime) << 32) | uint64(kernel.LowDateTime)
		uTicks := (uint64(user.HighDateTime) << 32) | uint64(user.LowDateTime)
		totalTicks += kTicks + uTicks
	}
	return totalTicks
}

func peerGuardPerfUDPDrops(t testing.TB) uint64 {
	t.Helper()
	var drops uint64
	for _, proto := range []string{"udp", "udpv6"} {
		out, err := exec.Command("netstat", "-s", "-p", proto).Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "Receive Errors") {
				if idx := strings.IndexByte(line, '='); idx >= 0 {
					if n, err := strconv.ParseUint(strings.TrimSpace(line[idx+1:]), 10, 64); err == nil {
						drops += n
					}
				}
			}
		}
	}
	return drops
}
