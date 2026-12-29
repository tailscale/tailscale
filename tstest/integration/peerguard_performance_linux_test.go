// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard && linux

package integration

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func peerGuardPerfClock(t testing.TB) float64 {
	t.Helper()
	clockOut, err := exec.Command("getconf", "CLK_TCK").Output()
	if err != nil {
		t.Fatal(err)
	}
	clock, err := strconv.ParseFloat(strings.TrimSpace(string(clockOut)), 64)
	if err != nil || clock <= 0 {
		t.Fatal("invalid process clock tick frequency")
	}
	return clock
}

func peerGuardPerfCPU(t testing.TB, pids ...int) uint64 {
	t.Helper()
	var ticks uint64
	for _, pid := range pids {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			t.Fatal(err)
		}
		// comm is parenthesized and may contain spaces. The suffix starts at
		// field 3, making utime/stime (fields 14/15) indices 11/12.
		fields := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
		if len(fields) < 13 {
			t.Fatal("short /proc stat")
		}
		for _, s := range fields[11:13] {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			ticks += n
		}
	}
	return ticks
}

// These are host-wide kernel counters, not per-peer data-loss counters. The
// measurement runs alone; report them separately rather than subtracting them
// from delivered TCP bytes or claiming they identify which socket dropped.
func peerGuardPerfUDPDrops(t testing.TB) uint64 {
	t.Helper()
	var drops uint64
	b, err := os.ReadFile("/proc/net/snmp")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "Udp:") || i+1 >= len(lines) {
			continue
		}
		keys, values := strings.Fields(line), strings.Fields(lines[i+1])
		if len(keys) != len(values) {
			continue
		}
		for j, key := range keys {
			if key == "RcvbufErrors" {
				n, err := strconv.ParseUint(values[j], 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				drops += n
			}
		}
		break
	}
	b, err = os.ReadFile("/proc/net/snmp6")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "Udp6RcvbufErrors" {
			n, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			drops += n
		}
	}
	return drops
}
