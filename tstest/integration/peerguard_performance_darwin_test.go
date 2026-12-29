// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build peerguard && darwin

package integration

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func peerGuardPerfClock(t testing.TB) float64 {
	t.Helper()
	return 1000.0 // milliseconds
}

func peerGuardPerfCPU(t testing.TB, pids ...int) uint64 {
	t.Helper()
	if len(pids) == 0 {
		return 0
	}
	pidStrs := make([]string, len(pids))
	for i, pid := range pids {
		pidStrs[i] = strconv.Itoa(pid)
	}
	out, err := exec.Command("ps", "-o", "time=", "-p", strings.Join(pidStrs, ",")).Output()
	if err != nil {
		t.Fatalf("ps -o time=: %v", err)
	}
	var totalMS uint64
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		totalMS += parseDarwinPSTimeMS(t, s)
	}
	return totalMS
}

// parseDarwinPSTimeMS parses macOS ps time format: [HH:]MM:SS.cc into milliseconds.
func parseDarwinPSTimeMS(t testing.TB, s string) uint64 {
	t.Helper()
	parts := strings.Split(s, ":")
	var hours, mins uint64
	var secStr string
	switch len(parts) {
	case 2:
		var err error
		mins, err = strconv.ParseUint(parts[0], 10, 64)
		if err != nil {
			t.Fatalf("parse ps mins %q: %v", s, err)
		}
		secStr = parts[1]
	case 3:
		var err error
		hours, err = strconv.ParseUint(parts[0], 10, 64)
		if err != nil {
			t.Fatalf("parse ps hours %q: %v", s, err)
		}
		mins, err = strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			t.Fatalf("parse ps mins %q: %v", s, err)
		}
		secStr = parts[2]
	default:
		t.Fatalf("unexpected ps time format %q", s)
	}
	secs, err := strconv.ParseFloat(secStr, 64)
	if err != nil {
		t.Fatalf("parse ps secs %q: %v", s, err)
	}
	return ((hours*60+mins)*60)*1000 + uint64(secs*1000+0.5)
}

func peerGuardPerfUDPDrops(t testing.TB) uint64 {
	t.Helper()
	out, err := exec.Command("netstat", "-s", "-p", "udp").Output()
	if err != nil {
		return 0
	}
	var drops uint64
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "dropped due to full socket buffers") {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				if n, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					drops += n
				}
			}
		}
	}
	return drops
}
