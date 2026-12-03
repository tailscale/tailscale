// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"tailscale.com/tstest"
	"tailscale.com/types/logger"
)

func TestProfileHostJournalDiscovery(t *testing.T) {
	run := t.TempDir()
	ns := filepath.Join(t.TempDir(), "namespace")
	if path, err := profileHostRecoveryJournal(ns, run); err != nil || path != "" {
		t.Fatal("ordinary startup depended on proc", path, err)
	}
	other := filepath.Join(run, "tailscale-multi-profile-999.recovery.json")
	if err := os.WriteFile(other, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := profileHostRecoveryJournal(ns, run); err == nil {
		t.Fatal("unknown namespace ignored a reservation")
	}
	if err := os.WriteFile(ns, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if path, err := profileHostRecoveryJournal(ns, run); err != nil || path != "" {
		t.Fatal("another namespace blocked ordinary startup", path, err)
	}
	info, err := os.Stat(ns)
	if err != nil {
		t.Fatal(err)
	}
	expected := filepath.Join(run, fmt.Sprintf("tailscale-multi-profile-%d.recovery.json", info.Sys().(*syscall.Stat_t).Ino))
	if err := os.WriteFile(expected, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if path, err := profileHostRecoveryJournal(ns, run); err != nil || path != expected {
		t.Fatal("matching reservation not detected", path, err)
	}
}

func TestProfileHostHandledCleanupDoesNotFallThrough(t *testing.T) {
	tstest.Replace(t, &args.experimentalProfiles, false)
	tstest.Replace(t, &args.cleanUp, true)
	// If startup falls through, this nonexistent config fails before ordinary
	// network cleanup is reachable. The regression never mutates host networking.
	tstest.Replace(t, &args.confFile, filepath.Join(t.TempDir(), "must-not-read.json"))
	called := false
	tstest.Replace(t, &checkProfileHostState, func(logger.Logf) (bool, error) { called = true; return true, nil })
	if err := run(); err != nil || !called {
		t.Fatal("handled cleanup entered ordinary startup", err)
	}
}
