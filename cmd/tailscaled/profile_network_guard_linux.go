// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"tailscale.com/types/logger"
)

var cleanupProfileHost func(logger.Logf) error

func init() {
	checkProfileHostState = func(logf logger.Logf) (bool, error) {
		path, err := profileHostRecoveryJournal("/proc/self/ns/net", "/run")
		if err != nil {
			return false, err
		}
		if path == "" {
			return false, nil
		}
		if args.cleanUp && cleanupProfileHost != nil {
			// Even a deliberate no-op after service failure is handled here.
			// Stock cleanup must not restore DNS behind the retained journal.
			return true, cleanupProfileHost(logf)
		}
		return false, fmt.Errorf("experimental multi-profile state remains in %s; run the tagged daemon with --experimental-multi-profile --cleanup and the original --state and --statedir before starting a normal daemon", path)
	}
}

// Missing proc namespace metadata must not change ordinary daemon startup when
// there is no experimental reservation. If one exists, fail closed because its
// namespace cannot be established safely.
func profileHostRecoveryJournal(namespacePath, runDir string) (string, error) {
	info, err := os.Stat(namespacePath)
	if err != nil {
		entries, readErr := os.ReadDir(runDir)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return "", readErr
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), "tailscale-multi-profile-") && strings.HasSuffix(entry.Name(), ".recovery.json") {
				return "", fmt.Errorf("cannot determine namespace of experimental recovery state: %w", err)
			}
		}
		return "", nil
	}
	path := filepath.Join(runDir, fmt.Sprintf("tailscale-multi-profile-%d.recovery.json", info.Sys().(*syscall.Stat_t).Ino))
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	return path, nil
}
