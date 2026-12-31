// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
	"tailscale.com/util/set"
)

func TestDisableProcessGlobalNetNSConfig(t *testing.T) {
	t.Cleanup(func() {
		netns.SetBindToInterfaceByRoute(t.Logf, false)
		netns.SetDisableBindConnToInterface(t.Logf, false)
		netns.SetDisableBindConnToInterfaceAppleExt(t.Logf, false)
	})

	// Establish a known baseline set by the "primary" backend.
	netns.SetBindToInterfaceByRoute(t.Logf, true)
	netns.SetDisableBindConnToInterface(t.Logf, true)

	var (
		mu   sync.Mutex
		logs []string
	)
	captureLogf := func(format string, args ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		mu.Unlock()
	}

	b := newTestBackend(t)
	b.logf = captureLogf
	b.SetDisableProcessGlobalNetNSConfig(true)
	if !b.DisableProcessGlobalNetNSConfig() {
		t.Fatal("DisableProcessGlobalNetNSConfig() = false, want true")
	}

	// Apply a netmap with no capabilities; if process-global netns config were
	// NOT disabled, this would flip bindToInterfaceByRoute and
	// disableBindConnToInterface back to false and emit netns change logs.
	b.mu.Lock()
	b.setNetMapLocked(&netmap.NetworkMap{
		SelfNode: (&tailcfg.Node{ID: 1}).View(),
		AllCaps:  set.Set[tailcfg.NodeCapability]{},
	})
	b.mu.Unlock()

	mu.Lock()
	for _, line := range logs {
		if strings.Contains(line, "netns: bindToInterfaceByRoute") || strings.Contains(line, "netns: disableBindConnToInterface") {
			mu.Unlock()
			t.Fatalf("secondary backend clobbered process-wide netns flag: %s", line)
		}
	}
	mu.Unlock()

	// Verify baseline flags are still true (setting them to true again must not log a change).
	changed := false
	checkLogf := func(format string, args ...any) {
		if strings.Contains(fmt.Sprintf(format, args...), "changed to") {
			changed = true
		}
	}
	netns.SetBindToInterfaceByRoute(checkLogf, true)
	netns.SetDisableBindConnToInterface(checkLogf, true)
	if changed {
		t.Fatal("expected process-wide netns flags to remain true after secondary backend SetNetMap")
	}
}
