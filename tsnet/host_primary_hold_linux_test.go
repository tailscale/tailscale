// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/tstest"
)

func assertHostPrimaryHeld(t *testing.T, ctx context.Context, client *local.Client) {
	t.Helper()
	for _, action := range []struct {
		name string
		call func(context.Context) error
	}{{"switch", client.SwitchToEmptyProfile}, {"logout", client.Logout}, {"reauthenticate", client.StartLoginInteractive}} {
		if err := action.call(ctx); err == nil {
			t.Fatalf("final secondary detach allowed host primary to %s", action.name)
		}
	}
	// Non-identity preferences remain editable while held. The fixtures start
	// their primary without subnet acceptance; enable it before advertising
	// the new route whose persisted ownership we check below.
	if _, err := client.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true}); err != nil {
		t.Fatal("held primary could not accept client routes", err)
	}
}

// Inspect only public ownership in the private fixture's on-disk state. A new
// control update after the final detach must remain durable for cold startup.
func assertHostPrimaryClaimUpdated(t *testing.T, state string, primary ipn.ProfileID, route netip.Prefix, zone string) {
	t.Helper()
	if err := tstest.WaitFor(5*time.Second, func() error {
		raw, err := os.ReadFile(state)
		if err != nil {
			return err
		}
		var values map[ipn.StateKey][]byte
		if err := json.Unmarshal(raw, &values); err != nil {
			return err
		}
		for key, raw := range values {
			if !strings.HasPrefix(string(key), "_profile-network-"+string(primary)+"-") {
				continue
			}
			var config ipnlocal.ProfileNetworkConfig
			if err := json.Unmarshal(raw, &config); err != nil {
				return err
			}
			claim := config.Claims[primary]
			if config.Primary == primary && len(config.Secondary) == 0 && claim.DNSKnown && slices.Contains(claim.Routes, route) && slices.Contains(claim.Domains, zone) {
				return nil
			}
		}
		return errors.New("primary-only ownership update not persisted after final detach")
	}); err != nil {
		t.Fatal(err)
	}
}
