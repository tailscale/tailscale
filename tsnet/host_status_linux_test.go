// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"encoding/json"
	"strings"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tsd"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/wgengine"
)

func TestHostNetworkStatusBackend(t *testing.T) {
	newProfileServer := func(t *testing.T, id ipn.ProfileID, name string) *Server {
		t.Helper()
		st := new(mem.Store)
		profile := ipn.LoginProfile{
			ID:   id,
			Name: name,
			Key:  ipn.StateKey("profile-" + string(id)),
		}
		prefs := ipn.NewPrefs()
		prefs.WantRunning = false
		for k, v := range map[ipn.StateKey]any{
			ipn.KnownProfilesStateKey: map[ipn.ProfileID]ipn.LoginProfile{id: profile},
			profile.Key:               prefs,
		} {
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.WriteState(k, raw); err != nil {
				t.Fatal(err)
			}
		}
		if err := st.WriteState(ipn.CurrentProfileStateKey, []byte(profile.Key)); err != nil {
			t.Fatal(err)
		}
		sys := tsd.NewSystem()
		sys.Set(st)
		eng, err := wgengine.NewFakeUserspaceEngine(logger.Discard, sys.Set, sys.HealthTracker.Get(), sys.UserMetricsRegistry(), sys.Bus.Get())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(eng.Close)
		sys.Set(eng)
		lb, err := ipnlocal.NewLocalBackend(logger.Discard, logid.PublicID{}, sys, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(lb.Shutdown)
		return &Server{lb: lb}
	}

	home := newProfileServer(t, "4322", "personal")
	work := newProfileServer(t, "b57d", "work")
	dupA := newProfileServer(t, "c111", "shared")
	dupB := newProfileServer(t, "c222", "shared")

	h := &hostNetwork{}
	n := &Network{
		members: []*networkMember{
			{server: home},
			{server: work},
			{server: dupA},
			{server: dupB},
		},
		pending: []networkPendingClaim{
			{id: "pend"},
		},
	}
	h.network.store(n)

	got, err := h.StatusBackend("4322")
	if err != nil || got != home.lb {
		t.Fatalf("StatusBackend(4322) = (%p, %v), want (%p, nil)", got, err, home.lb)
	}
	got, err = h.StatusBackend("b57d")
	if err != nil || got != work.lb {
		t.Fatalf("StatusBackend(b57d) = (%p, %v), want (%p, nil)", got, err, work.lb)
	}
	got, err = h.StatusBackend("work")
	if err != nil || got != work.lb {
		t.Fatalf("StatusBackend(work) = (%p, %v), want (%p, nil)", got, err, work.lb)
	}
	if _, err := h.StatusBackend("shared"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("StatusBackend(shared) err = %v, want ambiguous", err)
	}
	if _, err := h.StatusBackend("pend"); err == nil || !strings.Contains(err.Error(), "awaiting restoration") {
		t.Fatalf("StatusBackend(pend) err = %v, want awaiting restoration", err)
	}
	if _, err := h.StatusBackend("unknown"); err == nil || !strings.Contains(err.Error(), "not attached") {
		t.Fatalf("StatusBackend(unknown) err = %v, want not attached", err)
	}
}
