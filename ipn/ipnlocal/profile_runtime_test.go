// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/persist"
	"tailscale.com/util/syspolicy/pkey"
	"tailscale.com/util/syspolicy/policytest"
)

func runtimeTestProfiles(t *testing.T) (*LocalBackend, []ipn.LoginProfileView) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Linux profile runtimes")
	}
	b := newTestBackend(t)
	b.mu.Lock()
	defer b.mu.Unlock()
	var profiles []ipn.LoginProfileView
	for i := 1; i <= 3; i++ {
		b.pm.SwitchToNewProfile()
		p := ipn.NewPrefs()
		p.ControlURL = fmt.Sprintf("http://127.0.0.1:%d", 1000+i)
		p.Persist = &persist.Persist{NodeID: tailcfg.StableNodeID(fmt.Sprint(i)), PrivateNodeKey: key.NewNode(), UserProfile: tailcfg.UserProfile{ID: tailcfg.UserID(i), LoginName: fmt.Sprintf("user%d", i)}}
		if err := b.pm.SetPrefs(p.View(), ipn.NetworkProfile{}); err != nil {
			t.Fatal(err)
		}
		profiles = append(profiles, b.pm.CurrentProfile())
	}
	if _, _, err := b.pm.SwitchToProfile(profiles[0]); err != nil {
		t.Fatal(err)
	}
	mk, _ := key.NewMachine().MarshalText()
	if err := b.pm.store.WriteState(ipn.MachineKeyStateKey, mk); err != nil {
		t.Fatal(err)
	}
	return b, profiles
}

func TestProfileRuntimeScopedStateAndGuards(t *testing.T) {
	b, profiles := runtimeTestProfiles(t)
	home, work := profiles[0], profiles[1]
	if _, err := b.AcquireProfile(home.ID()); !errors.Is(err, ErrProfileInUse) {
		t.Fatal("leased current profile", err)
	}
	r, err := b.AcquireProfile(work.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := b.AcquireProfile(work.ID()); !errors.Is(err, ErrProfileInUse) {
		t.Fatal("duplicate writer allowed", err)
	}
	if _, err := r.ReadState(home.Key()); !errors.Is(err, ipn.ErrStateNotExist) {
		t.Fatal("read foreign prefs", err)
	}
	if err := r.WriteState(home.Key(), []byte("overwrite")); !errors.Is(err, ErrProfileInUse) {
		t.Fatal("wrote foreign prefs", err)
	}
	machine, err := r.ReadState(ipn.MachineKeyStateKey)
	if err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(machine)
	machine[0] ^= 0xff
	b.mu.Lock()
	unchanged, _ := b.pm.store.ReadState(ipn.MachineKeyStateKey)
	b.mu.Unlock()
	if !bytes.Equal(original, unchanged) {
		t.Fatal("scoped read exposed mutable shared machine-key storage")
	}
	if err := r.WriteState(ipn.MachineKeyStateKey, nil); !errors.Is(err, ErrProfileInUse) {
		t.Fatal("cleared shared machine key", err)
	}
	if err := r.WriteState(ipn.CurrentProfileStateKey, []byte(home.Key())); !errors.Is(err, ErrProfileInUse) {
		t.Fatal("changed global selection", err)
	}
	worker, err := newProfileManagerWithGOOS(r, logger.Discard, b.health, "linux")
	if err != nil {
		t.Fatal(err)
	}
	if worker.CurrentProfile().ID() != work.ID() || len(worker.Profiles()) != 1 {
		t.Fatal("scope exposed other profiles")
	}
	before := worker.CurrentPrefs().Persist().PrivateNodeKey()
	p := worker.CurrentPrefs().AsStruct()
	p.Hostname = "work-updated"
	p.RouteAll = true
	if err := worker.SetPrefs(p.View(), work.NetworkProfile()); err != nil {
		t.Fatal(err)
	}
	var mk []byte
	func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		stored, err := b.pm.ProfilePrefs(work.ID())
		if err != nil || stored.Hostname() != "work-updated" || !stored.Persist().PrivateNodeKey().Equal(before) {
			t.Fatal("prefs did not round-trip through original store", err)
		}
		if b.pm.CurrentProfile().ID() != home.ID() || len(b.pm.Profiles()) != 3 {
			t.Fatal("catalog or primary changed")
		}
		if _, _, err := b.pm.SwitchToProfile(work); !errors.Is(err, ErrProfileInUse) {
			t.Fatal("switched into active profile", err)
		}
		if err := b.pm.DeleteProfile(work.ID()); !errors.Is(err, ErrProfileInUse) {
			t.Fatal("deleted active profile", err)
		}
		if err := b.pm.DeleteAllProfilesForUser(); !errors.Is(err, ErrProfileInUse) {
			t.Fatal("partial bulk deletion allowed", err)
		}
		mk, _ = b.pm.store.ReadState(ipn.MachineKeyStateKey)
	}()
	if err := b.ResetAuth(); !errors.Is(err, ErrProfileInUse) {
		t.Fatal("reset active profile auth", err)
	}
	b.mu.Lock()
	after, _ := b.pm.store.ReadState(ipn.MachineKeyStateKey)
	b.mu.Unlock()
	if !bytes.Equal(mk, after) {
		t.Fatal("failed reset modified shared machine key")
	}
	if _, _, err := worker.SwitchToProfile(home); !errors.Is(err, ErrProfileInUse) {
		t.Fatal("pinned runtime switched identity", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadState(work.Key()); err == nil {
		t.Fatal("closed lease still readable")
	}
	again, err := b.AcquireProfile(work.ID())
	if err != nil {
		t.Fatal("reservation not released", err)
	}
	_ = again.Close()
}

func TestProfileRuntimeEquivalentControlRealm(t *testing.T) {
	b, profiles := runtimeTestProfiles(t)
	work := profiles[1]
	b.mu.Lock()
	prefs, err := b.pm.ProfilePrefs(work.ID())
	if err != nil {
		b.mu.Unlock()
		t.Fatal(err)
	}
	updated := prefs.AsStruct()
	updated.ControlURL = ipn.DefaultControlURL
	work, err = b.pm.setProfilePrefs(work.AsStruct(), updated.View(), work.NetworkProfile())
	b.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	r, err := b.AcquireProfile(work.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, realm := range []string{"https://login.tailscale.com", "", ipn.DefaultControlURL, "https://other.invalid"} {
		p := work.AsStruct()
		p.ControlURL = realm
		raw, err := json.Marshal(map[ipn.ProfileID]*ipn.LoginProfile{p.ID: p})
		if err != nil {
			t.Fatal(err)
		}
		err = r.WriteState(ipn.KnownProfilesStateKey, raw)
		if realm == "https://other.invalid" {
			if !errors.Is(err, ErrProfileInUse) {
				t.Fatal("runtime changed control realms", err)
			}
		} else if err != nil {
			t.Fatal("equivalent realm rejected by scoped catalog", err)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if got := b.pm.knownProfiles[work.ID()].ControlURL(); got != ipn.DefaultControlURL {
		t.Fatal("failed realm change altered catalog authority", got)
	}
}

func TestProfileRuntimeConcurrentCatalogUpdates(t *testing.T) {
	b, profiles := runtimeTestProfiles(t)
	var wg sync.WaitGroup
	for _, profile := range profiles[1:] {
		r, err := b.AcquireProfile(profile.ID())
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		wg.Go(func() {
			for i := 0; i < 20; i++ {
				p := profile.AsStruct()
				p.Name = fmt.Sprintf("updated-%d", i)
				bs, _ := json.Marshal(map[ipn.ProfileID]*ipn.LoginProfile{p.ID: p})
				if err := r.WriteState(ipn.KnownProfilesStateKey, bs); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.pm.knownProfiles) != 3 {
		t.Fatal("lost catalog entry")
	}
	for _, p := range profiles[1:] {
		if b.pm.knownProfiles[p.ID()].Name() != "updated-19" {
			t.Fatal("lost independent metadata update")
		}
	}
}

func TestProfileRuntimePrimaryHoldAndShutdown(t *testing.T) {
	b, profiles := runtimeTestProfiles(t)
	release, err := b.HoldCurrentProfile()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.NewProfile(); !errors.Is(err, ErrProfileInUse) {
		t.Fatal("replaced held primary", err)
	}
	if err := b.SwitchProfile(profiles[1].ID()); !errors.Is(err, ErrProfileInUse) {
		t.Fatal("switched held primary", err)
	}
	release()
	release()
	r, err := b.AcquireProfile(profiles[1].ID())
	if err != nil {
		t.Fatal(err)
	}
	var called atomic.Bool
	if err := r.SetCloseFunc(func() error { _ = b.ListProfiles(); called.Store(true); return nil }); err != nil {
		t.Fatal(err)
	}
	b.Shutdown()
	if !called.Load() {
		t.Fatal("parent shutdown did not close child runtime")
	}
	if _, err := r.ReadState(profiles[1].Key()); err == nil {
		t.Fatal("shutdown lease still active")
	}
}

func TestProfileHostRejectsUnsupportedPrefs(t *testing.T) {
	b, _ := runtimeTestProfiles(t)
	b.SetExperimentalHostMode()
	before := b.Prefs()
	for _, masked := range []*ipn.MaskedPrefs{
		{Prefs: ipn.Prefs{ExitNodeID: "exit"}, ExitNodeIDSet: true},
		{Prefs: ipn.Prefs{AutoExitNode: "any"}, AutoExitNodeSet: true},
		{Prefs: ipn.Prefs{AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}, AdvertiseRoutesSet: true},
		{Prefs: ipn.Prefs{AppConnector: ipn.AppConnectorPrefs{Advertise: true}}, AppConnectorSet: true},
	} {
		if _, err := b.EditPrefs(masked); err == nil {
			t.Fatal("unsupported host prefs accepted")
		}
		if !b.Prefs().Equals(before) {
			t.Fatal("rejected host prefs were persisted")
		}
	}
}

func TestProfileNetworkDeletionClearsSavedSelection(t *testing.T) {
	b, profiles := runtimeTestProfiles(t)
	home, work, other := profiles[0].ID(), profiles[1].ID(), profiles[2].ID()
	config := ProfileNetworkConfig{
		Primary: home, Secondary: []ipn.ProfileID{work, other}, Preferred: work,
		Claims: map[ipn.ProfileID]ProfileNetworkClaim{work: {Routes: []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32")}}},
	}
	if err := b.SaveProfileNetworkConfig(config); err != nil {
		t.Fatal(err)
	}
	if err := b.DeleteProfile(work); err != nil {
		t.Fatal(err)
	}
	got, err := b.ProfileNetworkConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got.Primary != home || got.Preferred != home || len(got.Secondary) != 1 || got.Secondary[0] != other || len(got.Claims) != 0 {
		t.Fatalf("deleted identity retained in saved selection: %+v", got)
	}
	if err := b.DeleteProfile(home); err != nil {
		t.Fatal(err)
	}
	got, err = b.ProfileNetworkConfig()
	if err != nil || got.Primary != "" || len(got.Secondary) != 0 {
		t.Fatalf("deleted primary retained: %+v, %v", got, err)
	}
	// A cleared config must not prevent later ordinary profile deletion.
	if err := b.DeleteProfile(other); err != nil {
		t.Fatal(err)
	}
}

func TestProfileHostRejectsEffectiveExitPolicy(t *testing.T) {
	for _, expression := range []string{"exit-id", "auto:any"} {
		t.Run(expression, func(t *testing.T) {
			b := newTestBackend(t, policytest.Config{pkey.ExitNodeID: expression})
			b.SetExperimentalHostMode()
			before := b.Prefs()
			if _, err := b.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{Hostname: "policy-test"}, HostnameSet: true}); err == nil {
				t.Fatal("effective exit policy accepted")
			}
			if !b.Prefs().Equals(before) {
				t.Fatal("unsupported policy persisted")
			}
			if err := b.Start(ipn.Options{UpdatePrefs: before.AsStruct()}); err == nil {
				t.Fatal("Start accepted effective exit policy")
			}
			if !b.Prefs().Equals(before) {
				t.Fatal("Start persisted unsupported policy")
			}
			if b.ExperimentalHostNetworkError() == nil {
				t.Fatal("unsupported effective policy not reported")
			}
		})
	}
}

func TestProfileNetworkSelectionsBelongToPrimary(t *testing.T) {
	b, profiles := runtimeTestProfiles(t)
	a, c := profiles[0], profiles[2]
	work := profiles[1].ID()
	group := ProfileNetworkConfig{Primary: a.ID(), Secondary: []ipn.ProfileID{work}, Preferred: work}
	legacy, err := json.Marshal(group)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.pm.store.WriteState(profileNetworkStateKey, legacy); err != nil {
		t.Fatal(err)
	}
	switchTo := func(p ipn.LoginProfileView) {
		t.Helper()
		b.mu.Lock()
		_, _, err := b.pm.SwitchToProfile(p)
		b.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(primary ipn.ProfileID, secondary []ipn.ProfileID) {
		t.Helper()
		got, err := b.ProfileNetworkConfig()
		if err != nil || got.Primary != primary || !slices.Equal(got.Secondary, secondary) {
			t.Fatalf("saved selection: %+v, %v", got, err)
		}
	}
	check(a.ID(), []ipn.ProfileID{work})
	switchTo(c)
	check("", nil) // another account's legacy group is not this account's selection
	if err := b.SaveProfileNetworkConfig(ProfileNetworkConfig{Primary: c.ID(), Preferred: c.ID()}); err != nil {
		t.Fatal(err)
	}
	switchTo(a)
	check(a.ID(), []ipn.ProfileID{work})
	if err := b.SaveProfileNetworkConfig(group); err != nil {
		t.Fatal(err)
	} // migrate without discarding other selections
	switchTo(c)
	check(c.ID(), nil)
	switchTo(a)
	check(a.ID(), []ipn.ProfileID{work})
	reused := a.AsStruct()
	reused.Created = reused.Created.Add(time.Nanosecond)
	if profileNetworkKey(a) == profileNetworkKey(reused.View()) {
		t.Fatal("reused short ID shares an old selection key")
	}
}

func TestProfileNetworkRetainsUnavailableSelection(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprint(known), func(t *testing.T) {
			b, profiles := runtimeTestProfiles(t)
			id := profiles[1].ID()
			c := ProfileNetworkConfig{Primary: profiles[0].ID(), Secondary: []ipn.ProfileID{id}, Preferred: id}
			if known {
				c.Claims = map[ipn.ProfileID]ProfileNetworkClaim{id: {Routes: []netip.Prefix{netip.MustParsePrefix("10.90.0.0/16")}}}
			}
			if err := b.SaveProfileNetworkConfig(c); err != nil {
				t.Fatal(err)
			}
			// Simulate a catalog entry lost while the daemon was stopped, rather than
			// an explicit DeleteProfile, which intentionally removes its selections.
			b.mu.Lock()
			delete(b.pm.knownProfiles, id)
			b.mu.Unlock()
			if err := b.SaveProfileNetworkConfig(c); err != nil {
				t.Fatal("unavailable selected owner stranded restoration", err)
			}
			got, err := b.ProfileNetworkConfig()
			if err != nil || !slices.Equal(got.Secondary, c.Secondary) || got.Preferred != id {
				t.Fatal("unavailable ownership discarded", got, err)
			}
			c.Secondary = append(c.Secondary, "missing")
			if err := b.SaveProfileNetworkConfig(c); err == nil {
				t.Fatal("new missing account was allowed")
			}
		})
	}
}

func TestProfileNetworkDeletionUpdatesOtherSelections(t *testing.T) {
	b, profiles := runtimeTestProfiles(t)
	for _, primary := range []ipn.LoginProfileView{profiles[0], profiles[2]} {
		b.mu.Lock()
		_, _, err := b.pm.SwitchToProfile(primary)
		b.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if err := b.SaveProfileNetworkConfig(ProfileNetworkConfig{Primary: primary.ID(), Secondary: []ipn.ProfileID{profiles[1].ID()}, Preferred: profiles[1].ID()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.DeleteProfile(profiles[1].ID()); err != nil {
		t.Fatal(err)
	}
	for _, primary := range []ipn.LoginProfileView{profiles[0], profiles[2]} {
		b.mu.Lock()
		c, err := b.pm.profileNetworkConfig(primary)
		b.mu.Unlock()
		if err != nil || len(c.Secondary) != 0 || c.Preferred != primary.ID() {
			t.Fatal("deleted profile remained in another account selection", c, err)
		}
	}
}
