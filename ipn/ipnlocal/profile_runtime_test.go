// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/persist"
)

func runtimeTestProfiles(t *testing.T) (*LocalBackend, []ipn.LoginProfileView) {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		t.Skip("Linux and Android profile runtimes")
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

// A runtime login profile is saved without switching the current profile and
// is cleaned up only while unauthenticated and unused.
func TestProfileRuntimeLoginProfile(t *testing.T) {
	b, profiles := runtimeTestProfiles(t)
	release, err := b.HoldCurrentProfile()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	id, err := b.CreateRuntimeProfile("")
	if err != nil {
		t.Fatal(err)
	}
	if b.CurrentProfile().ID() != profiles[0].ID() {
		t.Fatal("runtime login switched the held primary")
	}
	r, err := b.AcquireProfile(id)
	if err != nil {
		t.Fatal(err)
	}
	bs, err := r.ReadState(ipn.KnownProfilesStateKey)
	if err != nil {
		t.Fatal(err)
	}
	var catalog map[ipn.ProfileID]ipn.LoginProfile
	if err := json.Unmarshal(bs, &catalog); err != nil || len(catalog) != 1 || catalog[id].ControlURL != profiles[0].ControlURL() {
		t.Fatalf("runtime catalog: %v %+v", err, catalog)
	}
	if deleted, err := b.DeleteUnauthenticatedProfiles(); err != nil || len(deleted) != 0 {
		t.Fatalf("deleted leased login: %v %v", deleted, err)
	}
	r.Close()
	if deleted, err := b.DeleteUnauthenticatedProfiles(); err != nil || len(deleted) != 1 || deleted[0] != id {
		t.Fatalf("cleanup: %v %v", deleted, err)
	}
	if len(b.ListProfiles()) != len(profiles) {
		t.Fatal("cleanup removed an authenticated profile")
	}
}

// Promotion transfers policy ownership without changing the selected identities
// or their IP conflict preference. A new primary's saved composition is durable
// before its identity becomes current.
func TestProfileNetworkPrimaryPromotion(t *testing.T) {
	b, ps := runtimeTestProfiles(t)
	home, work, third := ps[0], ps[1], ps[2]
	cfg := ProfileNetworkConfig{Primary: home.ID(), Secondary: []ipn.ProfileID{work.ID(), third.ID()}, Preferred: third.ID(), Claims: map[ipn.ProfileID]ProfileNetworkClaims{
		home.ID(): {Created: home.Created()}, work.ID(): {Created: work.Created()}, third.ID(): {Created: third.Created()},
	}}
	if err := b.SaveProfileNetworkConfig(cfg); err != nil {
		t.Fatal(err)
	}
	release, err := b.HoldCurrentProfile()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.SwitchProfileNetworkPrimary(work.ID()); !errors.Is(err, ErrProfileInUse) {
		t.Fatalf("changed live primary: %v", err)
	}
	release()
	r, err := b.AcquireProfile(work.ID())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.SwitchProfileNetworkPrimary(work.ID()); !errors.Is(err, ErrProfileInUse) {
		t.Fatalf("changed live secondary: %v", err)
	}
	r.Close()
	if err := b.SwitchProfileNetworkPrimary("missing"); err == nil {
		t.Fatal("accepted unselected primary")
	}
	if err := b.SwitchProfileNetworkPrimary(work.ID()); err != nil {
		t.Fatal(err)
	}
	got, err := b.ProfileNetworkConfig()
	if err != nil {
		t.Fatal(err)
	}
	if b.CurrentProfile().ID() != work.ID() || got.Primary != work.ID() || got.Preferred != third.ID() || len(got.Secondary) != 2 || got.Secondary[0] != home.ID() || got.Secondary[1] != third.ID() || len(got.Claims) != 3 {
		t.Fatalf("selection lost: %+v", got)
	}
	if err := b.SwitchProfileNetworkPrimary(home.ID()); err != nil {
		t.Fatal(err)
	}
	got, err = b.ProfileNetworkConfig()
	if err != nil || got.Primary != home.ID() || got.Preferred != third.ID() || len(got.Secondary) != 2 || got.Secondary[0] != work.ID() {
		t.Fatalf("round trip: %+v %v", got, err)
	}
}

type failingNetworkSelectionStore struct {
	ipn.StateStore
	failKey ipn.StateKey
}

func (s failingNetworkSelectionStore) WriteState(k ipn.StateKey, v []byte) error {
	if k == s.failKey {
		return errors.New("fixture write failure")
	}
	return s.StateStore.WriteState(k, v)
}

func TestProfileNetworkPrimaryPromotionWriteFailure(t *testing.T) {
	b, ps := runtimeTestProfiles(t)
	cfg := ProfileNetworkConfig{Primary: ps[0].ID(), Secondary: []ipn.ProfileID{ps[1].ID()}, Preferred: ps[0].ID()}
	if err := b.SaveProfileNetworkConfig(cfg); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	oldStore := b.pm.store
	b.pm.store = failingNetworkSelectionStore{oldStore, profileNetworkKey(ps[1])}
	b.mu.Unlock()
	if err := b.SwitchProfileNetworkPrimary(ps[1].ID()); err == nil {
		t.Fatal("ignored persistence failure")
	}
	if b.CurrentProfile().ID() != ps[0].ID() {
		t.Fatal("switched before saving composition")
	}
	got, err := b.ProfileNetworkConfig()
	if err != nil || got.Primary != ps[0].ID() || len(got.Secondary) != 1 {
		t.Fatalf("original selection damaged: %+v %v", got, err)
	}
	b.mu.Lock()
	b.pm.store = oldStore
	b.mu.Unlock()
}

func TestProfileNetworkThreeAccountSelectionSwitch(t *testing.T) {
	b, ps := runtimeTestProfiles(t)
	a, second, third := ps[0].ID(), ps[1].ID(), ps[2].ID()
	pair := ProfileNetworkConfig{Primary: a, Secondary: []ipn.ProfileID{second}, Preferred: second}
	if err := b.SaveProfileNetworkConfig(pair); err != nil {
		t.Fatal(err)
	}
	if err := b.SwitchProfileNetworkAccount(third); err != nil {
		t.Fatal(err)
	}
	lone, err := b.ProfileNetworkConfig()
	if err != nil || lone.Primary != "" || len(lone.Secondary) != 0 {
		t.Fatalf("third inherited other accounts: %+v %v", lone, err)
	}
	if err := b.SaveProfileNetworkConfig(ProfileNetworkConfig{Primary: third, Preferred: third}); err != nil {
		t.Fatal(err)
	}
	if err := b.SwitchProfileNetworkAccount(a); err != nil {
		t.Fatal(err)
	}
	restored, err := b.ProfileNetworkConfig()
	if err != nil || restored.Primary != a || len(restored.Secondary) != 1 || restored.Secondary[0] != second || restored.Preferred != second {
		t.Fatalf("pair not preserved: %+v %v", restored, err)
	}
}

func TestProfileNetworkAccountSwitchRunningIntentAndWriteFailure(t *testing.T) {
	for _, want := range []bool{false, true} {
		t.Run(fmt.Sprint(want), func(t *testing.T) {
			b, ps := runtimeTestProfiles(t)
			b.mu.Lock()
			current := b.pm.CurrentPrefs().AsStruct()
			current.WantRunning = want
			if err := b.pm.SetPrefs(current.View(), ipn.NetworkProfile{}); err != nil {
				b.mu.Unlock()
				t.Fatal(err)
			}
			target, err := b.pm.ProfilePrefs(ps[1].ID())
			if err != nil {
				b.mu.Unlock()
				t.Fatal(err)
			}
			p := target.AsStruct()
			p.WantRunning = !want
			if err := b.pm.writePrefsToStore(ps[1].Key(), p.View()); err != nil {
				b.mu.Unlock()
				t.Fatal(err)
			}
			oldStore := b.pm.store
			b.pm.store = failingNetworkSelectionStore{oldStore, ps[1].Key()}
			b.mu.Unlock()
			if err := b.SwitchProfileNetworkAccount(ps[1].ID()); err == nil {
				t.Fatal("ignored target preference write failure")
			}
			if b.CurrentProfile().ID() != ps[0].ID() {
				t.Fatal("changed identity before preserving running intent")
			}
			b.mu.Lock()
			b.pm.store = oldStore
			b.mu.Unlock()
			r, err := b.AcquireProfile(ps[1].ID())
			if err != nil {
				t.Fatal(err)
			}
			if err := b.SwitchProfileNetworkAccount(ps[1].ID()); !errors.Is(err, ErrProfileInUse) {
				t.Fatalf("switched live runtime: %v", err)
			}
			r.Close()
			if err := b.SwitchProfileNetworkAccount(ps[1].ID()); err != nil {
				t.Fatal(err)
			}
			if b.Prefs().WantRunning() != want {
				t.Fatalf("running intent changed to %v", b.Prefs().WantRunning())
			}
		})
	}
}
