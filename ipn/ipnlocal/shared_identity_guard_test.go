// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"errors"
	"testing"

	"tailscale.com/control/controlclient"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/util/syspolicy/pkey"
	"tailscale.com/util/syspolicy/policytest"
)

func TestProfileRuntimeRejectsForeignControlStatus(t *testing.T) {
	for _, change := range []string{"persist-node", "netmap-node"} {
		t.Run(change, func(t *testing.T) {
			b, profiles := runtimeTestProfiles(t)
			release, err := b.HoldCurrentProfile()
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			before := b.pm.CurrentPrefs()
			oldMap := b.NetMapNoPeers()
			oldCalls := b.numClientStatusCalls.Load()
			persist := before.Persist().AsStruct()
			self := &tailcfg.Node{ID: 1, StableID: persist.NodeID, User: persist.UserProfile.ID, Key: persist.PublicNodeKey(), Name: "old.test.ts.net."}
			switch change {
			case "persist-node":
				persist.NodeID = "foreign-node"
			case "netmap-node":
				self.StableID = "foreign-node"
			}
			b.SetControlClientStatus(b.cc, controlclient.Status{Persist: persist.View(), NetMap: &netmap.NetworkMap{SelfNode: self.View()}, LoggedIn: true})
			if !b.pm.CurrentPrefs().Equals(before) || b.pm.CurrentProfile().ID() != profiles[0].ID() {
				t.Fatal("foreign control status changed the held profile")
			}
			if b.NetMapNoPeers() != oldMap || b.numClientStatusCalls.Load() != oldCalls {
				t.Fatal("foreign control status applied side effects before rejection")
			}

			// Rejection must leave the original control connection able to deliver
			// new policy, rather than freezing the backend at a cached netmap.
			old := before.Persist()
			self = &tailcfg.Node{ID: 1, StableID: old.NodeID(), User: old.UserProfile().ID(), Key: old.PublicNodeKey(), Name: "updated.test.ts.net."}
			b.SetControlClientStatus(b.cc, controlclient.Status{Persist: old, NetMap: &netmap.NetworkMap{SelfNode: self.View()}})
			if got := b.NetMapNoPeers(); got == nil || got.SelfNode.Name() != self.Name {
				t.Fatal("original identity's subsequent control update was lost")
			}
		})
	}
}

func TestProfileRuntimeRechecksIdentityAfterPrefsPhase(t *testing.T) {
	b, _ := runtimeTestProfiles(t)
	release, err := b.HoldCurrentProfile()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	persist := b.pm.CurrentPrefs().Persist()
	self := &tailcfg.Node{ID: 1, StableID: persist.NodeID(), User: persist.UserProfile().ID(), Key: persist.PublicNodeKey()}
	st := controlclient.Status{Persist: persist, NetMap: &netmap.NetworkMap{SelfNode: self.View()}}
	b.mu.Lock()
	defer b.mu.Unlock()
	var notify ipn.Notify
	if _, ok := b.setControlClientStatusPrefsLocked(b.cc, st, &notify); !ok {
		t.Fatal("valid prefs phase rejected")
	}
	before := b.pm.CurrentPrefs()
	oldMap := b.currentNode().NetMap()
	// The netmap phase can run after releasing the mutex for TKA sync.
	// Even that entry point must reject a foreign identity before applying it.
	foreign := self.Clone()
	foreign.StableID = "foreign-node"
	st.NetMap = &netmap.NetworkMap{SelfNode: foreign.View()}
	b.setControlClientStatusNetmapLocked(b.cc, st, &notify)
	if !b.pm.CurrentPrefs().Equals(before) || b.currentNode().NetMap() != oldMap {
		t.Fatal("foreign identity applied by netmap phase")
	}
}

func TestProfileRuntimeRejectsInteractiveLoginWhileHeld(t *testing.T) {
	b, _ := runtimeTestProfiles(t)
	release, err := b.HoldCurrentProfile()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := b.StartLoginInteractive(t.Context()); !errors.Is(err, ErrProfileInUse) {
		t.Fatalf("interactive login while held: %v; want ErrProfileInUse", err)
	}
}

func TestProfileRuntimeAcceptsInitialIdentity(t *testing.T) {
	b, _ := runtimeTestProfiles(t)
	// An app may reserve a new profile before completing its initial login.
	// Clearing an established identity still requires releasing its hold first.
	prefs := b.pm.CurrentPrefs().AsStruct()
	prefs.Persist.NodeID = ""
	prefs.Persist.UserProfile = tailcfg.UserProfile{}
	if err := b.pm.SetPrefs(prefs.View(), ipn.NetworkProfile{}); err != nil {
		t.Fatal(err)
	}
	release, err := b.HoldCurrentProfile()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	cc := newClient(t, controlclient.Options{Persist: *prefs.Persist, Logf: logger.Discard, Observer: b})
	b.cc = cc
	if err := b.StartLoginInteractive(t.Context()); err != nil {
		t.Fatalf("new profile could not begin its first login: %v", err)
	}
	cc.assertCalls("Login")
	registered := prefs.Persist.View().AsStruct()
	registered.NodeID = "initial-node"
	registered.UserProfile = tailcfg.UserProfile{ID: 42, LoginName: "initial-user"}
	self := &tailcfg.Node{ID: 42, StableID: registered.NodeID, User: registered.UserProfile.ID, Key: registered.PublicNodeKey(), Name: "initial.test.ts.net."}
	b.SetControlClientStatus(b.cc, controlclient.Status{Persist: registered.View(), NetMap: &netmap.NetworkMap{SelfNode: self.View()}, LoggedIn: true})
	if b.pm.CurrentPrefs().Persist().NodeID() != registered.NodeID || b.NetMapNoPeers().SelfNode.StableID() != registered.NodeID {
		t.Fatal("initial registration was rejected as an identity change")
	}
}

func TestProfileRuntimeUnregisteredNodeKeepsKnownUser(t *testing.T) {
	b, _ := runtimeTestProfiles(t)
	prefs := b.pm.CurrentPrefs().AsStruct()
	prefs.Persist.NodeID = ""
	if err := b.pm.SetPrefs(prefs.View(), ipn.NetworkProfile{}); err != nil {
		t.Fatal(err)
	}
	release, err := b.HoldCurrentProfile()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	user := prefs.Persist.UserProfile.ID
	if err := b.pm.checkPinnedIdentity("initial-node", user); err != nil {
		t.Fatalf("same-user node registration was rejected: %v", err)
	}
	if err := b.pm.checkPinnedIdentity("initial-node", user+1); !errors.Is(err, ErrProfileInUse) {
		t.Fatal("missing node ID allowed another user identity", err)
	}
}

func TestProfileRuntimeAcceptsOwnerChange(t *testing.T) {
	for _, change := range []string{"persist", "netmap", "both"} {
		t.Run(change, func(t *testing.T) {
			b, profiles := runtimeTestProfiles(t)
			release, err := b.HoldCurrentProfile()
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			before := b.pm.CurrentPrefs().Persist()
			next := before.AsStruct()
			// Use another saved node's owner too: changing the owner of the held node
			// must neither switch catalog IDs nor delete that unrelated saved node.
			next.UserProfile = *profiles[1].UserProfile().AsStruct()
			self := &tailcfg.Node{ID: 1, StableID: before.NodeID(), User: next.UserProfile.ID, Key: before.PublicNodeKey(), Tags: []string{"tag:server"}, Name: "tagged.test.ts.net."}
			st := controlclient.Status{}
			if change != "netmap" {
				st.Persist = next.View()
			}
			if change != "persist" {
				st.NetMap = &netmap.NetworkMap{SelfNode: self.View()}
			}
			b.SetControlClientStatus(b.cc, st)
			if b.pm.CurrentProfile().ID() != profiles[0].ID() || len(b.ListProfiles()) != len(profiles) {
				t.Fatal("owner change changed catalog identity")
			}
			if change != "netmap" && b.pm.CurrentPrefs().Persist().UserProfile().ID() != next.UserProfile.ID {
				t.Fatal("same-node owner update rejected")
			}
			if change != "persist" && (b.NetMapNoPeers() == nil || b.NetMapNoPeers().SelfNode.User() != self.User) {
				t.Fatal("same-node map rejected")
			}
			self.Name = "updated-after-tagging.test.ts.net."
			b.SetControlClientStatus(b.cc, controlclient.Status{NetMap: &netmap.NetworkMap{SelfNode: self.View()}})
			if got := b.NetMapNoPeers(); got == nil || got.SelfNode.Name() != self.Name {
				t.Fatal("subsequent control update lost after tagging")
			}
		})
	}
}

func TestProfileRuntimePendingSelectionHold(t *testing.T) {
	for _, releaseBy := range []string{"detach", "close"} {
		t.Run(releaseBy, func(t *testing.T) {
			b, profiles := runtimeTestProfiles(t)
			cfg := ProfileNetworkConfig{Primary: profiles[0].ID(), Preferred: profiles[0].ID(), Secondary: []ipn.ProfileID{profiles[1].ID()}}
			if err := b.SaveProfileNetworkConfig(cfg); err != nil {
				t.Fatal(err)
			}
			release, err := b.HoldCurrentProfile()
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			if err := b.DeleteProfile(profiles[1].ID()); !errors.Is(err, ErrProfileInUse) {
				t.Fatal("pending selection was deleted", err)
			}
			lease, err := b.AcquireProfile(profiles[1].ID())
			if err != nil {
				t.Fatal("pending selection prevented restoration", err)
			}
			if err := lease.Close(); err != nil {
				t.Fatal(err)
			}
			if releaseBy == "detach" {
				cfg.Secondary = nil
				if err := b.SaveProfileNetworkConfig(cfg); err != nil {
					t.Fatal(err)
				}
			} else {
				release()
			}
			if err := b.DeleteProfile(profiles[1].ID()); err != nil {
				t.Fatal("selection was not released", err)
			}
		})
	}
}

func TestProfileRuntimeNormalizesHeldControlURL(t *testing.T) {
	for _, tt := range []struct{ control, managed string }{
		{control: ""}, {control: "https://login.tailscale.com"}, {control: ipn.DefaultControlURL},
		{control: "", managed: "https://managed-control.invalid"},
	} {
		control := tt.control
		t.Run(control+tt.managed, func(t *testing.T) {
			b, _ := runtimeTestProfiles(t)
			prefs := b.pm.CurrentPrefs().AsStruct()
			prefs.ControlURL = control
			if err := b.pm.SetPrefs(prefs.View(), ipn.NetworkProfile{}); err != nil {
				t.Fatal(err)
			}
			if tt.managed != "" {
				b.polc = policytest.Config{pkey.ControlURL: tt.managed}
				b.cc = newClient(t, controlclient.Options{Persist: *prefs.Persist, Logf: logger.Discard, Observer: b})
				b.controlClientRealm = tt.managed
			}
			release, err := b.HoldCurrentProfile()
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			for _, name := range []string{"normalized.test.ts.net.", "subsequent.test.ts.net."} {
				old := b.pm.CurrentPrefs().Persist()
				self := &tailcfg.Node{ID: 1, StableID: old.NodeID(), User: old.UserProfile().ID(), Key: old.PublicNodeKey(), Name: name}
				b.SetControlClientStatus(b.cc, controlclient.Status{Persist: old, NetMap: &netmap.NetworkMap{SelfNode: self.View()}})
				if got := b.NetMapNoPeers(); got == nil || got.SelfNode.Name() != name {
					t.Fatal("equivalent realm froze held netmaps", control, name)
				}
			}
			normalized := b.pm.CurrentPrefs().AsStruct()
			normalized.ControlURL = ipn.DefaultControlURL
			if tt.managed != "" {
				normalized.ControlURL = tt.managed
			}
			if err := b.pm.SetPrefs(normalized.View(), ipn.NetworkProfile{}); err != nil {
				t.Fatal("equivalent persisted realm rejected", err)
			}
			normalized.ControlURL = "https://other-control.invalid"
			if err := b.pm.SetPrefs(normalized.View(), ipn.NetworkProfile{}); !errors.Is(err, ErrProfileInUse) {
				t.Fatal("different realm accepted", err)
			}
		})
	}
}

func TestProfileRuntimeBlocksChangedManagedRealm(t *testing.T) {
	b, _ := runtimeTestProfiles(t)
	release, err := b.HoldCurrentProfile()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	before := b.pm.CurrentPrefs()
	oldMap := b.NetMapNoPeers()
	b.mu.Lock()
	b.polc = policytest.Config{pkey.ControlURL: "https://other-control.invalid"}
	b.mu.Unlock()
	old := before.Persist()
	self := &tailcfg.Node{ID: 1, StableID: old.NodeID(), User: old.UserProfile().ID(), Key: old.PublicNodeKey(), Name: "rejected.test.ts.net."}
	b.SetControlClientStatus(b.cc, controlclient.Status{Persist: old, NetMap: &netmap.NetworkMap{SelfNode: self.View()}})
	if b.State() != ipn.Stopped {
		t.Fatal("changed managed realm left held profile running", b.State())
	}
	if !b.pm.CurrentPrefs().Equals(before) || b.NetMapNoPeers() != oldMap {
		t.Fatal("changed managed realm applied prefs or map")
	}
	b.mu.Lock()
	blockedErr := b.checkHeldControlRealmLocked()
	next := b.nextStateLocked()
	b.mu.Unlock()
	if !errors.Is(blockedErr, ErrProfileInUse) {
		t.Fatal("blocked profile error not visible", blockedErr)
	}
	if next != ipn.Stopped {
		t.Fatal("state machine would restart blocked identity", next)
	}
}
