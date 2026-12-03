// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/store"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/persist"
)

func TestHostNetworkIdentityRealmContinuity(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("requires isolated host test wrapper")
	}
	st, err := store.NewFileStore(logger.Discard, filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	profile := ipn.LoginProfile{ID: "test", Key: "profile-test", Created: time.Now(), ControlURL: "https://login.tailscale.com", NodeID: "stable-node", UserProfile: tailcfg.UserProfile{ID: 1, LoginName: "test"}}
	prefs := ipn.NewPrefs()
	prefs.WantRunning = false
	prefs.ControlURL = profile.ControlURL
	prefs.Persist = &persist.Persist{NodeID: profile.NodeID, PrivateNodeKey: key.NewNode(), UserProfile: profile.UserProfile}
	for k, value := range map[ipn.StateKey]any{ipn.KnownProfilesStateKey: map[ipn.ProfileID]ipn.LoginProfile{profile.ID: profile}, profile.Key: prefs} {
		raw, err := json.Marshal(value)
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
	s := &Server{Dir: t.TempDir(), Store: st, hostMode: true}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	canonical := hostIdentityKey(s) // loading prefs normalizes the legacy spelling
	fingerprint := sha256.Sum256([]byte(profile.ControlURL + "\x00" + string(profile.NodeID)))
	legacy := fmt.Sprintf("%s:%x", profile.ID, fingerprint[:])
	if _, err := s.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{ControlURL: profile.ControlURL}, ControlURLSet: true}); err != nil {
		t.Fatal(err)
	}
	if s.lb.Prefs().ControlURL() != profile.ControlURL {
		t.Fatal("fixture did not retain the legacy spelling")
	}
	if canonical == "" || legacy == "" || canonical == legacy {
		t.Fatal("missing distinct historical identity key")
	}
	if hostIdentityKey(s) != canonical {
		t.Fatal("legacy URL changed the default realm's canonical identity")
	}
	release, err := s.lb.HoldCurrentProfile()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	identity := &hostIdentity{table: 6001, mark: 1 << 24, name: "realm0", active: true, installed: true}
	h := &hostNetwork{opts: HostOptions{StateDir: t.TempDir()}, identities: map[string]*hostIdentity{legacy: identity}}
	for _, realm := range []string{ipn.DefaultControlURL, "", profile.ControlURL} {
		if _, err := s.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{ControlURL: realm}, ControlURLSet: true}); err != nil {
			t.Fatal(err)
		}
		if hostIdentityKey(s) != canonical {
			t.Fatal("equivalent control realm changed the canonical identity")
		}
		got, err := h.ensureIdentity(s, "realm0", false)
		if err != nil || got != identity || got.table != 6001 || got.mark != 1<<24 || len(h.identities) != 1 {
			t.Fatal("existing legacy allocation changed", err)
		}
		if err := h.retireIdentityRules(&Network{members: []*networkMember{{server: s}}}); err != nil || !identity.active {
			t.Fatal("equivalent realm retired a live identity", err)
		}
	}
	if err := h.saveIdentityAllocations(); err != nil {
		t.Fatal(err)
	}
	reloaded := &hostNetwork{opts: h.opts, identities: map[string]*hostIdentity{}}
	if err := reloaded.loadIdentityAllocations(); err != nil {
		t.Fatal(err)
	}
	id, err := reloaded.identityKey(s)
	if err != nil || id != legacy || reloaded.identities[id].mark != 1<<24 || reloaded.identities[id].table != 6001 {
		t.Fatal("restart changed saved mark meaning", err)
	}
	// Historical duplicate spellings have different live mark meanings. Refuse
	// the ambiguity instead of choosing one and silently retiring the other.
	reloaded.identities[canonical] = &hostIdentity{table: 6002, mark: 2 << 24}
	if _, err := reloaded.identityKey(s); !errors.Is(err, errHostOwnershipConflict) {
		t.Fatal("ambiguous historical allocations were silently reassigned", err)
	}
	if reloaded.identities[legacy].mark != 1<<24 || reloaded.identities[canonical].mark != 2<<24 {
		t.Fatal("conflict handling changed saved mark meanings")
	}
}
