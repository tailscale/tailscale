// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package taildrop

import (
	"testing"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime"
	"tailscale.com/types/logger"
	"tailscale.com/util/must"
)

// Android has no filesystem FileOps factory. An embedded saved-profile backend
// can initialize Taildrop without the primary app's SAF adapter. It must disable
// file handling without accessing host storage or panicking during Start.
func TestProfileWithoutPlatformFileOps(t *testing.T) {
	saved := newFileOps
	newFileOps = nil
	t.Cleanup(func() { newFileOps = saved })
	e := &Extension{logf: logger.Discard, outgoingFiles: map[string]*ipn.OutgoingFile{"old": {}}}
	profile := (&ipn.LoginProfile{ID: "work", UserProfile: tailcfg.UserProfile{ID: 1, LoginName: "fixture@example.test"}}).View()
	e.onChangeProfile(profile, ipn.PrefsView{}, false)
	if e.manager() != nil || len(e.outgoingFiles) != 0 {
		t.Fatal("file handling retained without platform adapter")
	}
}

type clockOnlyBackend struct{ ipnext.SafeBackend }

func (clockOnlyBackend) Clock() tstime.Clock { return tstime.StdClock{} }

// The prepared adapter follows the profile rather than its primary/secondary
// role. A missing adapter disables receiving instead of using a shared root.
func TestProfileFileOpsFollowIdentity(t *testing.T) {
	home := must.Get(newFileOps(t.TempDir()))
	work := must.Get(newFileOps(t.TempDir()))
	e := &Extension{logf: logger.Discard, sb: clockOnlyBackend{}}
	e.SetFileOps(home) // legacy global adapter must never be the fallback
	e.SetProfileFileOps(func(p ipn.LoginProfileView) FileOps {
		switch p.ID() {
		case "home":
			return home
		case "work":
			return work
		}
		return nil
	})
	defer e.setMgrLocked(nil)
	for _, c := range []struct {
		id   ipn.ProfileID
		want FileOps
	}{{"home", home}, {"work", work}, {"home", home}, {"missing", nil}} {
		p := (&ipn.LoginProfile{ID: c.id, UserProfile: tailcfg.UserProfile{ID: 1}}).View()
		e.onChangeProfile(p, ipn.PrefsView{}, false)
		mgr := e.manager()
		if c.want == nil {
			if mgr != nil {
				t.Fatal("shared adapter used for unknown identity")
			}
			continue
		}
		if mgr == nil || mgr.opts.fileOps != c.want {
			t.Fatalf("wrong storage for %s", c.id)
		}
	}
}
