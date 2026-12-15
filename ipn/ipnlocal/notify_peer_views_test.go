// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ipnlocal

import (
	"context"
	"reflect"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnext"
	"tailscale.com/tailcfg"
)

func TestFullMapPeerViewsOptIn(t *testing.T) {
	for _, mode := range []string{"views", "metadata-hook", "legacy", "mixed", "hook", "session-hook", "none"} {
		t.Run(mode, func(t *testing.T) {
			b := &LocalBackend{extHost: &ExtensionHost{}, notifyWatchers: map[string]*watchSession{}}
			if mode != "none" {
				mask := ipn.NotifyPeerChanges
				if mode != "legacy" {
					mask |= ipn.NotifyReadOnlyPeers
				}
				b.notifyWatchers["first"] = &watchSession{mask: mask}
			}
			if mode == "mixed" {
				b.notifyWatchers["legacy"] = &watchSession{mask: ipn.NotifyPeerChanges}
			}
			if mode == "metadata-hook" {
				b.extHost.Hooks().MutateNotifyMetadataLocked.Add(func(n *ipn.Notify) { n.Version = "metadata" })
			}
			if mode == "hook" {
				b.extHost.Hooks().MutateNotifyLocked.Add(func(*ipn.Notify) {})
			}
			if mode == "session-hook" {
				b.extHost.Hooks().MutateNotifyForSessionLocked.Add(func(ipnext.WatchSession, *ipn.Notify) {})
			}
			n := &tailcfg.Node{ID: 1, Name: "original", Hostinfo: (&tailcfg.Hostinfo{Hostname: "host"}).View()}
			peers := []tailcfg.NodeView{n.View()}
			var got ipn.Notify
			b.mu.Lock()
			b.setFullMapPeerChangesLocked(&got, peers, []tailcfg.NodeView{(&tailcfg.Node{ID: 2}).View()})
			b.mu.Unlock()
			if (len(got.PeersChangedViews) == 1) != (mode == "views" || mode == "metadata-hook") {
				t.Fatal("unexpected representation")
			}
			if !reflect.DeepEqual(got.PeersRemoved, []tailcfg.NodeID{2}) {
				t.Fatal("missing removal")
			}
			if got.PeerChangeViews()[0].Name() != "original" {
				t.Fatal("wrong peer")
			}
			// Replacing a later map's slice entry must not alter the queued snapshot.
			peers[0] = (&tailcfg.Node{ID: 1, Name: "replacement"}).View()
			if got.PeerChangeViews()[0].Name() != "original" {
				t.Fatal("notification aliases mutable peer slice")
			}
			if mode != "views" && mode != "metadata-hook" {
				got.PeersChanged[0].Name = "consumer change"
				if n.Name != "original" {
					t.Fatal("legacy consumer aliases netmap")
				}
			}
		})
	}
}

func TestPeerViewsSessionFiltering(t *testing.T) {
	b := &LocalBackend{extHost: &ExtensionHost{}}
	n := &ipn.Notify{PeersChangedViews: []tailcfg.NodeView{(&tailcfg.Node{ID: 1}).View()}}
	b.mu.Lock()
	defer b.mu.Unlock()
	got := b.notifyForSessionLocked(&watchSession{}, n)
	if len(got.PeersChangedViews) != 0 || len(n.PeersChangedViews) != 1 {
		t.Fatal("filtering changed source or leaked views")
	}
	got = b.notifyForSessionLocked(&watchSession{mask: ipn.NotifyPeerChanges | ipn.NotifyReadOnlyPeers}, n)
	if len(got.PeersChangedViews) != 1 {
		t.Fatal("peer subscriber lost views")
	}
}

func TestWatchPeerViewsDelivery(t *testing.T) {
	for _, useViews := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "views"}[useViews], func(t *testing.T) {
			b := newTestLocalBackend(t)
			b.extHost.Hooks().MutateNotifyMetadataLocked.Add(func(n *ipn.Notify) { n.Version = "metadata" })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			delivered := false
			added := func() {
				b.mu.Lock()
				defer b.mu.Unlock()
				var n ipn.Notify
				b.setFullMapPeerChangesLocked(&n, []tailcfg.NodeView{(&tailcfg.Node{ID: 1, Name: "snapshot"}).View()}, nil)
				b.sendLocked(n)
			}
			receive := func(n *ipn.Notify) bool {
				if len(n.PeersChanged)+len(n.PeersChangedViews) == 0 {
					return true
				}
				if n.Version != "metadata" {
					t.Error("metadata hook did not run")
				}
				delivered = true
				if (len(n.PeersChangedViews) != 0) != useViews {
					t.Error("wrong representation delivered")
				}
				if len(n.PeerChangeViews()) != 1 || n.PeerChangeViews()[0].Name() != "snapshot" {
					t.Error("wrong peer delivered")
				}
				return false
			}
			mask := ipn.NotifyPeerChanges
			if useViews {
				mask |= ipn.NotifyReadOnlyPeers
			}
			b.WatchNotifications(ctx, mask, added, receive)
			if !delivered {
				t.Fatal("notification not delivered")
			}
		})
	}
}
