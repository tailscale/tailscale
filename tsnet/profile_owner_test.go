// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tstest"
	"tailscale.com/types/key"
)

func TestProfileNetworkTaggedOwnerUpdate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux saved profile fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, home := startControl(t)
	workURL, work := startControl(t)
	homePeer, _, _ := startServer(t, ctx, homeURL, "home-subnet")
	workPeer, _, _ := startServer(t, ctx, workURL, "work-subnet")
	primary, homeID, workID, homeKey, workKey, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	if _, err := primary.lb.EditPrefs(&ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true}); err != nil {
		t.Fatal(err)
	}
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, identity := range []struct {
		id  ipn.ProfileID
		key key.NodePublic
	}{{homeID, homeKey}, {workID, workKey}} {
		server, control, peer := primary, home, homePeer
		if identity.id == workID {
			server, control, peer = p.children[workID].server, work, workPeer
		}
		node := control.Node(identity.key).Clone()
		stable := node.StableID
		node.User += 100
		node.Tags = []string{"tag:server"}
		control.UpdateNode(node)
		route := netip.MustParsePrefix("10.77.0.0/16")
		control.SetSubnetRoutes(peer.lb.NodeKey(), []netip.Prefix{route})
		if err := tstest.WaitFor(5*time.Second, func() error {
			nm := server.lb.NetMapNoPeers()
			if nm == nil || nm.SelfNode.User() != node.User || !slices.Contains(server.lb.NetworkSnapshotReader()().Routes, route) {
				return errors.New("tagged node did not apply subsequent control policy")
			}
			if nm.SelfNode.StableID() != stable || server.lb.CurrentProfile().ID() != identity.id || server.lb.NodeKey() != identity.key {
				return errors.New("tagging changed the held identity")
			}
			return nil
		}); err != nil {
			t.Fatal(identity.id, err)
		}
	}
}
