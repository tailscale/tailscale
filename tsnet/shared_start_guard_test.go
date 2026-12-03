// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tsnet

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"testing"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/key"
)

func TestProfileNetworkRejectsIdentityChangesBeforeStart(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		t.Skip("Linux profile runtimes")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	homeURL, homeControl := startControl(t)
	workURL, workControl := startControl(t)
	workControl.MagicDNSDomain = "work.ts.net"
	otherURL, _ := startControl(t)
	peer, _, _ := startServer(t, ctx, workURL, "peer")
	serveNetworkIdentity(t, peer, "work")
	primary, homeID, workID, homeKey, workKey, _ := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for id, want := range map[ipn.ProfileID]key.NodePublic{homeID: homeKey, workID: workKey} {
		client, err := p.ProfileClient(id)
		if err != nil {
			t.Fatal(err)
		}
		before, err := client.GetPrefs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		bad := before.Clone()
		bad.ControlURL = otherURL
		server, control := primary, homeControl
		if id == workID {
			server, control = p.children[id].server, workControl
		}
		for i, opts := range []ipn.Options{{UpdatePrefs: bad}, {AuthKey: "new-auth-key"}} {
			if err := client.Start(ctx, opts); err == nil {
				t.Fatal("changed pinned identity", id, i)
			}
			// Cached state and existing traffic cannot prove control survived.
			// Deliver a fresh DNS policy over the existing control stream.
			zone := fmt.Sprintf("update%d.example", i)
			control.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Routes: map[string][]*dnstype.Resolver{zone: {{Addr: "192.0.2.53"}}}})
			if err := tstest.WaitFor(3*time.Second, func() error {
				snapshot := server.lb.NetMapNoPeers()
				if snapshot == nil || snapshot.DNS.Routes[zone] == nil {
					return errors.New("control update not received after rejected Start")
				}
				return nil
			}); err != nil {
				t.Fatal(id, i, err)
			}
		}
		after, err := client.GetPrefs(ctx)
		if err != nil || after.ControlURL != before.ControlURL {
			t.Fatal("rejected Start changed prefs", id, err)
		}
		if server.lb.NodeKey() != want || server.lb.State() != ipn.Running {
			t.Fatal("rejected Start interrupted existing identity", id)
		}
	}
	if err := tstest.WaitFor(5*time.Second, func() error { return readNetworkIdentity(ctx, p, "tcp4", "peer.work.ts.net:8080", "work") }); err != nil {
		t.Fatal(err)
	}
}
