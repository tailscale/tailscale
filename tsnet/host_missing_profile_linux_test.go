// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && ts_experimental_multi_profile

package tsnet

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/tailscale/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
	"tailscale.com/types/dnstype"
	"tailscale.com/types/logger"
)

func TestHostNetworkDisconnectMissingCatalogOwner(t *testing.T) {
	if os.Getenv("TAILSCALE_HOST_ISOLATED") != "1" {
		t.Skip("isolated wrapper required")
	}
	daemon, cli := os.Getenv("HOST_TEST_DAEMON"), os.Getenv("HOST_TEST_CLI")
	if daemon == "" || cli == "" {
		t.Skip("actual daemon and CLI required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	homeURL, home := startControl(t)
	homePeer, _, _ := startServer(t, ctx, homeURL, "home-subnet")
	workURL, work := startControl(t)
	work.MagicDNSDomain = "work.ts.net"
	peer, _, _ := startServer(t, ctx, workURL, "work-subnet")
	subnet := netip.MustParsePrefix("10.90.0.0/16")
	work.SetSubnetRoutes(peer.lb.NodeKey(), []netip.Prefix{subnet})
	primary, _, workID, _, _, state := savedNetworkFixture(t, ctx, homeURL, workURL)
	p, err := primary.NewProfileNetwork(ctx, workID)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.persistClaims(); err != nil {
		t.Fatal(err)
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		if err := p.persistClaims(); err != nil {
			return err
		}
		if len(p.config.Claims[workID].Routes) == 0 {
			return errors.New("ownership not captured")
		}
		for _, route := range p.config.Claims[workID].Routes {
			if route == subnet {
				return nil
			}
		}
		return errors.New("subnet not captured")
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	dir := primary.Dir
	if err := primary.Close(); err != nil {
		t.Fatal(err)
	}
	stateStore, err := store.NewFileStore(logger.Discard, state)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := stateStore.ReadState(ipn.KnownProfilesStateKey)
	if err != nil {
		t.Fatal(err)
	}
	var catalog map[ipn.ProfileID]*ipn.LoginProfile
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	delete(catalog, workID)
	raw, err = json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	if err := stateStore.WriteState(ipn.KnownProfilesStateKey, raw); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "daemon.sock")
	log, err := os.CreateTemp(t.TempDir(), "daemon-log")
	if err != nil {
		t.Fatal(err)
	}
	process := exec.Command(daemon, "--experimental-multi-profile", "--encrypt-state=false", "--state="+state, "--statedir="+dir, "--socket="+socket, "--tun=tsmissing0", "--port=0", "--no-logs-no-support")
	process.Stdout, process.Stderr = log, log
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- process.Wait() }()
	defer func() {
		process.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			process.Process.Kill()
			<-done
			t.Error("daemon did not stop")
		}
		log.Close()
		if t.Failed() {
			raw, _ := os.ReadFile(log.Name())
			t.Log(string(raw))
		}
	}()
	client := &local.Client{Socket: socket, UseSocketOnly: true}
	readStatus := func() (ProfileNetworkStatus, error) {
		call, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		request, _ := http.NewRequestWithContext(call, "GET", "http://local-tailscaled.sock/localapi/v0/profile-network", nil)
		response, err := client.DoLocalRequest(request)
		if err != nil {
			return ProfileNetworkStatus{}, err
		}
		defer response.Body.Close()
		var status ProfileNetworkStatus
		err = json.NewDecoder(response.Body).Decode(&status)
		return status, err
	}
	if err := tstest.WaitFor(10*time.Second, func() error {
		status, err := readStatus()
		if err != nil {
			return err
		}
		if len(status.Profiles) != 2 || status.Profiles[1].Profile.ID != workID || status.Profiles[1].Profile.Name != "" {
			return errors.New("missing selected owner not visible")
		}
		routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Table: hostRouteTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		for _, route := range routes {
			if route.Dst != nil && route.Dst.String() == subnet.String() && route.Type == unix.RTN_BLACKHOLE {
				return nil
			}
		}
		return errors.New("missing owner not guarded")
	}); err != nil {
		t.Fatal(err)
	}
	output, err := exec.CommandContext(ctx, cli, "--socket="+socket, "network", "disconnect", string(workID)).CombinedOutput()
	if err != nil {
		t.Fatalf("CLI could not release missing selected owner: %v %s", err, output)
	}
	if err := tstest.WaitFor(5*time.Second, func() error {
		status, err := readStatus()
		if err != nil {
			return err
		}
		if len(status.Profiles) != 1 || len(status.RestoreErrors) != 0 {
			return errors.New("explicitly removed owner still selected")
		}
		routes, err := netlink.RouteGet(netip.MustParseAddr("10.90.0.1").AsSlice())
		if err != nil {
			return err
		}
		uplink, err := netlink.LinkByName("test-uplink")
		if err != nil {
			return err
		}
		if len(routes) == 0 || routes[0].LinkIndex != uplink.Attrs().Index {
			return errors.New("explicitly removed subnet still guarded")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertHostPrimaryHeld(t, ctx, client)
	updatedRoute := netip.MustParsePrefix("10.91.0.0/16")
	home.SetSubnetRoutes(homePeer.lb.NodeKey(), []netip.Prefix{updatedRoute})
	home.SetDNSConfig(&tailcfg.DNSConfig{Proxied: true, Routes: map[string][]*dnstype.Resolver{"after-detach.example": nil}})
	assertHostPrimaryClaimUpdated(t, state, primary.lb.CurrentProfile().ID(), updatedRoute, "after-detach.example.")

}
